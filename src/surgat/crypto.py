"""Ephemeral Ed25519 keys, challenge binding, and OpenSSH user cert verification."""

from __future__ import annotations

import base64
import hashlib
import re
import struct
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
VOLATILE_ANSIBLE_LINE_RE = re.compile(
    r"^(?:Playbook run took |(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday)"
    r"\s+\d{1,2}\s+\w+\s+\d{4}\s+)"
)

SSH_ED25519_KEY_TYPE = "ssh-ed25519"
SSH_ED25519_CERT_TYPE = "ssh-ed25519-cert-v01@openssh.com"
SSH_CERT_TYPE_USER = 1


class CertVerificationError(ValueError):
    """Typed error raised when an OpenSSH user certificate fails policy or crypto verification."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class EphemeralKeypair:
    """RAM-only Ed25519 keypair generated per approval stage."""

    private_key_bytes: bytes
    public_key_bytes: bytes
    public_key_ssh: str


@dataclass(frozen=True, slots=True)
class CertPolicy:
    """Policy enforced on client-signed OpenSSH user certificates."""

    ca_pubkey_ssh: str
    principal: str = "infra"
    source_address: str | None = None
    max_ttl_seconds: int = 1800
    clock_skew_seconds: int = 30


@dataclass(frozen=True, slots=True)
class VerifiedCert:
    """Parsed and cryptographically verified OpenSSH user certificate metadata."""

    serial: int
    key_id: str
    principals: tuple[str, ...]
    valid_after: int
    valid_before: int
    critical_options: dict[str, str]
    extensions: dict[str, str]
    ca_fingerprint_sha256: str


class _SSHReader:
    """Strict cursor for OpenSSH binary wire encoding."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._offset = 0

    @property
    def offset(self) -> int:
        return self._offset

    @property
    def remaining(self) -> int:
        return len(self._data) - self._offset

    def read_uint32(self) -> int:
        if self.remaining < 4:
            raise CertVerificationError("invalid_format", "unexpected EOF reading uint32")
        val = struct.unpack_from(">I", self._data, self._offset)[0]
        self._offset += 4
        return int(val)

    def read_uint64(self) -> int:
        if self.remaining < 8:
            raise CertVerificationError("invalid_format", "unexpected EOF reading uint64")
        val = struct.unpack_from(">Q", self._data, self._offset)[0]
        self._offset += 8
        return int(val)

    def read_bytes(self) -> bytes:
        length = self.read_uint32()
        if length > self.remaining:
            raise CertVerificationError("invalid_format", "length exceeds remaining cert buffer")
        start = self._offset
        self._offset += length
        return self._data[start : self._offset]

    def read_str(self) -> str:
        raw = self.read_bytes()
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CertVerificationError("invalid_format", "invalid UTF-8 in SSH string") from exc


def _ssh_string(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def _encode_ed25519_wire_pubkey(raw_pub: bytes) -> bytes:
    if len(raw_pub) != 32:
        raise ValueError(f"Ed25519 public key must be 32 bytes, got {len(raw_pub)}")
    return _ssh_string(SSH_ED25519_KEY_TYPE.encode("ascii")) + _ssh_string(raw_pub)


def _decode_ed25519_wire_pubkey(blob: bytes) -> bytes:
    reader = _SSHReader(blob)
    key_type = reader.read_str()
    if key_type != SSH_ED25519_KEY_TYPE:
        raise ValueError(f"expected {SSH_ED25519_KEY_TYPE}, got {key_type!r}")
    raw_pub = reader.read_bytes()
    if len(raw_pub) != 32:
        raise ValueError(f"expected 32-byte Ed25519 key, got {len(raw_pub)} bytes")
    if reader.remaining != 0:
        raise ValueError("unexpected trailing bytes in Ed25519 public key blob")
    return raw_pub


def _sha256_fingerprint(wire_pubkey_blob: bytes) -> str:
    digest = hashlib.sha256(wire_pubkey_blob).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def _parse_string_list(blob: bytes) -> tuple[str, ...]:
    reader = _SSHReader(blob)
    items: list[str] = []
    while reader.remaining > 0:
        items.append(reader.read_str())
    return tuple(items)


def _parse_options_map(blob: bytes) -> dict[str, str]:
    reader = _SSHReader(blob)
    result: dict[str, str] = {}
    while reader.remaining > 0:
        name = reader.read_str()
        data_blob = reader.read_bytes()
        if data_blob:
            val_reader = _SSHReader(data_blob)
            val = val_reader.read_str()
            if val_reader.remaining != 0:
                raise CertVerificationError(
                    "invalid_format", f"trailing bytes in option {name!r} value"
                )
        else:
            val = ""
        if name in result:
            raise CertVerificationError("invalid_format", f"duplicate option {name!r}")
        result[name] = val
    return result


def generate_ephemeral_ed25519() -> EphemeralKeypair:
    """Generate a fresh RAM-only Ed25519 keypair."""
    priv = Ed25519PrivateKey.generate()
    priv_bytes = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return EphemeralKeypair(
        private_key_bytes=priv_bytes,
        public_key_bytes=pub_bytes,
        public_key_ssh=format_openssh_ed25519_pubkey(pub_bytes),
    )


def parse_openssh_ed25519_pubkey(ssh_pub: str) -> bytes:
    """Parse an `ssh-ed25519 <base64> [comment]` line into raw 32-byte Ed25519 public key bytes."""
    stripped = ssh_pub.strip()
    if "\n" in stripped or "\r" in stripped:
        raise ValueError("OpenSSH public key must be a single line")
    parts = stripped.split()
    if len(parts) < 2:
        raise ValueError("invalid OpenSSH public key line")
    key_type, b64_blob = parts[0], parts[1]
    if key_type != SSH_ED25519_KEY_TYPE:
        raise ValueError(f"unsupported OpenSSH key type: {key_type!r}")
    try:
        blob = base64.b64decode(b64_blob, validate=True)
    except Exception as exc:
        raise ValueError("invalid base64 in OpenSSH public key") from exc
    return _decode_ed25519_wire_pubkey(blob)


def format_openssh_ed25519_pubkey(raw_pub: bytes, comment: str = "") -> str:
    """Format raw 32-byte Ed25519 public key bytes as an OpenSSH public key line."""
    blob = _encode_ed25519_wire_pubkey(raw_pub)
    encoded = base64.b64encode(blob).decode("ascii")
    if comment:
        return f"{SSH_ED25519_KEY_TYPE} {encoded} {comment}"
    return f"{SSH_ED25519_KEY_TYPE} {encoded}"


def _derive_length_prefixed_sha256(*parts: str) -> bytes:
    hasher = hashlib.sha256()
    for part in parts:
        encoded = part.encode("utf-8")
        hasher.update(struct.pack(">I", len(encoded)))
        hasher.update(encoded)
    return hasher.digest()


def derive_smoke_challenge(session_id: str, pubkey_ssh: str, nonce: str) -> bytes:
    """Derive a 32-byte SHA-256 WebAuthn challenge bound to (session_id, pubkey_ssh, nonce)."""
    return _derive_length_prefixed_sha256("surgat:v1:smoke", session_id, pubkey_ssh, nonce)


def _bind_scope_and_only(scope: str, only: tuple[str, ...] = ()) -> str:
    if not only:
        return scope
    return f"{scope}|only={','.join(only)}"


def derive_check_challenge(
    job_id: str,
    commit_sha: str,
    scope: str,
    pubkey_ssh: str,
    nonce: str,
    *,
    only: tuple[str, ...] = (),
) -> bytes:
    """Derive Stage 1 challenge bound to (job_id, commit_sha, scope, only, pubkey, nonce)."""
    return _derive_length_prefixed_sha256(
        "surgat:v1:check",
        job_id,
        commit_sha,
        _bind_scope_and_only(scope, only),
        pubkey_ssh,
        nonce,
    )


def derive_apply_challenge(
    job_id: str,
    commit_sha: str,
    scope: str,
    plan_hash: str,
    pubkey_ssh: str,
    nonce: str,
    *,
    only: tuple[str, ...] = (),
) -> bytes:
    """Derive Stage 2 challenge bound to (job_id, commit_sha, scope, only, plan_hash, pubkey)."""
    return _derive_length_prefixed_sha256(
        "surgat:v1:apply",
        job_id,
        commit_sha,
        _bind_scope_and_only(scope, only),
        plan_hash,
        pubkey_ssh,
        nonce,
    )


def normalize_diff(raw_diff: str) -> str:
    """Deterministically normalize Ansible --check --diff output for plan_hash computation."""
    cleaned = ANSI_ESCAPE_RE.sub("", raw_diff).replace("\r\n", "\n").replace("\r", "\n")
    lines: list[str] = []
    for line in cleaned.split("\n"):
        stripped = line.rstrip()
        if VOLATILE_ANSIBLE_LINE_RE.match(stripped):
            continue
        lines.append(stripped)
    return "\n".join(lines).strip()


def compute_plan_hash(
    commit_sha: str,
    scope: str,
    raw_diff: str,
    *,
    only: tuple[str, ...] = (),
) -> str:
    """Compute canonical plan_hash bound to (commit_sha, scope, only, normalized_diff)."""
    normalized = normalize_diff(raw_diff)
    bound_scope = _bind_scope_and_only(scope, only)
    digest = hashlib.sha256(f"{commit_sha}\n{bound_scope}\n{normalized}".encode()).hexdigest()
    return f"sha256:{digest}"


def verify_ssh_cert(
    cert_line: str,
    expected_pubkey_bytes: bytes,
    policy: CertPolicy,
    *,
    now: int | None = None,
) -> VerifiedCert:
    """Verify an `ssh-ed25519-cert-v01@openssh.com` user certificate against `policy`."""
    if len(expected_pubkey_bytes) != 32:
        raise CertVerificationError("invalid_expected_pubkey", "expected_pubkey_bytes must be 32B")

    try:
        expected_ca_pub = parse_openssh_ed25519_pubkey(policy.ca_pubkey_ssh)
    except ValueError as exc:
        raise CertVerificationError(
            "invalid_policy_ca", f"invalid policy CA pubkey: {exc}"
        ) from exc

    stripped_cert = cert_line.strip()
    if "\n" in stripped_cert or "\r" in stripped_cert:
        raise CertVerificationError("invalid_format", "certificate must be a single line")
    parts = stripped_cert.split()
    if len(parts) < 2:
        raise CertVerificationError("invalid_format", "certificate line missing fields")
    if parts[0] != SSH_ED25519_CERT_TYPE:
        raise CertVerificationError(
            "wrong_key_type", f"expected {SSH_ED25519_CERT_TYPE}, got {parts[0]!r}"
        )

    try:
        blob = base64.b64decode(parts[1], validate=True)
    except Exception as exc:
        raise CertVerificationError("invalid_format", "invalid base64 in certificate") from exc

    reader = _SSHReader(blob)
    wire_type = reader.read_str()
    if wire_type != SSH_ED25519_CERT_TYPE:
        raise CertVerificationError(
            "wrong_key_type", f"wire type mismatch: expected {SSH_ED25519_CERT_TYPE}"
        )

    _nonce = reader.read_bytes()
    cert_pubkey_bytes = reader.read_bytes()
    if len(cert_pubkey_bytes) != 32:
        raise CertVerificationError("invalid_format", "certified Ed25519 pubkey must be 32 bytes")
    serial = reader.read_uint64()
    cert_type = reader.read_uint32()
    key_id = reader.read_str()
    principals = _parse_string_list(reader.read_bytes())
    valid_after = reader.read_uint64()
    valid_before = reader.read_uint64()
    critical_options = _parse_options_map(reader.read_bytes())
    extensions = _parse_options_map(reader.read_bytes())
    _reserved = reader.read_bytes()
    sig_key_blob = reader.read_bytes()

    signed_payload_end = reader.offset
    sig_blob = reader.read_bytes()
    if reader.remaining != 0:
        raise CertVerificationError("trailing_bytes", "unexpected trailing bytes in certificate")

    if cert_type != SSH_CERT_TYPE_USER:
        raise CertVerificationError(
            "wrong_cert_type", f"expected user cert (1), got cert type {cert_type}"
        )

    if cert_pubkey_bytes != expected_pubkey_bytes:
        raise CertVerificationError(
            "pubkey_mismatch", "certified public key does not match ephemeral key"
        )

    try:
        cert_ca_pub = _decode_ed25519_wire_pubkey(sig_key_blob)
    except ValueError as exc:
        raise CertVerificationError("invalid_ca_key", f"invalid CA key in cert: {exc}") from exc

    if cert_ca_pub != expected_ca_pub:
        raise CertVerificationError("ca_mismatch", "certificate CA does not match trusted CA")

    # Parse and verify Ed25519 signature over blob[:signed_payload_end]
    sig_reader = _SSHReader(sig_blob)
    sig_alg = sig_reader.read_str()
    if sig_alg != SSH_ED25519_KEY_TYPE:
        raise CertVerificationError("invalid_signature_alg", f"unexpected sig alg {sig_alg!r}")
    raw_sig = sig_reader.read_bytes()
    if sig_reader.remaining != 0 or len(raw_sig) != 64:
        raise CertVerificationError("invalid_signature", "malformed Ed25519 signature blob")

    try:
        Ed25519PublicKey.from_public_bytes(expected_ca_pub).verify(
            raw_sig, blob[:signed_payload_end]
        )
    except InvalidSignature as exc:
        raise CertVerificationError("invalid_signature", "certificate signature invalid") from exc

    # Policy checks
    if principals != (policy.principal,):
        raise CertVerificationError(
            "wrong_principals",
            f"expected principals ({policy.principal!r},), got {principals!r}",
        )

    if extensions:
        raise CertVerificationError(
            "extensions_forbidden",
            f"certificate extensions must be empty, got {sorted(extensions)!r}",
        )

    if policy.source_address is not None:
        actual_src = critical_options.get("source-address")
        if actual_src != policy.source_address:
            raise CertVerificationError(
                "source_address_mismatch",
                f"expected source-address {policy.source_address!r}, got {actual_src!r}",
            )

    if valid_before <= valid_after:
        raise CertVerificationError(
            "invalid_validity_window", "valid_before must be greater than valid_after"
        )

    ttl = valid_before - valid_after
    if ttl > policy.max_ttl_seconds:
        raise CertVerificationError(
            "ttl_exceeded",
            f"certificate TTL {ttl}s exceeds max {policy.max_ttl_seconds}s",
        )

    current_time = int(time.time()) if now is None else now
    if current_time < valid_after - policy.clock_skew_seconds:
        raise CertVerificationError("cert_not_yet_valid", "certificate is not yet valid")
    if current_time > valid_before + policy.clock_skew_seconds:
        raise CertVerificationError("cert_expired", "certificate has expired")

    return VerifiedCert(
        serial=serial,
        key_id=key_id,
        principals=principals,
        valid_after=valid_after,
        valid_before=valid_before,
        critical_options=critical_options,
        extensions=extensions,
        ca_fingerprint_sha256=_sha256_fingerprint(sig_key_blob),
    )
