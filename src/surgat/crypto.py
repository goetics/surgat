"""Ephemeral Ed25519 keys, challenge binding, and OpenSSH user cert verification."""

from __future__ import annotations

from dataclasses import dataclass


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


def generate_ephemeral_ed25519() -> EphemeralKeypair:
    """Generate a fresh RAM-only Ed25519 keypair."""
    raise NotImplementedError


def parse_openssh_ed25519_pubkey(ssh_pub: str) -> bytes:
    """Parse an `ssh-ed25519 <base64> [comment]` line into raw 32-byte Ed25519 public key bytes."""
    raise NotImplementedError


def format_openssh_ed25519_pubkey(raw_pub: bytes, comment: str = "") -> str:
    """Format raw 32-byte Ed25519 public key bytes as an OpenSSH public key line."""
    raise NotImplementedError


def derive_smoke_challenge(session_id: str, pubkey_ssh: str, nonce: str) -> bytes:
    """Derive a 32-byte SHA-256 WebAuthn challenge bound to (session_id, pubkey_ssh, nonce)."""
    raise NotImplementedError


def verify_ssh_cert(
    cert_line: str,
    expected_pubkey_bytes: bytes,
    policy: CertPolicy,
    *,
    now: int | None = None,
) -> VerifiedCert:
    """Verify an `ssh-ed25519-cert-v01@openssh.com` user certificate against `policy`."""
    raise NotImplementedError
