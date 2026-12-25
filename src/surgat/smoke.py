"""Slice 1 standalone iOS Safari WebAuthn PRF + OpenSSH cert smoke test app."""

from __future__ import annotations

import asyncio
import base64
import json
import secrets
import subprocess
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from surgat.crypto import (
    CertPolicy,
    CertVerificationError,
    EphemeralKeypair,
    derive_smoke_challenge,
    generate_ephemeral_ed25519,
    verify_ssh_cert,
)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


@dataclass(frozen=True, slots=True)
class SmokeConfig:
    """Runtime configuration for the Slice 1 smoke test harness."""

    rp_id: str
    origin: str
    cert_policy: CertPolicy
    rp_name: str = "surgat smoke"
    session_ttl_seconds: int = 600
    max_sessions: int = 128
    web_dir: Path | None = None
    run_ssh_keygen_check: bool = True
    allow_client_test_ca: bool = False


@dataclass(slots=True)
class _StoredCredential:
    credential_id: bytes
    public_key: bytes
    sign_count: int
    label: str = "passkey"


@dataclass(slots=True)
class _SmokeSession:
    session_id: str
    nonce: str
    challenge: bytes
    keypair: EphemeralKeypair | None
    expires_at: float
    consumed: bool = False


class SmokeStore:
    """RAM-only passkey + single-use smoke session store."""

    def __init__(self, *, max_sessions: int = 128) -> None:
        self._lock = asyncio.Lock()
        self._max_sessions = max_sessions
        self._credentials: dict[bytes, _StoredCredential] = {}
        self._pending_reg_challenge: bytes | None = None
        self._pending_reg_label: str = "passkey"
        self._sessions: dict[str, _SmokeSession] = {}

    def add_test_credential(
        self,
        *,
        credential_id: bytes,
        public_key: bytes,
        sign_count: int = 0,
        label: str = "test-passkey",
    ) -> None:
        """Seed a credential in RAM for deterministic offline API tests."""
        self._credentials[credential_id] = _StoredCredential(
            credential_id=credential_id,
            public_key=public_key,
            sign_count=sign_count,
            label=label,
        )

    @property
    def has_credentials(self) -> bool:
        return bool(self._credentials)


class _RegisterOptionsRequest(BaseModel):
    label: str = Field(default="iPhone", min_length=1, max_length=64)


class _RegisterVerifyRequest(BaseModel):
    credential: dict[str, Any]
    prf_supported: bool = False


class _VerifyRequest(BaseModel):
    session_id: str
    assertion: dict[str, Any]
    ssh_cert: str
    age_key_present: bool = False
    prf_used: bool = False
    ed25519_backend: str = "unknown"
    test_ca_pubkey_ssh: str | None = None


def _inspect_with_ssh_keygen(cert_line: str) -> str:
    with tempfile.NamedTemporaryFile("w", suffix="-cert.pub", encoding="utf-8") as tmp:
        tmp.write(cert_line.strip() + "\n")
        tmp.flush()
        proc = subprocess.run(
            ["ssh-keygen", "-L", "-f", tmp.name],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            return f"ssh-keygen -L exited {proc.returncode}: {proc.stderr.strip()}"
        return proc.stdout.strip()


def create_smoke_app(
    config: SmokeConfig,
    *,
    clock: Callable[[], float] | None = None,
    verify_webauthn_assertion: Callable[[dict[str, object], bytes, bytes, int], int] | None = None,
) -> FastAPI:
    """Build the FastAPI application for the Slice 1 smoke test harness."""
    now_fn = clock or time.time
    store = SmokeStore(max_sessions=config.max_sessions)
    app = FastAPI(title="surgat smoke", docs_url=None, redoc_url=None)
    app.state.smoke_store = store

    def _default_verify_assertion(
        assertion: dict[str, object],
        expected_challenge: bytes,
        public_key: bytes,
        sign_count: int,
    ) -> int:
        verification = verify_authentication_response(
            credential=assertion,
            expected_challenge=expected_challenge,
            expected_rp_id=config.rp_id,
            expected_origin=config.origin,
            credential_public_key=public_key,
            credential_current_sign_count=sign_count,
            require_user_verification=True,
        )
        return int(verification.new_sign_count)

    assertion_verifier = verify_webauthn_assertion or _default_verify_assertion

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/smoke/config")
    async def get_config() -> dict[str, Any]:
        return {
            "rp_id": config.rp_id,
            "rp_name": config.rp_name,
            "origin": config.origin,
            "has_registered_passkey": store.has_credentials,
            "allow_client_test_ca": config.allow_client_test_ca,
            "cert_policy": {
                "ca_pubkey_ssh": config.cert_policy.ca_pubkey_ssh,
                "principal": config.cert_policy.principal,
                "source_address": config.cert_policy.source_address,
                "max_ttl_seconds": config.cert_policy.max_ttl_seconds,
            },
        }

    @app.post("/api/smoke/register/options")
    async def register_options(req: _RegisterOptionsRequest) -> dict[str, Any]:
        async with store._lock:
            options = generate_registration_options(
                rp_id=config.rp_id,
                rp_name=config.rp_name,
                user_id=b"surgat-smoke-operator",
                user_name="operator",
                user_display_name=req.label,
                authenticator_selection=AuthenticatorSelectionCriteria(
                    resident_key=ResidentKeyRequirement.PREFERRED,
                    user_verification=UserVerificationRequirement.REQUIRED,
                ),
            )
            store._pending_reg_challenge = options.challenge
            store._pending_reg_label = req.label
            payload: dict[str, Any] = json.loads(options_to_json(options))
            payload["extensions"] = {"prf": {}}
            return payload

    @app.post("/api/smoke/register/verify", status_code=201)
    async def register_verify(req: _RegisterVerifyRequest) -> dict[str, Any]:
        async with store._lock:
            expected_challenge = store._pending_reg_challenge
            store._pending_reg_challenge = None
            label = store._pending_reg_label

        if expected_challenge is None:
            raise HTTPException(status_code=400, detail="no pending registration challenge")

        try:
            verified = verify_registration_response(
                credential=req.credential,
                expected_challenge=expected_challenge,
                expected_rp_id=config.rp_id,
                expected_origin=config.origin,
                require_user_verification=True,
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"registration failed: {exc}") from exc

        async with store._lock:
            store._credentials[verified.credential_id] = _StoredCredential(
                credential_id=verified.credential_id,
                public_key=verified.credential_public_key,
                sign_count=int(verified.sign_count),
                label=label,
            )

        return {
            "credential_id": _b64url_encode(verified.credential_id),
            "sign_count": int(verified.sign_count),
            "prf_supported": req.prf_supported,
        }

    @app.post("/api/smoke/challenge", status_code=201)
    async def create_challenge() -> dict[str, Any]:
        now = now_fn()
        async with store._lock:
            if not store._credentials:
                raise HTTPException(status_code=400, detail="no passkey registered")

            # Prune expired sessions if at capacity
            if len(store._sessions) >= store._max_sessions:
                expired_ids = [
                    sid for sid, sess in store._sessions.items() if sess.expires_at <= now
                ]
                for sid in expired_ids:
                    del store._sessions[sid]
            if len(store._sessions) >= store._max_sessions:
                raise HTTPException(status_code=429, detail="too many active smoke sessions")

            session_id = secrets.token_urlsafe(16)
            nonce = secrets.token_urlsafe(16)
            keypair = generate_ephemeral_ed25519()
            challenge = derive_smoke_challenge(session_id, keypair.public_key_ssh, nonce)
            expires_at = now + config.session_ttl_seconds

            store._sessions[session_id] = _SmokeSession(
                session_id=session_id,
                nonce=nonce,
                challenge=challenge,
                keypair=keypair,
                expires_at=expires_at,
            )

            allow_creds = [PublicKeyCredentialDescriptor(id=cid) for cid in store._credentials]
            auth_options = generate_authentication_options(
                rp_id=config.rp_id,
                challenge=challenge,
                allow_credentials=allow_creds,
                user_verification=UserVerificationRequirement.REQUIRED,
            )

        return {
            "session_id": session_id,
            "ephemeral_pubkey_ssh": keypair.public_key_ssh,
            "nonce": nonce,
            "challenge_b64url": _b64url_encode(challenge),
            "options": json.loads(options_to_json(auth_options)),
            "cert_policy": {
                "principal": config.cert_policy.principal,
                "source_address": config.cert_policy.source_address,
                "max_ttl_seconds": config.cert_policy.max_ttl_seconds,
            },
            "expires_at": int(expires_at),
        }

    @app.post("/api/smoke/verify")
    async def verify_smoke(req: _VerifyRequest) -> dict[str, Any]:
        now = now_fn()
        async with store._lock:
            session = store._sessions.get(req.session_id)
            if session is None:
                raise HTTPException(status_code=404, detail="unknown smoke session")
            if session.consumed:
                raise HTTPException(status_code=409, detail="smoke session already consumed")
            if now > session.expires_at:
                session.consumed = True
                session.keypair = None
                raise HTTPException(status_code=409, detail="smoke session expired")

            # Consume atomically before verification so replays always 409
            session.consumed = True
            keypair = session.keypair
            session.keypair = None

            raw_id_str = req.assertion.get("rawId") or req.assertion.get("id")
            cred: _StoredCredential | None = None
            if isinstance(raw_id_str, str):
                try:
                    cred = store._credentials.get(_b64url_decode(raw_id_str))
                except Exception:
                    cred = None
            if cred is None:
                raise HTTPException(
                    status_code=403,
                    detail={"code": "unknown_credential", "message": "unknown passkey credential"},
                )

        if keypair is None:
            raise HTTPException(status_code=409, detail="ephemeral keypair unavailable")

        try:
            try:
                new_sign_count = assertion_verifier(
                    req.assertion,
                    session.challenge,
                    cred.public_key,
                    cred.sign_count,
                )
            except Exception as exc:
                raise HTTPException(
                    status_code=403,
                    detail={"code": "webauthn_failed", "message": str(exc)},
                ) from exc

            async with store._lock:
                cred.sign_count = new_sign_count

            effective_policy = config.cert_policy
            if config.allow_client_test_ca and req.test_ca_pubkey_ssh:
                effective_policy = CertPolicy(
                    ca_pubkey_ssh=req.test_ca_pubkey_ssh,
                    principal=config.cert_policy.principal,
                    source_address=config.cert_policy.source_address,
                    max_ttl_seconds=config.cert_policy.max_ttl_seconds,
                    clock_skew_seconds=config.cert_policy.clock_skew_seconds,
                )

            try:
                verified_cert = verify_ssh_cert(
                    req.ssh_cert,
                    keypair.public_key_bytes,
                    effective_policy,
                    now=int(now),
                )
            except CertVerificationError as exc:
                raise HTTPException(
                    status_code=403,
                    detail={"code": exc.code, "message": str(exc)},
                ) from exc

            ssh_keygen_out = (
                _inspect_with_ssh_keygen(req.ssh_cert) if config.run_ssh_keygen_check else ""
            )

            return {
                "ok": True,
                "cert": {
                    "serial": verified_cert.serial,
                    "key_id": verified_cert.key_id,
                    "principals": list(verified_cert.principals),
                    "valid_after": verified_cert.valid_after,
                    "valid_before": verified_cert.valid_before,
                    "critical_options": verified_cert.critical_options,
                    "extensions": verified_cert.extensions,
                    "ca_fingerprint_sha256": verified_cert.ca_fingerprint_sha256,
                },
                "ssh_keygen_output": ssh_keygen_out,
                "prf_used": req.prf_used,
                "ed25519_backend": req.ed25519_backend,
                "age_key_present": req.age_key_present,
            }
        finally:
            keypair = None

    if config.web_dir is not None and config.web_dir.is_dir():
        app.mount("/", StaticFiles(directory=str(config.web_dir), html=True), name="web")

    return app
