"""WebAuthn registration (enroll-token gated) and UV-required assertion gate."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import sqlite3
import time
from collections.abc import Callable
from typing import Any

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

from surgat.models import StoredPasskey
from surgat.store import PersistentPasskeyStore


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


class WebAuthnGateError(ValueError):
    """Typed error raised when passkey enrollment or assertion fails."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class WebAuthnGate:
    """Multi-passkey WebAuthn gate backed by PersistentPasskeyStore."""

    def __init__(
        self,
        store: PersistentPasskeyStore,
        *,
        rp_id: str,
        rp_name: str,
        origin: str,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._store = store
        self._rp_id = rp_id
        self._rp_name = rp_name
        self._origin = origin
        self._clock = clock or time.time
        self._lock = asyncio.Lock()
        # RAM-only pending registration challenges keyed by enroll_token hash/value
        self._pending_reg: dict[str, tuple[bytes, str, float]] = {}

    async def begin_registration(
        self,
        enroll_token: str,
        *,
        label: str | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        current = self._clock() if now is None else now
        token_label = self._store.peek_enroll_token(enroll_token, now=current)
        if token_label is None:
            raise WebAuthnGateError("invalid_enroll_token", "enrollment token invalid or expired")

        effective_label = label or token_label
        existing = self._store.list_passkeys()
        exclude = [PublicKeyCredentialDescriptor(id=pk.credential_id) for pk in existing]

        options = generate_registration_options(
            rp_id=self._rp_id,
            rp_name=self._rp_name,
            user_id=b"surgat-operator",
            user_name="operator",
            user_display_name=effective_label,
            exclude_credentials=exclude,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.PREFERRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
        )
        async with self._lock:
            expired_keys = [k for k, (_, _, exp) in self._pending_reg.items() if exp <= current]
            for k in expired_keys:
                del self._pending_reg[k]
            token_key = hashlib.sha256(enroll_token.encode("utf-8")).hexdigest()
            self._pending_reg[token_key] = (options.challenge, effective_label, current + 300)

        payload: dict[str, Any] = json.loads(options_to_json(options))
        payload["extensions"] = {"prf": {}}
        return payload

    async def finish_registration(
        self,
        enroll_token: str,
        credential: dict[str, Any],
        *,
        prf_supported: bool = False,
        now: float | None = None,
    ) -> StoredPasskey:
        current = self._clock() if now is None else now
        token_key = hashlib.sha256(enroll_token.encode("utf-8")).hexdigest()
        async with self._lock:
            pending = self._pending_reg.pop(token_key, None)
        if pending is None:
            raise WebAuthnGateError("no_pending_registration", "no pending registration for token")

        expected_challenge, label, expires_at = pending
        if current > expires_at:
            raise WebAuthnGateError("registration_expired", "registration challenge expired")

        consumed_label = self._store.consume_enroll_token(enroll_token, now=current)
        if consumed_label is None:
            raise WebAuthnGateError(
                "invalid_enroll_token", "enrollment token already consumed or expired"
            )

        try:
            verified = verify_registration_response(
                credential=credential,
                expected_challenge=expected_challenge,
                expected_rp_id=self._rp_id,
                expected_origin=self._origin,
                require_user_verification=True,
            )
        except Exception as exc:
            raise WebAuthnGateError("registration_failed", str(exc)) from exc

        resp = credential.get("response", {})
        raw_transports = resp.get("transports", []) if isinstance(resp, dict) else []
        transports = tuple(str(t) for t in raw_transports if isinstance(t, str))

        passkey = StoredPasskey(
            credential_id=verified.credential_id,
            public_key=verified.credential_public_key,
            sign_count=int(verified.sign_count),
            transports=transports,
            label=label,
            created_at=current,
            prf_supported=prf_supported,
        )
        try:
            self._store.add_passkey(passkey)
        except sqlite3.IntegrityError as exc:
            raise WebAuthnGateError(
                "duplicate_credential", "passkey credential already registered"
            ) from exc
        return passkey

    def build_authentication_options(self, challenge: bytes) -> dict[str, Any]:
        passkeys = self._store.list_passkeys()
        if not passkeys:
            raise WebAuthnGateError("no_passkeys", "no passkeys registered")
        allow_creds = [PublicKeyCredentialDescriptor(id=pk.credential_id) for pk in passkeys]
        opts = generate_authentication_options(
            rp_id=self._rp_id,
            challenge=challenge,
            allow_credentials=allow_creds,
            user_verification=UserVerificationRequirement.REQUIRED,
        )
        payload: dict[str, Any] = json.loads(options_to_json(opts))
        return payload

    def verify_assertion(
        self,
        assertion: dict[str, Any],
        expected_challenge: bytes,
    ) -> StoredPasskey:
        raw_id_str = assertion.get("rawId") or assertion.get("id")
        if not isinstance(raw_id_str, str) or not raw_id_str:
            raise WebAuthnGateError("missing_credential_id", "assertion missing credential id")
        try:
            cred_id = _b64url_decode(raw_id_str)
        except Exception as exc:
            raise WebAuthnGateError("invalid_credential_id", "malformed credential id") from exc

        passkey = self._store.get_passkey(cred_id)
        if passkey is None:
            raise WebAuthnGateError("unknown_credential", "passkey credential not registered")

        try:
            verification = verify_authentication_response(
                credential=assertion,
                expected_challenge=expected_challenge,
                expected_rp_id=self._rp_id,
                expected_origin=self._origin,
                credential_public_key=passkey.public_key,
                credential_current_sign_count=passkey.sign_count,
                require_user_verification=True,
            )
        except Exception as exc:
            raise WebAuthnGateError("assertion_failed", str(exc)) from exc

        new_count = int(verification.new_sign_count)
        if new_count != passkey.sign_count:
            self._store.update_sign_count(passkey.credential_id, new_count)
        return StoredPasskey(
            credential_id=passkey.credential_id,
            public_key=passkey.public_key,
            sign_count=new_count,
            transports=passkey.transports,
            label=passkey.label,
            created_at=passkey.created_at,
            prf_supported=passkey.prf_supported,
        )
