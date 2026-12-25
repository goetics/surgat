"""Slice 1 standalone iOS Safari WebAuthn PRF + OpenSSH cert smoke test app."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from fastapi import FastAPI

from surgat.crypto import CertPolicy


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


def create_smoke_app(
    config: SmokeConfig,
    *,
    clock: Callable[[], float] | None = None,
    verify_webauthn_assertion: Callable[[dict[str, object], bytes, bytes, int], int] | None = None,
) -> FastAPI:
    """Build the FastAPI application for the Slice 1 smoke test harness."""
    raise NotImplementedError
