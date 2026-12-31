"""Configuration loader for surgat (TOML + SURGAT_* env overrides, zero standing creds)."""

from __future__ import annotations

import os
import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from surgat.crypto import CertPolicy, parse_openssh_ed25519_pubkey
from surgat.models import validate_only_targets


class ServerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host: str = "127.0.0.1"
    port: int = Field(default=8080, ge=1, le=65535)
    rp_id: str = Field(min_length=1)
    rp_name: str = "surgat"
    origin: str = Field(min_length=1)
    data_dir: Path = Path("/var/lib/surgat")
    approval_ttl_seconds: int = Field(default=1800, ge=60, le=3600)
    run_timeout_seconds: int = Field(default=1200, ge=30, le=7200)
    kill_grace_seconds: int = Field(default=15, ge=1, le=120)


class SSHConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ca_pubkey_ssh: str | None = None
    ca_pubkey_path: Path | None = None
    principal: str = Field(default="infra", min_length=1)
    source_address: str | None = None
    max_cert_ttl_seconds: int = Field(default=1800, ge=600, le=1800)
    clock_skew_seconds: int = Field(default=30, ge=0, le=300)
    known_hosts_path: Path | None = None

    def resolve_cert_policy(self) -> CertPolicy:
        raw_ca = self.ca_pubkey_ssh
        if raw_ca is None and self.ca_pubkey_path is not None:
            raw_ca = self.ca_pubkey_path.read_text(encoding="utf-8").strip()
        if not raw_ca:
            raise ValueError("ssh.ca_pubkey_ssh or ssh.ca_pubkey_path must be configured")
        parse_openssh_ed25519_pubkey(raw_ca)
        return CertPolicy(
            ca_pubkey_ssh=raw_ca.strip(),
            principal=self.principal,
            source_address=self.source_address,
            max_ttl_seconds=self.max_cert_ttl_seconds,
            clock_skew_seconds=self.clock_skew_seconds,
        )


class ScopeConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    playbook: str = Field(min_length=1)
    inventory: str | None = None
    extra_args: list[str] = Field(default_factory=list)


class RepoConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    url: str = Field(min_length=1)
    default_branch: str = "main"
    default_scope: str = "site"
    scopes: dict[str, ScopeConfig] = Field(min_length=1)
    git_token_env: str | None = None
    self_service: str | None = None

    @field_validator("scopes")
    @classmethod
    def _validate_scopes(cls, v: dict[str, ScopeConfig]) -> dict[str, ScopeConfig]:
        if not v:
            raise ValueError("at least one repo scope must be configured")
        return v

    @field_validator("self_service")
    @classmethod
    def _validate_self_service(cls, v: str | None) -> str | None:
        if v is None:
            return None
        validated = validate_only_targets([v])
        return validated[0] if validated else None


class WebhookConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    forgejo_secret_env: str = "SURGAT_FORGEJO_WEBHOOK_SECRET"
    notify_url: str | None = None
    notify_token_env: str = "SURGAT_NOTIFY_TOKEN"
    notify_hmac_secret_env: str = "SURGAT_NOTIFY_HMAC_SECRET"


class SurgatConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    server: ServerConfig
    ssh: SSHConfig
    repo: RepoConfig
    webhooks: WebhookConfig = Field(default_factory=WebhookConfig)

    def resolve_secret_env(self, env_name: str | None, env: Mapping[str, str] | None = None) -> str:
        if not env_name:
            return ""
        source = os.environ if env is None else env
        return source.get(env_name, "")


def load_config(
    path: Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> SurgatConfig:
    """Load and validate surgat TOML config with optional SURGAT_* overrides."""
    source_env = os.environ if env is None else env
    cfg_path = path
    if cfg_path is None:
        raw_path = source_env.get("SURGAT_CONFIG")
        if not raw_path:
            raise ValueError("config path required (pass --config or set SURGAT_CONFIG)")
        cfg_path = Path(raw_path)

    data: dict[str, Any] = tomllib.loads(cfg_path.read_text(encoding="utf-8"))

    server_section = dict(data.get("server", {}))
    if "SURGAT_HOST" in source_env:
        server_section["host"] = source_env["SURGAT_HOST"]
    if "SURGAT_PORT" in source_env:
        server_section["port"] = int(source_env["SURGAT_PORT"])
    if "SURGAT_DATA_DIR" in source_env:
        server_section["data_dir"] = source_env["SURGAT_DATA_DIR"]
    data["server"] = server_section

    cfg = SurgatConfig.model_validate(data)
    if cfg.repo.default_scope not in cfg.repo.scopes:
        raise ValueError(f"repo.default_scope {cfg.repo.default_scope!r} not found in repo.scopes")
    return cfg
