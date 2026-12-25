"""Tests for PersistentPasskeyStore, WebAuthnGate, and CLI enroll-token."""

from __future__ import annotations

import asyncio
import sqlite3
import subprocess
from pathlib import Path

import pytest

from surgat.cli import main as cli_main
from surgat.models import StoredPasskey
from surgat.store import PersistentPasskeyStore
from surgat.webauthn_gate import WebAuthnGate, WebAuthnGateError


def test_persistent_passkey_store_multi_passkey_and_hashed_tokens(tmp_path: Path) -> None:
    db_path = tmp_path / "state.db"
    store = PersistentPasskeyStore(db_path)

    pk_iphone = StoredPasskey(
        credential_id=b"iphone-cred",
        public_key=b"iphone-cose-pk",
        sign_count=0,
        transports=("internal", "hybrid"),
        label="iPhone Apple Passwords",
        created_at=1000.0,
        prf_supported=True,
    )
    pk_linux = StoredPasskey(
        credential_id=b"linux-cred",
        public_key=b"linux-cose-pk",
        sign_count=1,
        transports=("internal",),
        label="Linux Bitwarden",
        created_at=1005.0,
        prf_supported=False,
    )
    store.add_passkey(pk_iphone)
    store.add_passkey(pk_linux)

    listed = store.list_passkeys()
    assert [p.label for p in listed] == ["iPhone Apple Passwords", "Linux Bitwarden"]
    assert listed[0].prf_supported is True
    assert listed[1].prf_supported is False

    store.update_sign_count(b"linux-cred", 2)
    loaded = store.get_passkey(b"linux-cred")
    assert loaded is not None and loaded.sign_count == 2

    # Enroll token is stored hashed, never plaintext, and single-use
    token = store.create_enroll_token(label="iPad", ttl_seconds=300, now=2000.0)
    conn = sqlite3.connect(db_path)
    raw_rows = conn.execute("SELECT token_hash FROM enroll_tokens").fetchall()
    conn.close()
    assert all(token not in row[0] for row in raw_rows)

    assert store.peek_enroll_token(token, now=2100.0) == "iPad"
    assert store.peek_enroll_token(token, now=2301.0) is None
    assert store.consume_enroll_token(token, now=2100.0) == "iPad"
    # Second consume fails
    assert store.consume_enroll_token(token, now=2101.0) is None


def test_webauthn_gate_requires_valid_enroll_token_and_excludes_existing(tmp_path: Path) -> None:
    store = PersistentPasskeyStore(tmp_path / "state.db")
    store.add_passkey(
        StoredPasskey(
            credential_id=b"existing-cred",
            public_key=b"pk",
            sign_count=0,
            transports=("internal",),
            label="iPhone",
            created_at=1000.0,
            prf_supported=True,
        )
    )
    gate = WebAuthnGate(
        store,
        rp_id="surgat.example.ts.net",
        rp_name="surgat",
        origin="https://surgat.example.ts.net",
    )

    async def scenario() -> None:
        with pytest.raises(WebAuthnGateError) as exc:
            await gate.begin_registration("invalid-token", now=2000.0)
        assert exc.value.code == "invalid_enroll_token"

        token = store.create_enroll_token(label="Linux", ttl_seconds=300, now=2000.0)
        opts = await gate.begin_registration(token, now=2010.0)
        assert opts["rp"]["id"] == "surgat.example.ts.net"
        assert "prf" in opts["extensions"]
        assert len(opts["excludeCredentials"]) == 1

        auth_opts = gate.build_authentication_options(b"0" * 32)
        assert auth_opts["userVerification"] == "required"
        assert len(auth_opts["allowCredentials"]) == 1

    asyncio.run(scenario())


def test_cli_enroll_token_mints_usable_token(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ca_path = tmp_path / "ca"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ca_path)],
        check=True,
    )
    ca_pub = ca_path.with_suffix(".pub").read_text(encoding="utf-8").strip()
    data_dir = tmp_path / "data"
    cfg_path = tmp_path / "surgat.toml"
    cfg_path.write_text(
        f"""
[server]
rp_id = "surgat.example.ts.net"
origin = "https://surgat.example.ts.net"
data_dir = "{data_dir}"

[ssh]
ca_pubkey_ssh = "{ca_pub}"

[repo]
name = "org/example-deployment"
url = "https://forgejo.example.ts.net/org/example-deployment.git"
default_scope = "site"

[repo.scopes.site]
playbook = "site.yml"
""",
        encoding="utf-8",
    )

    rc = cli_main(["enroll-token", "--config", str(cfg_path), "--label", "iPhone"])
    assert rc == 0
    token = capsys.readouterr().out.strip()
    assert len(token) >= 32

    store = PersistentPasskeyStore(data_dir / "state.db")
    assert store.consume_enroll_token(token) == "iPhone"
