"""CLI entrypoint for surgat."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import uvicorn

from surgat.app import create_app
from surgat.config import load_config
from surgat.crypto import CertPolicy, generate_ephemeral_ed25519
from surgat.smoke import SmokeConfig, create_smoke_app
from surgat.store import PersistentPasskeyStore


def _load_ca_pubkey(ca_pubkey_arg: str | None) -> tuple[str, bool]:
    if not ca_pubkey_arg:
        # Smoke convenience: placeholder CA pubkey, enabled only with allow_client_test_ca
        return generate_ephemeral_ed25519().public_key_ssh, True
    path = Path(ca_pubkey_arg)
    if path.is_file():
        return path.read_text(encoding="utf-8").strip(), False
    return ca_pubkey_arg.strip(), False


def main(argv: list[str] | None = None) -> int:
    """Run the surgat CLI."""
    parser = argparse.ArgumentParser(prog="surgat")
    subparsers = parser.add_subparsers(dest="command", required=True)

    smoke_p = subparsers.add_parser(
        "smoke",
        help="Run the Slice 1 iOS Safari WebAuthn PRF + OpenSSH cert smoke test server",
    )
    smoke_p.add_argument(
        "--rp-id",
        required=True,
        help="WebAuthn RP ID (e.g. surgat.example.ts.net)",
    )
    smoke_p.add_argument(
        "--origin",
        required=True,
        help="Expected origin (e.g. https://surgat.example.ts.net)",
    )
    smoke_p.add_argument(
        "--ca-pubkey",
        default=None,
        help="Trusted SSH CA pubkey or .pub path (omit to allow client test CA)",
    )
    smoke_p.add_argument("--principal", default="infra", help="Required SSH cert principal")
    smoke_p.add_argument(
        "--source-address",
        default=None,
        help="Required source-address critical option CIDR (optional in smoke mode)",
    )
    smoke_p.add_argument("--max-ttl", type=int, default=1800, help="Max cert TTL in seconds")
    smoke_p.add_argument("--host", default="127.0.0.1", help="Bind host")
    smoke_p.add_argument("--port", type=int, default=8080, help="Bind port")
    smoke_p.add_argument(
        "--web-dir",
        type=Path,
        default=Path(__file__).resolve().parents[2] / "web",
        help="Path to static web/ directory",
    )

    serve_p = subparsers.add_parser(
        "serve",
        help="Run the production surgat approval gate and Ansible deploy runner",
    )
    serve_p.add_argument("--config", type=Path, default=None, help="Path to surgat.toml")
    serve_p.add_argument(
        "--web-dir",
        type=Path,
        default=Path(__file__).resolve().parents[2] / "web",
        help="Path to static web/ PWA directory",
    )

    enroll_p = subparsers.add_parser(
        "enroll-token",
        help="Mint a one-time passkey enrollment token in the SQLite passkey store",
    )
    enroll_p.add_argument("--config", type=Path, default=None, help="Path to surgat.toml")
    enroll_p.add_argument("--label", default="operator", help="Passkey label (e.g. iPhone, Linux)")
    enroll_p.add_argument("--ttl", type=int, default=600, help="Token TTL in seconds")

    args = parser.parse_args(argv)
    if args.command == "serve":
        cfg = load_config(args.config)
        app = create_app(cfg, web_dir=args.web_dir)
        uvicorn.run(app, host=cfg.server.host, port=cfg.server.port)
        return 0

    if args.command == "enroll-token":
        cfg = load_config(args.config)
        store = PersistentPasskeyStore(cfg.server.data_dir / "state.db")
        token = store.create_enroll_token(label=args.label, ttl_seconds=args.ttl)
        print(token)
        return 0

    if args.command == "smoke":
        ca_pubkey, allow_client_test_ca = _load_ca_pubkey(args.ca_pubkey)
        smoke_cfg = SmokeConfig(
            rp_id=args.rp_id,
            origin=args.origin,
            cert_policy=CertPolicy(
                ca_pubkey_ssh=ca_pubkey,
                principal=args.principal,
                source_address=args.source_address,
                max_ttl_seconds=args.max_ttl,
            ),
            web_dir=args.web_dir,
            allow_client_test_ca=allow_client_test_ca,
        )
        app = create_smoke_app(smoke_cfg)
        uvicorn.run(app, host=args.host, port=args.port)
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
