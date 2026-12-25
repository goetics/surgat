"""API and replay-protection tests for the Slice 1 smoke harness."""

from __future__ import annotations

import subprocess
import time
from pathlib import Path

from fastapi.testclient import TestClient

from surgat.crypto import CertPolicy, derive_smoke_challenge
from surgat.smoke import SmokeConfig, create_smoke_app


def _make_ca_and_sign(
    tmp_path: Path,
    user_pub_ssh: str,
    *,
    principals: str = "infra",
    options: list[str] | None = None,
) -> tuple[str, str]:
    ca_path = tmp_path / "ca"
    if not ca_path.exists():
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ca_path)],
            check=True,
        )
    ca_pub = ca_path.with_suffix(".pub").read_text(encoding="utf-8").strip()

    user_pub_path = tmp_path / f"user_{time.monotonic_ns()}.pub"
    user_pub_path.write_text(user_pub_ssh + "\n", encoding="utf-8")
    cmd = [
        "ssh-keygen",
        "-q",
        "-s",
        str(ca_path),
        "-I",
        "smoke-api-test",
        "-n",
        principals,
        "-V",
        "-60:+900",
    ]
    for opt in options if options is not None else ["clear", "source-address=100.64.0.10/32"]:
        cmd.extend(["-O", opt])
    cmd.append(str(user_pub_path))
    subprocess.run(cmd, check=True)
    cert_path = user_pub_path.with_name(f"{user_pub_path.stem}-cert.pub")
    return ca_pub, cert_path.read_text(encoding="utf-8").strip()


def test_smoke_health_config_and_registration_options(tmp_path: Path) -> None:
    ca_path = tmp_path / "ca"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ca_path)],
        check=True,
    )
    ca_pub = ca_path.with_suffix(".pub").read_text(encoding="utf-8").strip()
    config = SmokeConfig(
        rp_id="surgat.example.ts.net",
        origin="https://surgat.example.ts.net",
        cert_policy=CertPolicy(
            ca_pubkey_ssh=ca_pub,
            principal="infra",
            source_address="100.64.0.10/32",
        ),
    )
    app = create_smoke_app(config)
    client = TestClient(app)

    assert client.get("/healthz").json() == {"status": "ok"}

    cfg_resp = client.get("/api/smoke/config")
    assert cfg_resp.status_code == 200
    cfg = cfg_resp.json()
    assert cfg["rp_id"] == "surgat.example.ts.net"
    assert cfg["origin"] == "https://surgat.example.ts.net"
    assert cfg["cert_policy"]["principal"] == "infra"

    # Challenge before registration -> 400
    assert client.post("/api/smoke/challenge").status_code == 400

    # Registration options include RP ID and PRF extension
    reg_resp = client.post("/api/smoke/register/options", json={"label": "iPhone"})
    assert reg_resp.status_code == 200
    reg = reg_resp.json()
    assert reg["rp"]["id"] == "surgat.example.ts.net"
    assert reg["challenge"]
    assert "prf" in reg.get("extensions", {})


def test_smoke_challenge_verify_replay_expiry_and_errors(tmp_path: Path) -> None:
    ca_path = tmp_path / "ca"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ca_path)],
        check=True,
    )
    ca_pub = ca_path.with_suffix(".pub").read_text(encoding="utf-8").strip()

    now = [time.time()]
    seen_challenges: list[bytes] = []
    should_fail_assertion = [False]

    def fake_verify_assertion(
        assertion: dict[str, object],
        expected_challenge: bytes,
        public_key: bytes,
        sign_count: int,
    ) -> int:
        assert public_key == b"test-pk"
        if should_fail_assertion[0]:
            raise ValueError("bad assertion")
        seen_challenges.append(expected_challenge)
        return sign_count + 1

    config = SmokeConfig(
        rp_id="surgat.example.ts.net",
        origin="https://surgat.example.ts.net",
        cert_policy=CertPolicy(
            ca_pubkey_ssh=ca_pub,
            principal="infra",
            source_address="100.64.0.10/32",
        ),
        session_ttl_seconds=600,
    )
    app = create_smoke_app(
        config,
        clock=lambda: now[0],
        verify_webauthn_assertion=fake_verify_assertion,
    )
    app.state.smoke_store.add_test_credential(
        credential_id=b"test-cred-1",
        public_key=b"test-pk",
        sign_count=0,
    )
    client = TestClient(app)

    # 1. Happy path
    ch_resp = client.post("/api/smoke/challenge")
    assert ch_resp.status_code == 201
    ch = ch_resp.json()
    session_id = ch["session_id"]
    _, cert_line = _make_ca_and_sign(tmp_path, ch["ephemeral_pubkey_ssh"])

    verify_payload = {
        "session_id": session_id,
        "assertion": {"id": "dGVzdC1jcmVkLTE", "rawId": "dGVzdC1jcmVkLTE"},
        "ssh_cert": cert_line,
        "age_key_present": True,
        "prf_used": True,
        "ed25519_backend": "webcrypto",
    }
    v_resp = client.post("/api/smoke/verify", json=verify_payload)
    assert v_resp.status_code == 200
    body = v_resp.json()
    assert body["ok"] is True
    assert body["prf_used"] is True
    assert body["age_key_present"] is True
    assert body["cert"]["principals"] == ["infra"]
    assert seen_challenges[-1] == derive_smoke_challenge(
        session_id, ch["ephemeral_pubkey_ssh"], ch["nonce"]
    )

    # 2. Replay same session -> 409
    replay_resp = client.post("/api/smoke/verify", json=verify_payload)
    assert replay_resp.status_code == 409

    # 3. Unknown session -> 404
    unknown_resp = client.post(
        "/api/smoke/verify",
        json={**verify_payload, "session_id": "nonexistent"},
    )
    assert unknown_resp.status_code == 404

    # 4. Expired session -> 409
    ch2 = client.post("/api/smoke/challenge").json()
    _, cert2 = _make_ca_and_sign(tmp_path, ch2["ephemeral_pubkey_ssh"])
    now[0] += 601
    exp_resp = client.post(
        "/api/smoke/verify",
        json={**verify_payload, "session_id": ch2["session_id"], "ssh_cert": cert2},
    )
    assert exp_resp.status_code == 409

    # 5. Invalid cert (wrong principal) -> 403
    ch3 = client.post("/api/smoke/challenge").json()
    _, bad_cert = _make_ca_and_sign(tmp_path, ch3["ephemeral_pubkey_ssh"], principals="root")
    bad_cert_resp = client.post(
        "/api/smoke/verify",
        json={**verify_payload, "session_id": ch3["session_id"], "ssh_cert": bad_cert},
    )
    assert bad_cert_resp.status_code == 403

    # 6. Bad WebAuthn assertion -> 403
    ch4 = client.post("/api/smoke/challenge").json()
    _, cert4 = _make_ca_and_sign(tmp_path, ch4["ephemeral_pubkey_ssh"])
    should_fail_assertion[0] = True
    bad_assert_resp = client.post(
        "/api/smoke/verify",
        json={**verify_payload, "session_id": ch4["session_id"], "ssh_cert": cert4},
    )
    assert bad_assert_resp.status_code == 403
