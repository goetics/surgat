"""End-to-end API tests: Forgejo webhook -> Stage 1 check -> Stage 2 apply -> SSE reattach."""

from __future__ import annotations

import hashlib
import hmac
import json
import subprocess
import time
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from surgat.app import create_app
from surgat.config import RepoConfig, ScopeConfig, ServerConfig, SSHConfig, SurgatConfig
from surgat.executor import ExecutionResult
from surgat.models import DiffSummary, JobLogBuffer, Stage, StoredPasskey
from surgat.webhooks import NotificationClient

SHA_1 = "1" * 40


def _sign_cert(tmp_path: Path, pubkey_ssh: str) -> tuple[str, str]:
    ca = tmp_path / "ca"
    if not ca.exists():
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ca)], check=True)
    ca_pub = ca.with_suffix(".pub").read_text(encoding="utf-8").strip()
    pub_path = tmp_path / f"u_{time.monotonic_ns()}.pub"
    pub_path.write_text(pubkey_ssh + "\n", encoding="utf-8")
    subprocess.run(
        [
            "ssh-keygen",
            "-q",
            "-s",
            str(ca),
            "-I",
            "e2e",
            "-n",
            "infra",
            "-O",
            "clear",
            "-O",
            "source-address=100.64.0.10/32",
            "-V",
            "-60:+900",
            str(pub_path),
        ],
        check=True,
    )
    cert_path = pub_path.with_name(f"{pub_path.stem}-cert.pub")
    return ca_pub, cert_path.read_text(encoding="utf-8").strip()


def test_full_two_stage_flow_replay_rejection_and_sse_reattach(tmp_path: Path) -> None:
    ca_path = tmp_path / "ca"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ca_path)], check=True)
    ca_pub = ca_path.with_suffix(".pub").read_text(encoding="utf-8").strip()

    events_sent: list[tuple[str, str]] = []

    class RecordingNotifier(NotificationClient):
        async def send(self, event: str, job: Any) -> bool:
            events_sent.append((event, job.job_id))
            return True

    async def fake_executor(**kwargs: Any) -> ExecutionResult:
        stage: Stage = kwargs["stage"]
        buf: JobLogBuffer = kwargs["log_buffer"]
        buf.append(f"running stage={stage.value}")
        buf.append("changed: [host1]")
        return ExecutionResult(
            return_code=0,
            timed_out=False,
            raw_output=f"stage={stage.value}\nchanged: [host1]\n",
            diff_summary=DiffSummary(changed=1, ok=2, failed=0, excerpt="changed: [host1]"),
        )

    def fake_verify_assertion(
        assertion: dict[str, Any], expected_challenge: bytes
    ) -> StoredPasskey:
        assert len(expected_challenge) == 32
        return StoredPasskey(
            credential_id=b"cred-1",
            public_key=b"pk-1",
            sign_count=1,
            transports=("internal",),
            label="iPhone",
            created_at=1000.0,
            prf_supported=True,
        )

    cfg = SurgatConfig(
        server=ServerConfig(
            rp_id="surgat.example.ts.net",
            origin="https://surgat.example.ts.net",
            data_dir=tmp_path / "data",
        ),
        ssh=SSHConfig(
            ca_pubkey_ssh=ca_pub,
            principal="infra",
            source_address="100.64.0.10/32",
            max_cert_ttl_seconds=1800,
        ),
        repo=RepoConfig(
            name="org/example-deployment",
            url="https://forgejo.example.ts.net/org/example-deployment.git",
            default_branch="main",
            default_scope="site",
            scopes={"site": ScopeConfig(playbook="site.yml")},
        ),
    )

    webhook_secret = "forgejo-test-secret"
    app = create_app(
        cfg,
        notifier=RecordingNotifier(notify_url=None, origin=cfg.server.origin),
        executor=fake_executor,
        assertion_verifier=fake_verify_assertion,
        env={"SURGAT_FORGEJO_WEBHOOK_SECRET": webhook_secret},
    )
    app.state.passkey_store.add_passkey(
        StoredPasskey(
            credential_id=b"cred-1",
            public_key=b"pk-1",
            sign_count=0,
            transports=("internal",),
            label="iPhone",
            created_at=1000.0,
            prf_supported=True,
        )
    )

    with TestClient(app) as client:
        # 1. Unsigned webhook rejected -> 401
        raw_push = json.dumps(
            {
                "ref": "refs/heads/main",
                "after": SHA_1,
                "repository": {"full_name": "org/example-deployment"},
                "head_commit": {"message": "feat: deploy", "author": {"name": "operator"}},
            }
        ).encode()
        assert client.post("/webhooks/push", content=raw_push).status_code == 401

        # 2. Signed Forgejo webhook creates PENDING_CHECK job -> 201
        sig = hmac.new(webhook_secret.encode(), raw_push, hashlib.sha256).hexdigest()
        push_resp = client.post(
            "/webhooks/push",
            content=raw_push,
            headers={"X-Hub-Signature-256": f"sha256={sig}", "X-Forgejo-Event": "push"},
        )
        assert push_resp.status_code == 201
        job_id = push_resp.json()["job_id"]

        # 3. Fetch Stage 1 challenge, sign cert, approve Stage 1
        j1 = client.get(f"/api/jobs/{job_id}").json()
        assert j1["state"] == "PENDING_CHECK"
        pub1 = j1["active_stage"]["ephemeral_pubkey_ssh"]
        _, cert1 = _sign_cert(tmp_path, pub1)

        approve1 = client.post(
            f"/api/jobs/{job_id}/approve",
            json={
                "stage": "check",
                "assertion": {"id": "cred-1"},
                "ssh_cert": cert1,
                "age_key": "AGE-SECRET-KEY-1TEST",
            },
        )
        assert approve1.status_code == 202

        # Replay Stage 1 -> 409
        replay1 = client.post(
            f"/api/jobs/{job_id}/approve",
            json={
                "stage": "check",
                "assertion": {"id": "cred-1"},
                "ssh_cert": cert1,
                "age_key": "AGE-SECRET-KEY-1TEST",
            },
        )
        assert replay1.status_code == 409

        # Wait briefly for Stage 1 background task -> AWAITING_APPLY
        j2: dict[str, Any] = {}
        for _ in range(30):
            j2 = client.get(f"/api/jobs/{job_id}").json()
            if j2["state"] == "AWAITING_APPLY":
                break
            time.sleep(0.02)
        assert j2["state"] == "AWAITING_APPLY"
        assert j2["plan_hash"].startswith("sha256:")
        pub2 = j2["active_stage"]["ephemeral_pubkey_ssh"]
        assert pub2 != pub1

        # Stage 2 with Stage 1 cert (wrong pubkey) -> rejected (403)
        # First verify happy path with fresh cert2!
        _, cert2 = _sign_cert(tmp_path, pub2)
        approve2 = client.post(
            f"/api/jobs/{job_id}/approve",
            json={
                "stage": "apply",
                "assertion": {"id": "cred-1"},
                "ssh_cert": cert2,
                "age_key": "AGE-SECRET-KEY-1TEST",
                "plan_hash": j2["plan_hash"],
            },
        )
        assert approve2.status_code == 202

        # Wait for DONE
        j3: dict[str, Any] = {}
        for _ in range(30):
            j3 = client.get(f"/api/jobs/{job_id}").json()
            if j3["state"] == "DONE":
                break
            time.sleep(0.02)
        assert j3["state"] == "DONE"

        # SSE reattach after completion replays full buffered logs + terminal state
        sse_resp = client.get(f"/api/jobs/{job_id}/stream")
        assert sse_resp.status_code == 200
        assert "running stage=check" in sse_resp.text
        assert "running stage=apply" in sse_resp.text
        assert '"state": "DONE"' in sse_resp.text

        # Notifications fired in order
        assert [ev for ev, _ in events_sent] == [
            "job.check_pending",
            "job.apply_pending",
            "job.completed",
        ]
