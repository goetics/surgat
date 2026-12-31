"""Tests for multi-target `only`, `skip_self` self-update warning, and git-diff target detection."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from surgat.app import create_app
from surgat.config import RepoConfig, ScopeConfig, ServerConfig, SSHConfig, SurgatConfig
from surgat.crypto import (
    compute_plan_hash,
    derive_apply_challenge,
    derive_check_challenge,
    generate_ephemeral_ed25519,
)
from surgat.executor import (
    CommitInspection,
    ExecutionResult,
    classify_changed_paths,
    execute_ansible_stage,
    inspect_commit_targets,
    parse_ansible_summary,
)
from surgat.models import DiffSummary, JobLogBuffer, Stage, StoredPasskey, validate_only_targets
from surgat.webhooks import NotificationClient

SHA_1 = "1" * 40
SHA_2 = "2" * 40


def test_validate_only_targets_canonicalizes_and_rejects_bad_input() -> None:
    assert validate_only_targets(None) == ()
    assert validate_only_targets([]) == ()
    assert validate_only_targets(["tape", "ops", "tape", "  "]) == ("ops", "tape")

    for bad in ("../etc", "ops;rm", "OPS", "-flag", "a b"):
        with pytest.raises(ValueError, match="invalid only target"):
            validate_only_targets([bad])


def test_challenges_and_plan_hash_bind_only_targets() -> None:
    ch_full = derive_check_challenge("j1", SHA_1, "site", "ssh-ed25519 AAAA", "n1")
    ch_only = derive_check_challenge(
        "j1", SHA_1, "site", "ssh-ed25519 AAAA", "n1", only=("ops", "tape")
    )
    assert ch_full != ch_only

    ph_full = compute_plan_hash(SHA_1, "site", "diff")
    ph_only = compute_plan_hash(SHA_1, "site", "diff", only=("ops", "tape"))
    assert ph_full != ph_only

    ap_full = derive_apply_challenge("j1", SHA_1, "site", ph_only, "ssh-ed25519 BBBB", "n2")
    ap_only = derive_apply_challenge(
        "j1", SHA_1, "site", ph_only, "ssh-ed25519 BBBB", "n2", only=("ops", "tape")
    )
    assert ap_full != ap_only


def test_classify_changed_paths_maps_services_roles_shared_and_self() -> None:
    # Service-only changes -> deterministic suggested_only
    res = classify_changed_paths(
        ["services/ops/service.yml", "services/tape/config.toml"],
        available_services=["ops", "tape", "surgat"],
        self_service="surgat",
    )
    assert res.suggested_only == ("ops", "tape")
    assert res.has_shared_changes is False
    assert res.self_service_changed is False

    # Shared file -> fails safe with has_shared_changes=True
    res_shared = classify_changed_paths(
        ["services/ops/service.yml", "inventory/group_vars/nas/main.yml"],
        available_services=["ops", "surgat"],
        self_service="surgat",
    )
    assert res_shared.suggested_only == ("ops",)
    assert res_shared.has_shared_changes is True

    # Self-service change -> excluded from suggested_only, flagged as self_service_changed
    res_self = classify_changed_paths(
        ["services/surgat/service.yml"],
        available_services=["ops", "surgat"],
        self_service="surgat",
    )
    assert res_self.suggested_only == ()
    assert res_self.has_shared_changes is False
    assert res_self.self_service_changed is True


def test_inspect_commit_targets_reads_real_git_repo(tmp_path: Path) -> None:
    repo = tmp_path / "infra-repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)

    for svc in ("ops", "tape", "surgat"):
        (repo / "services" / svc).mkdir(parents=True)
        (repo / "services" / svc / "service.yml").write_text(f"name: {svc}\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
    sha1 = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

    (repo / "services" / "ops" / "service.yml").write_text(
        "name: ops\n# bumped\n", encoding="utf-8"
    )
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "bump ops"], cwd=repo, check=True)
    sha2 = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

    insp = asyncio.run(
        inspect_commit_targets(str(repo), sha2, before_sha=sha1, self_service="surgat")
    )
    assert insp.available_targets == ("ops", "surgat", "tape")
    assert insp.suggested_only == ("ops",)
    assert insp.has_shared_changes is False

    # Updating only pins.yml for tape maps cleanly to suggested_only=('tape',) without shared flag
    pins_path = repo / "inventory" / "group_vars" / "all" / "pins.yml"
    pins_path.parent.mkdir(parents=True)
    pins_path.write_text(
        "pins:\n"
        "  ops:\n"
        "    app: ghcr.io/goetics/ops:main@sha256:" + "0" * 64 + "\n"
        "  tape:\n"
        "    app: ghcr.io/goetics/tape:latest@sha256:" + "1" * 64 + "\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "add pins.yml"], cwd=repo, check=True)
    sha3 = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

    pins_path.write_text(
        "pins:\n"
        "  ops:\n"
        "    app: ghcr.io/goetics/ops:main@sha256:" + "0" * 64 + "\n"
        "  tape:\n"
        "    app: ghcr.io/goetics/tape:latest@sha256:" + "2" * 64 + "\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "bump tape pin"], cwd=repo, check=True)
    sha4 = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

    insp_pins = asyncio.run(
        inspect_commit_targets(str(repo), sha4, before_sha=sha3, self_service="surgat")
    )
    assert insp_pins.suggested_only == ("tape",)
    assert insp_pins.has_shared_changes is False


def test_parse_ansible_summary_detects_self_update_pending() -> None:
    out = (
        "TASK [surgat: warn about skipped self-update] ***\n"
        "ok: [truenas] => {\n"
        '    "msg": "SURGAT_SELF_UPDATE_PENDING: surgat has a pending update"\n'
        "}\n"
        "truenas : ok=5 changed=0 unreachable=0 failed=0\n"
    )
    summary = parse_ansible_summary(out)
    assert summary.self_update_pending is True
    assert "SURGAT_SELF_UPDATE_PENDING:" in summary.excerpt


def test_executor_passes_only_and_skip_self_as_json_extra_vars(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "t@e.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=repo, check=True)
    (repo / "site.yml").write_text("---\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

    args_log = tmp_path / "args.json"
    fake_ansible = tmp_path / "fake-ansible"
    fake_ansible.write_text(
        f"#!/usr/bin/env python3\n"
        f"import json, sys\n"
        f"open({str(args_log)!r}, 'w').write(json.dumps(sys.argv[1:]))\n"
        f"print('SURGAT_SELF_UPDATE_PENDING: surgat')\n"
        f"print('truenas : ok=1 changed=0 unreachable=0 failed=0')\n",
        encoding="utf-8",
    )
    fake_ansible.chmod(0o755)

    kp = generate_ephemeral_ed25519()
    ca = tmp_path / "ca"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ca)], check=True)
    pub_path = tmp_path / "u.pub"
    pub_path.write_text(kp.public_key_ssh + "\n", encoding="utf-8")
    subprocess.run(
        [
            "ssh-keygen",
            "-q",
            "-s",
            str(ca),
            "-I",
            "t",
            "-n",
            "infra",
            "-V",
            "-60:+600",
            str(pub_path),
        ],
        check=True,
    )
    cert_line = pub_path.with_name("u-cert.pub").read_text(encoding="utf-8").strip()

    res = asyncio.run(
        execute_ansible_stage(
            job_id="job-only-test",
            repo_url=str(repo),
            commit_sha=sha,
            scope=ScopeConfig(playbook="site.yml"),
            stage=Stage.CHECK,
            keypair=kp,
            ssh_cert_line=cert_line,
            age_key="AGE-SECRET-KEY-1TEST",
            log_buffer=JobLogBuffer(),
            only=("tape", "ops"),
            skip_self="surgat",
            tmpfs_base=tmp_path,
            ansible_bin=str(fake_ansible),
        )
    )
    assert res.return_code == 0
    assert res.diff_summary.self_update_pending is True
    argv = json.loads(args_log.read_text(encoding="utf-8"))
    e_idx = argv.index("-e")
    extra_vars = json.loads(argv[e_idx + 1])
    assert extra_vars == {"only": ["ops", "tape"], "skip_self": "surgat"}


def test_api_webhook_suggested_only_and_manual_only_validation(tmp_path: Path) -> None:
    ca_path = tmp_path / "ca"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ca_path)], check=True)
    ca_pub = ca_path.with_suffix(".pub").read_text(encoding="utf-8").strip()

    recorded_exec: list[dict[str, Any]] = []

    async def fake_executor(**kwargs: Any) -> ExecutionResult:
        recorded_exec.append({"only": kwargs["only"], "skip_self": kwargs["skip_self"]})
        return ExecutionResult(
            return_code=0,
            timed_out=False,
            raw_output="SURGAT_SELF_UPDATE_PENDING: surgat\n",
            diff_summary=DiffSummary(
                changed=1,
                ok=2,
                failed=0,
                excerpt="SURGAT_SELF_UPDATE_PENDING",
                self_update_pending=True,
            ),
        )

    async def fake_resolver(repo_url: str, ref: str, git_token: str | None) -> tuple[str, str, str]:
        return SHA_2, "bump ops", "operator"

    async def fake_inspector(*args: Any, **kwargs: Any) -> CommitInspection:
        return CommitInspection(
            suggested_only=("ops", "tape"),
            has_shared_changes=False,
            available_targets=("ops", "surgat", "tape"),
        )

    def fake_verify(assertion: dict[str, Any], expected_challenge: bytes) -> StoredPasskey:
        return StoredPasskey(
            credential_id=b"c1",
            public_key=b"p1",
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
            name="nathancurry/infra",
            url="https://git.example.ts.net/nathancurry/infra.git",
            default_branch="main",
            default_scope="site",
            self_service="surgat",
            scopes={"site": ScopeConfig(playbook="site.yml")},
        ),
    )

    secret = "wh-secret"
    app = create_app(
        cfg,
        notifier=NotificationClient(notify_url=None, origin=cfg.server.origin),
        executor=fake_executor,
        ref_resolver=fake_resolver,
        commit_inspector=fake_inspector,
        assertion_verifier=fake_verify,
        env={"SURGAT_FORGEJO_WEBHOOK_SECRET": secret},
    )
    app.state.passkey_store.add_passkey(
        StoredPasskey(
            credential_id=b"c1",
            public_key=b"p1",
            sign_count=0,
            transports=("internal",),
            label="iPhone",
            created_at=1000.0,
            prf_supported=True,
        )
    )

    with TestClient(app) as client:
        # Public config advertises self_service
        pub_cfg = client.get("/api/config/public").json()
        assert pub_cfg["self_service"] == "surgat"

        # Push webhook populates suggested_only & available_targets
        raw_push = json.dumps(
            {
                "ref": "refs/heads/main",
                "before": SHA_1,
                "after": SHA_2,
                "repository": {"full_name": "nathancurry/infra"},
                "head_commit": {"message": "bump ops & tape", "author": {"name": "nc"}},
            }
        ).encode()
        sig = hmac.new(secret.encode(), raw_push, hashlib.sha256).hexdigest()
        wh = client.post(
            "/webhooks/push",
            content=raw_push,
            headers={"X-Hub-Signature-256": f"sha256={sig}", "X-Forgejo-Event": "push"},
        )
        assert wh.status_code == 201
        assert wh.json()["suggested_only"] == ["ops", "tape"]
        assert wh.json()["only"] == []

        # Invalid only rejected with 400
        bad = client.post("/api/jobs", json={"scope": "site", "only": ["../evil"]})
        assert bad.status_code == 400

        # Valid manual job with only=["tape", "ops"] canonicalizes & passes to executor
        manual = client.post(
            "/api/jobs", json={"scope": "site", "ref": SHA_2, "only": ["tape", "ops"]}
        )
        assert manual.status_code == 201
        mj = manual.json()
        assert mj["only"] == ["ops", "tape"]
        assert mj["available_targets"] == ["ops", "surgat", "tape"]

        # Sign cert and approve Stage 1
        pub_path = tmp_path / "m.pub"
        pub_path.write_text(mj["active_stage"]["ephemeral_pubkey_ssh"] + "\n", encoding="utf-8")
        subprocess.run(
            [
                "ssh-keygen",
                "-q",
                "-s",
                str(ca_path),
                "-I",
                "m",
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
        cert = pub_path.with_name("m-cert.pub").read_text(encoding="utf-8").strip()
        ap = client.post(
            f"/api/jobs/{mj['job_id']}/approve",
            json={
                "stage": "check",
                "assertion": {"id": "c1"},
                "ssh_cert": cert,
                "age_key": "AGE-SECRET-KEY-1TEST",
            },
        )
        assert ap.status_code == 202

        done_j: dict[str, Any] = {}
        for _ in range(30):
            done_j = client.get(f"/api/jobs/{mj['job_id']}").json()
            if done_j["state"] == "AWAITING_APPLY":
                break
            time.sleep(0.02)
        assert done_j["state"] == "AWAITING_APPLY"
        assert done_j["diff_summary"]["self_update_pending"] is True
        assert recorded_exec == [{"only": ("ops", "tape"), "skip_self": "surgat"}]
