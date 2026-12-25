"""Tests for Slice 2 config, job state machine, TOCTOU/replay guards, and SSE log buffer."""

from __future__ import annotations

import asyncio
import subprocess
from pathlib import Path

import pytest

from surgat.config import load_config
from surgat.crypto import compute_plan_hash, derive_apply_challenge, derive_check_challenge
from surgat.models import (
    DiffSummary,
    JobLogBuffer,
    JobState,
    Stage,
    StateTransitionError,
)
from surgat.store import InMemoryJobStore

SHA_1 = "a" * 40
SHA_2 = "b" * 40


def test_config_loads_toml_and_forbids_unknown_secret_fields(tmp_path: Path) -> None:
    ca_path = tmp_path / "ca"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ca_path)],
        check=True,
    )
    ca_pub = ca_path.with_suffix(".pub").read_text(encoding="utf-8").strip()
    toml_path = tmp_path / "surgat.toml"
    toml_path.write_text(
        f"""
[server]
rp_id = "surgat.example.ts.net"
origin = "https://surgat.example.ts.net"
data_dir = "{tmp_path / "data"}"

[ssh]
ca_pubkey_ssh = "{ca_pub}"
principal = "infra"
source_address = "100.64.0.10/32"
max_cert_ttl_seconds = 900

[repo]
name = "org/example-deployment"
url = "https://forgejo.example.ts.net/org/example-deployment.git"
default_branch = "main"
default_scope = "site"

[repo.scopes.site]
playbook = "site.yml"
inventory = "inventory/hosts.yml"
""",
        encoding="utf-8",
    )

    cfg = load_config(toml_path, env={"SURGAT_PORT": "9090"})
    assert cfg.server.port == 9090
    assert cfg.ssh.resolve_cert_policy().principal == "infra"

    # Reject unknown fields (e.g. accidental private key in TOML)
    bad_toml = tmp_path / "bad.toml"
    bad_toml.write_text(
        toml_path.read_text(encoding="utf-8") + '\n[ssh_secrets]\nsops_age_key = "nope"\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        load_config(bad_toml)


def test_two_stage_state_machine_replay_and_fresh_stage2_keypair() -> None:
    now = [1000.0]
    store = InMemoryJobStore(approval_ttl_seconds=1800, clock=lambda: now[0])

    async def scenario() -> None:
        job, superseded = await store.create_job(
            repo="org/example-deployment",
            branch="main",
            scope="site",
            commit_sha=SHA_1,
            commit_message="chore: test",
            author="operator",
        )
        assert superseded == []
        assert job.state == JobState.PENDING_CHECK
        assert job.active_challenge is not None
        assert job.active_challenge.keypair is not None
        kp1_pub = job.active_challenge.keypair.public_key_ssh
        expected_c1 = derive_check_challenge(
            job.job_id, SHA_1, "site", kp1_pub, job.active_challenge.nonce
        )
        assert job.active_challenge.challenge == expected_c1

        # Claim Stage 1 (atomically acquires run_lock)
        rec, kp1, ch1 = await store.claim_stage_for_execution(job.job_id, Stage.CHECK)
        assert store.run_lock.locked()
        assert rec.state == JobState.CHECKING
        assert kp1.public_key_ssh == kp1_pub
        assert ch1 == expected_c1
        assert rec.active_challenge is not None
        assert rec.active_challenge.keypair is None  # wiped from RAM store immediately

        # Replay Stage 1 -> rejected
        with pytest.raises(StateTransitionError):
            await store.claim_stage_for_execution(job.job_id, Stage.CHECK)

        # Complete Stage 1 -> AWAITING_APPLY with brand-new Stage 2 keypair
        store.release_run_lock()
        raw_diff = "\x1b[32mchanged: [host1]\x1b[0m\nPlaybook run took 0 days, 0 hours, 0 minutes"
        summary = DiffSummary(changed=1, ok=3, failed=0, excerpt="changed: [host1]")
        rec = await store.complete_check_stage(job.job_id, raw_diff, summary)
        assert rec.state == JobState.AWAITING_APPLY
        assert rec.plan_hash == compute_plan_hash(SHA_1, "site", raw_diff)
        assert rec.active_challenge is not None
        assert rec.active_challenge.stage == Stage.APPLY
        assert rec.active_challenge.keypair is not None
        kp2_pub = rec.active_challenge.keypair.public_key_ssh
        assert kp2_pub != kp1_pub
        assert rec.active_challenge.challenge == derive_apply_challenge(
            job.job_id, SHA_1, "site", rec.plan_hash, kp2_pub, rec.active_challenge.nonce
        )

        # Wrong plan_hash -> rejected without consuming challenge or acquiring run_lock
        with pytest.raises(StateTransitionError) as exc:
            await store.claim_stage_for_execution(
                job.job_id, Stage.APPLY, expected_plan_hash="sha256:deadbeef"
            )
        assert exc.value.code == "plan_hash_mismatch"
        assert not store.run_lock.locked()

        # Claim Stage 2 with matching plan_hash -> APPLYING
        rec, kp2, _ = await store.claim_stage_for_execution(
            job.job_id, Stage.APPLY, expected_plan_hash=rec.plan_hash
        )
        assert rec.state == JobState.APPLYING
        assert kp2.public_key_ssh == kp2_pub
        store.release_run_lock()

        # Complete Stage 2 -> DONE (terminal)
        rec = await store.complete_apply_stage(job.job_id)
        assert rec.state == JobState.DONE

        # Terminal state cannot transition again and does not mutate rec.error
        with pytest.raises(StateTransitionError):
            await store.fail_job(job.job_id, "late failure")
        assert rec.error is None

    asyncio.run(scenario())


def test_superseding_expiry_concurrent_lock_and_restart_fail_closed() -> None:
    now = [2000.0]
    store = InMemoryJobStore(approval_ttl_seconds=1800, clock=lambda: now[0])

    async def scenario() -> None:
        job1, _ = await store.create_job(
            repo="org/example-deployment", branch="main", scope="site", commit_sha=SHA_1
        )
        job2, superseded = await store.create_job(
            repo="org/example-deployment", branch="main", scope="site", commit_sha=SHA_2
        )
        assert [j.job_id for j in superseded] == [job1.job_id]
        assert job1.state == JobState.SUPERSEDED
        assert job1.active_challenge is not None and job1.active_challenge.keypair is None

        # Approving superseded job fails
        with pytest.raises(StateTransitionError):
            await store.claim_stage_for_execution(job1.job_id, Stage.CHECK)

        # Concurrent run_lock held -> rejected with concurrent_run
        async with store.run_lock:
            with pytest.raises(StateTransitionError) as exc:
                await store.claim_stage_for_execution(job2.job_id, Stage.CHECK)
            assert exc.value.code == "concurrent_run"

        # Expiry past 30m TTL
        now[0] += 1801.0
        with pytest.raises(StateTransitionError) as exc:
            await store.claim_stage_for_execution(job2.job_id, Stage.CHECK)
        assert exc.value.code == "expired"
        assert job2.state == JobState.EXPIRED

        # Regression: concurrent claims on two distinct jobs serialize via atomic run_lock
        job_a, _ = await store.create_job(
            repo="org/example-deployment", branch="main", scope="scope-a", commit_sha=SHA_1
        )
        job_b, _ = await store.create_job(
            repo="org/example-deployment", branch="main", scope="scope-b", commit_sha=SHA_2
        )
        results = await asyncio.gather(
            store.claim_stage_for_execution(job_a.job_id, Stage.CHECK),
            store.claim_stage_for_execution(job_b.job_id, Stage.CHECK),
            return_exceptions=True,
        )
        errors = [r for r in results if isinstance(r, StateTransitionError)]
        assert len(errors) == 1
        assert errors[0].code == "concurrent_run"
        # The rejected job remains PENDING_CHECK with its keypair intact
        assert (job_a.state == JobState.CHECKING and job_b.state == JobState.PENDING_CHECK) or (
            job_b.state == JobState.CHECKING and job_a.state == JobState.PENDING_CHECK
        )
        store.release_run_lock()

        # Fresh store (simulating restart) fails closed
        fresh_store = InMemoryJobStore(approval_ttl_seconds=1800)
        assert fresh_store.get_runtime(job2.job_id) is None

    asyncio.run(scenario())


def test_job_log_buffer_replays_from_last_event_id_and_fans_out() -> None:
    buf = JobLogBuffer(max_events=10)
    e1 = buf.append("line 1")
    e2 = buf.append("line 2")
    replay, q = buf.subscribe(last_event_id=e1.seq)
    assert [ev.data for ev in replay] == ["line 2"]
    assert q is not None

    e3 = buf.append("line 3")
    assert q.get_nowait() == e3
    assert e2.seq == 2

    buf.close()
    assert q.get_nowait() is None
    buf.unsubscribe(q)
