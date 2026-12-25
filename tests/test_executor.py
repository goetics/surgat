"""Tests for ephemeral Ansible executor: tmpfs/ssh-agent/known_hosts/SOPS/timeout cleanup."""

from __future__ import annotations

import asyncio
import os
import stat
import subprocess
import tempfile
from pathlib import Path

from surgat.config import ScopeConfig
from surgat.crypto import generate_ephemeral_ed25519
from surgat.executor import execute_ansible_stage
from surgat.models import JobLogBuffer, Stage


def _init_local_git_repo(repo_dir: Path) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo_dir, check=True)
    (repo_dir / "site.yml").write_text("---\n- hosts: all\n  tasks: []\n", encoding="utf-8")
    subprocess.run(["git", "add", "site.yml"], cwd=repo_dir, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo_dir, check=True)
    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo_dir, capture_output=True, text=True, check=True
    ).stdout.strip()


def _sign_ephemeral_cert(tmp_path: Path, pubkey_ssh: str) -> str:
    ca = tmp_path / "ca"
    if not ca.exists():
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ca)], check=True)
    pub_path = tmp_path / "eph.pub"
    pub_path.write_text(pubkey_ssh + "\n", encoding="utf-8")
    subprocess.run(
        [
            "ssh-keygen",
            "-q",
            "-s",
            str(ca),
            "-I",
            "exec-test",
            "-n",
            "infra",
            "-O",
            "clear",
            "-V",
            "-60:+900",
            str(pub_path),
        ],
        check=True,
    )
    return (tmp_path / "eph-cert.pub").read_text(encoding="utf-8").strip()


def _write_fake_ansible(path: Path, script_body: str) -> Path:
    path.write_text("#!/usr/bin/env bash\nset -euo pipefail\n" + script_body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def test_executor_success_verifies_ssh_agent_cert_known_hosts_sops_and_cleanup(
    tmp_path: Path,
) -> None:
    repo_dir = tmp_path / "repo"
    sha = _init_local_git_repo(repo_dir)
    kp = generate_ephemeral_ed25519()
    cert_line = _sign_ephemeral_cert(tmp_path, kp.public_key_ssh)
    known_hosts = tmp_path / "known_hosts"
    known_hosts.write_text("host1.example.com ssh-ed25519 AAAA\n", encoding="utf-8")
    with tempfile.TemporaryDirectory(prefix="sgshm-") as shm_str:
        tmpfs_base = Path(shm_str)
        fake_age = "AGE-SECRET-KEY-1TESTEXECUTORSECRETVALUE000000000000000000000000000"
        probe_out = tmp_path / "probe.txt"
        fake_ansible = _write_fake_ansible(
            tmp_path / "fake-ansible-playbook",
            f"""
echo "ARGS=$*" > {probe_out}
echo "SSH_AUTH_SOCK=$SSH_AUTH_SOCK" >> {probe_out}
echo "ANSIBLE_SSH_ARGS=$ANSIBLE_SSH_ARGS" >> {probe_out}
echo "HAS_AGE=$(test "$SOPS_AGE_KEY" = "{fake_age}" && echo yes || echo no)" >> {probe_out}
echo "AGENT_KEYS=$(ssh-add -L | wc -l)" >> {probe_out}
tmp_dir=$(dirname "$SSH_AUTH_SOCK")
echo "PRIV_GONE=$(test ! -e "$tmp_dir/id_ed25519" && echo yes || echo no)" >> {probe_out}
echo "CERT_KEPT=$(test -f "$tmp_dir/cert.pub" && echo yes || echo no)" >> {probe_out}
echo "accidental leak: {fake_age}"
echo "changed: [host1]"
echo "host1 : ok=3 changed=1 unreachable=0 failed=0"
""",
        )

        buf = JobLogBuffer()
        result = asyncio.run(
            execute_ansible_stage(
                job_id="job-success-1234",
                repo_url=str(repo_dir),
                commit_sha=sha,
                scope=ScopeConfig(playbook="site.yml"),
                stage=Stage.CHECK,
                keypair=kp,
                ssh_cert_line=cert_line,
                age_key=fake_age,
                log_buffer=buf,
                known_hosts_path=known_hosts,
                tmpfs_base=tmpfs_base,
                ansible_bin=str(fake_ansible),
            )
        )

        assert result.return_code == 0
        assert result.timed_out is False
        assert result.diff_summary.changed == 1
        assert result.diff_summary.ok == 3
        assert result.diff_summary.failed == 0

        # Secret must be redacted from logs and absent from parent env
        assert fake_age not in result.raw_output
        assert "[REDACTED]" in result.raw_output
        assert "SOPS_AGE_KEY" not in os.environ

        probe = probe_out.read_text(encoding="utf-8")
        assert "ARGS=site.yml --check --diff" in probe
        assert "HAS_AGE=yes" in probe
        assert "AGENT_KEYS=2" in probe  # pubkey + cert loaded in ssh-agent
        assert "PRIV_GONE=yes" in probe
        assert "CERT_KEPT=yes" in probe
        assert "IdentitiesOnly=yes" in probe
        assert "cert.pub" in probe
        assert "StrictHostKeyChecking=yes" in probe
        assert f"UserKnownHostsFile={known_hosts}" in probe

        # tmpfs_dir must be completely removed after completion
        assert list(tmpfs_base.iterdir()) == []


def test_executor_nonzero_and_sigterm_ignoring_timeout_still_clean_up(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    sha = _init_local_git_repo(repo_dir)
    kp = generate_ephemeral_ed25519()
    cert_line = _sign_ephemeral_cert(tmp_path, kp.public_key_ssh)
    with tempfile.TemporaryDirectory(prefix="sgshm-") as shm_str:
        tmpfs_base = Path(shm_str)

        # 1. Non-zero exit cleans up tmpfs
        fail_ansible = _write_fake_ansible(
            tmp_path / "fail-ansible",
            "echo 'fatal: [host1]: FAILED!'\nexit 2\n",
        )
        res_fail = asyncio.run(
            execute_ansible_stage(
                job_id="job-fail-1234",
                repo_url=str(repo_dir),
                commit_sha=sha,
                scope=ScopeConfig(playbook="site.yml"),
                stage=Stage.APPLY,
                keypair=kp,
                ssh_cert_line=cert_line,
                age_key="AGE-SECRET-KEY-1FAIL",
                log_buffer=JobLogBuffer(),
                tmpfs_base=tmpfs_base,
                ansible_bin=str(fail_ansible),
            )
        )
        assert res_fail.return_code == 2
        assert list(tmpfs_base.iterdir()) == []

        # 2. SIGTERM-ignoring subprocess + child killed by SIGKILL process group, tmpfs wiped
        pid_file = tmp_path / "child.pid"
        hang_ansible = _write_fake_ansible(
            tmp_path / "hang-ansible",
            f"""
trap '' TERM
sleep 60 &
echo $! > {pid_file}
wait
""",
        )
        res_timeout = asyncio.run(
            execute_ansible_stage(
                job_id="job-timeout-1234",
                repo_url=str(repo_dir),
                commit_sha=sha,
                scope=ScopeConfig(playbook="site.yml"),
                stage=Stage.APPLY,
                keypair=kp,
                ssh_cert_line=cert_line,
                age_key="AGE-SECRET-KEY-1TIMEOUT",
                log_buffer=JobLogBuffer(),
                timeout_seconds=0.4,
                kill_grace_seconds=0.3,
                tmpfs_base=tmpfs_base,
                ansible_bin=str(hang_ansible),
            )
        )
        assert res_timeout.timed_out is True
        assert res_timeout.return_code == -1
        assert list(tmpfs_base.iterdir()) == []

        # Verify spawned child process in the process group was killed (gone or zombie)
        if pid_file.exists():
            import time

            child_pid = int(pid_file.read_text(encoding="utf-8").strip())
            alive = True
            for _ in range(25):
                stat_path = Path(f"/proc/{child_pid}/stat")
                if not stat_path.exists():
                    alive = False
                    break
                stat_text = stat_path.read_text(encoding="utf-8")
                if ") Z " in stat_text:
                    alive = False
                    break
                time.sleep(0.02)
            assert not alive
