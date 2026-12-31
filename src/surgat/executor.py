"""Ephemeral Ansible executor with per-job tmpfs, ssh-agent, SOPS env, and timeout killpg."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from surgat.config import ScopeConfig
from surgat.crypto import EphemeralKeypair
from surgat.models import (
    ONLY_TARGET_RE,
    DiffSummary,
    JobLogBuffer,
    Stage,
    validate_commit_sha,
    validate_only_targets,
)

RECAP_LINE_RE = re.compile(
    r"ok=(?P<ok>\d+)\s+changed=(?P<changed>\d+)\s+unreachable=(?P<unreachable>\d+)\s+"
    r"failed=(?P<failed>\d+)"
)
SELF_UPDATE_MARKER = "SURGAT_SELF_UPDATE_PENDING:"

NAMED_ONLY_ROLES: frozenset[str] = frozenset(
    {
        "base",
        "podman",
        "cdi",
        "corral_worker",
        "ollama",
        "dev_box",
        "dev_desktop",
        "idlehands",
        "nas_infra",
        "nas_users",
        "nas_logs",
        "nas_docker_auth",
        "nas_snapshots",
        "nas_corral_worker",
    }
)


@dataclass(frozen=True, slots=True)
class CommitInspection:
    """Authoritative git-derived target classification for a pinned commit."""

    suggested_only: tuple[str, ...]
    has_shared_changes: bool
    available_targets: tuple[str, ...]
    self_service_changed: bool = False


class ExecutionError(RuntimeError):
    """Raised when git fetch/checkout, ssh-agent setup, or ansible-playbook execution fails."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    """Outcome of one ephemeral Stage 1 (check) or Stage 2 (apply) run."""

    return_code: int
    timed_out: bool
    raw_output: str
    diff_summary: DiffSummary


def _format_openssh_private_key(keypair: EphemeralKeypair) -> bytes:
    priv = Ed25519PrivateKey.from_private_bytes(keypair.private_key_bytes)
    return priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.OpenSSH,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _wipe_and_unlink(path: Path) -> None:
    if not path.exists():
        return
    try:
        size = path.stat().st_size
        if size > 0:
            with path.open("r+b") as fh:
                fh.write(b"\x00" * size)
                fh.flush()
    finally:
        path.unlink(missing_ok=True)


def _redact(line: str, secrets_to_mask: tuple[str, ...]) -> str:
    masked = line
    for secret in secrets_to_mask:
        if secret and secret in masked:
            masked = masked.replace(secret, "[REDACTED]")
    return masked


def parse_ansible_summary(output: str, *, max_excerpt_chars: int = 1200) -> DiffSummary:
    """Parse Ansible PLAY RECAP counts and extract a bounded read-only diff excerpt."""
    ok_total = 0
    changed_total = 0
    failed_total = 0
    for match in RECAP_LINE_RE.finditer(output):
        ok_total += int(match.group("ok"))
        changed_total += int(match.group("changed"))
        failed_total += int(match.group("failed")) + int(match.group("unreachable"))

    self_update_pending = SELF_UPDATE_MARKER in output
    interesting: list[str] = []
    for line in output.splitlines():
        stripped = line.strip()
        prefixes = ("changed:", "failed:", "fatal:", "TASK [", "--- ", "+++ ", "+", "-")
        if stripped.startswith(prefixes) or SELF_UPDATE_MARKER in stripped:
            interesting.append(line)
    excerpt_src = "\n".join(interesting) if interesting else output
    if len(excerpt_src) > max_excerpt_chars:
        excerpt = excerpt_src[:max_excerpt_chars] + "\n... [truncated]"
    else:
        excerpt = excerpt_src
    return DiffSummary(
        changed=changed_total,
        ok=ok_total,
        failed=failed_total,
        excerpt=excerpt,
        self_update_pending=self_update_pending,
    )


PINS_FILE_PATH = "inventory/group_vars/all/pins.yml"
PINS_APP_RE = re.compile(r"^  (?P<app>[a-z0-9_]+):\s*(?:#.*)?$")
PINS_ENTRY_RE = re.compile(r"^    (?P<key>[a-z0-9_]+):\s+(?P<val>[^#]+?)(?:\s+#.*)?$")


def _parse_pins_sections(text: str) -> dict[str, dict[str, str]] | None:
    """Parse top-level `pins.<app>.<key>` entries; returns None on unexpected structure."""
    sections: dict[str, dict[str, str]] = {}
    in_pins = False
    current_app: str | None = None
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not line.startswith(" "):
            if line.startswith("pins:"):
                in_pins = True
                current_app = None
                continue
            return None
        if not in_pins:
            return None
        m_app = PINS_APP_RE.match(line)
        if m_app:
            current_app = m_app.group("app")
            sections.setdefault(current_app, {})
            continue
        m_entry = PINS_ENTRY_RE.match(line)
        if m_entry and current_app is not None:
            sections[current_app][m_entry.group("key")] = m_entry.group("val").strip()
            continue
        return None
    return sections if in_pins else None


def diff_pins_yaml_apps(
    before_text: str | None,
    after_text: str | None,
    *,
    available_services: Iterable[str] = (),
) -> set[str] | None:
    """Return service names whose entries changed in pins.yml, or None to fail safe."""
    if before_text is None or after_text is None:
        return None
    before_map = _parse_pins_sections(before_text)
    after_map = _parse_pins_sections(after_text)
    if before_map is None or after_map is None:
        return None

    services_set = set(validate_only_targets(available_services))
    changed: set[str] = set()
    for app in set(before_map) | set(after_map):
        if before_map.get(app) != after_map.get(app):
            hyphenated = app.replace("_", "-")
            if app in services_set:
                changed.add(app)
            elif hyphenated in services_set:
                changed.add(hyphenated)
            elif ONLY_TARGET_RE.match(app):
                changed.add(app)
            else:
                return None
    return changed


def classify_changed_paths(
    changed_paths: Iterable[str],
    *,
    available_services: Iterable[str] = (),
    self_service: str | None = None,
    pins_changed_apps: Iterable[str] | None = None,
) -> CommitInspection:
    """Map changed repo paths to deterministic `only` targets; fail safe on shared files."""
    services_set = set(validate_only_targets(available_services))
    suggested: set[str] = set()
    has_shared = False
    self_changed = False
    saw_any = False

    for raw_path in changed_paths:
        path = raw_path.strip().lstrip("./")
        if not path:
            continue
        saw_any = True
        parts = path.split("/")
        if path == PINS_FILE_PATH and pins_changed_apps is not None:
            for app in validate_only_targets(pins_changed_apps):
                if self_service and app == self_service:
                    self_changed = True
                else:
                    suggested.add(app)
        elif len(parts) >= 2 and parts[0] == "services" and ONLY_TARGET_RE.match(parts[1]):
            svc = parts[1]
            if self_service and svc == self_service:
                self_changed = True
            else:
                suggested.add(svc)
        elif (
            len(parts) >= 2
            and parts[0] == "roles"
            and ONLY_TARGET_RE.match(parts[1])
            and (parts[1] in NAMED_ONLY_ROLES or parts[1] in services_set)
        ):
            role_name = parts[1]
            if self_service and role_name == self_service:
                self_changed = True
            else:
                suggested.add(role_name)
        else:
            has_shared = True

    if not saw_any:
        has_shared = True

    return CommitInspection(
        suggested_only=tuple(sorted(suggested)),
        has_shared_changes=has_shared,
        available_targets=tuple(sorted(services_set)),
        self_service_changed=self_changed,
    )


async def inspect_commit_targets(
    repo_url: str,
    commit_sha: str,
    *,
    before_sha: str | None = None,
    git_token: str | None = None,
    self_service: str | None = None,
) -> CommitInspection:
    """Fetch commit read-only to discover available services and changed targets."""
    pinned_sha = validate_commit_sha(commit_sha)
    scratch = Path(tempfile.mkdtemp(prefix="surgat-inspect-"))
    try:
        await _run_git(["init", "-q"], cwd=scratch, git_token=git_token)
        await _run_git(["remote", "add", "origin", repo_url], cwd=scratch, git_token=git_token)
        try:
            await _run_git(
                ["fetch", "--depth", "1", "origin", pinned_sha],
                cwd=scratch,
                git_token=git_token,
            )
        except ExecutionError:
            await _run_git(["fetch", "origin"], cwd=scratch, git_token=git_token)

        # Discover services/*/service.yml at pinned_sha without checking out working tree
        ls_tree = await _run_git(
            ["ls-tree", "-r", "--name-only", pinned_sha, "services"],
            cwd=scratch,
            git_token=git_token,
        )
        available_services = {
            parts[1]
            for line in ls_tree.splitlines()
            if len(parts := line.strip().split("/")) == 3
            and parts[0] == "services"
            and parts[2] == "service.yml"
            and ONLY_TARGET_RE.match(parts[1])
        }

        changed_paths: list[str] = []
        if before_sha and before_sha != "0" * 40:
            clean_before = validate_commit_sha(before_sha)
            try:
                await _run_git(
                    ["fetch", "--depth", "1", "origin", clean_before],
                    cwd=scratch,
                    git_token=git_token,
                )
                diff_out = await _run_git(
                    ["diff", "--name-only", clean_before, pinned_sha],
                    cwd=scratch,
                    git_token=git_token,
                )
                changed_paths = [ln for ln in diff_out.splitlines() if ln.strip()]
            except ExecutionError:
                changed_paths = []
        else:
            diff_out = await _run_git(
                ["diff-tree", "--no-commit-id", "--name-only", "-r", pinned_sha],
                cwd=scratch,
                git_token=git_token,
            )
            changed_paths = [ln for ln in diff_out.splitlines() if ln.strip()]

        pins_changed_apps: set[str] | None = None
        if PINS_FILE_PATH in changed_paths and before_sha and before_sha != "0" * 40:
            try:
                before_pins = await _run_git(
                    ["show", f"{validate_commit_sha(before_sha)}:{PINS_FILE_PATH}"],
                    cwd=scratch,
                    git_token=git_token,
                )
                after_pins = await _run_git(
                    ["show", f"{pinned_sha}:{PINS_FILE_PATH}"],
                    cwd=scratch,
                    git_token=git_token,
                )
                pins_changed_apps = diff_pins_yaml_apps(
                    before_pins, after_pins, available_services=available_services
                )
            except ExecutionError:
                pins_changed_apps = None

        return classify_changed_paths(
            changed_paths,
            available_services=available_services,
            self_service=self_service,
            pins_changed_apps=pins_changed_apps,
        )
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def _git_env(git_token: str | None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in {"SSH_AUTH_SOCK", "SOPS_AGE_KEY"}}
    env["GIT_TERMINAL_PROMPT"] = "0"
    if git_token:
        import base64

        basic = base64.b64encode(f"x-access-token:{git_token}".encode()).decode("ascii")
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = "http.extraHeader"
        env["GIT_CONFIG_VALUE_0"] = f"Authorization: Basic {basic}"
    return env


async def _run_git(
    args: list[str],
    *,
    cwd: Path,
    git_token: str | None = None,
    timeout: float = 60.0,
) -> str:
    proc = await asyncio.create_subprocess_exec(
        "git",
        *args,
        cwd=str(cwd),
        env=_git_env(git_token),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except TimeoutError as exc:
        proc.kill()
        await proc.wait()
        raise ExecutionError("git_timeout", f"git {' '.join(args[:2])} timed out") from exc
    if proc.returncode != 0:
        err = _redact(stderr_b.decode("utf-8", errors="replace").strip(), (git_token or "",))
        raise ExecutionError("git_failed", f"git {args[0]} failed: {err}")
    return stdout_b.decode("utf-8", errors="replace").strip()


async def resolve_remote_ref(
    repo_url: str,
    ref: str,
    *,
    git_token: str | None = None,
) -> tuple[str, str, str]:
    """Fetch a ref read-only into a scratch dir and return (commit_sha, message, author)."""
    scratch = Path(tempfile.mkdtemp(prefix="surgat-resolve-"))
    try:
        await _run_git(["init", "-q"], cwd=scratch, git_token=git_token)
        await _run_git(["remote", "add", "origin", repo_url], cwd=scratch, git_token=git_token)
        await _run_git(["fetch", "--depth", "1", "origin", ref], cwd=scratch, git_token=git_token)
        sha = validate_commit_sha(
            await _run_git(["rev-parse", "FETCH_HEAD"], cwd=scratch, git_token=git_token)
        )
        msg = await _run_git(
            ["log", "-1", "--pretty=%s", "FETCH_HEAD"], cwd=scratch, git_token=git_token
        )
        author = await _run_git(
            ["log", "-1", "--pretty=%an", "FETCH_HEAD"], cwd=scratch, git_token=git_token
        )
        return sha, msg, author
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


async def checkout_detached_commit(
    repo_url: str,
    commit_sha: str,
    dest_dir: Path,
    *,
    git_token: str | None = None,
) -> None:
    """Checkout an exact 40-char commit_sha into dest_dir and verify HEAD matches."""
    pinned_sha = validate_commit_sha(commit_sha)
    dest_dir.mkdir(parents=True, exist_ok=True)
    await _run_git(["init", "-q"], cwd=dest_dir, git_token=git_token)
    await _run_git(["remote", "add", "origin", repo_url], cwd=dest_dir, git_token=git_token)
    try:
        await _run_git(
            ["fetch", "--depth", "1", "origin", pinned_sha],
            cwd=dest_dir,
            git_token=git_token,
        )
    except ExecutionError:
        await _run_git(["fetch", "origin"], cwd=dest_dir, git_token=git_token)
    await _run_git(["checkout", "--detach", pinned_sha], cwd=dest_dir, git_token=git_token)
    actual_head = validate_commit_sha(
        await _run_git(["rev-parse", "HEAD"], cwd=dest_dir, git_token=git_token)
    )
    if actual_head != pinned_sha:
        raise ExecutionError("sha_mismatch", f"checked out {actual_head}, expected {pinned_sha}")


def _pick_tmpfs_root(preferred: Path | None) -> Path:
    if preferred is not None:
        return preferred
    shm = Path("/dev/shm")
    if shm.is_dir() and os.access(shm, os.W_OK | os.X_OK):
        return shm
    return Path(tempfile.gettempdir())


async def _terminate_process_group(proc: asyncio.subprocess.Process, grace_seconds: float) -> None:
    if proc.returncode is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        await asyncio.wait_for(proc.wait(), timeout=grace_seconds)
    except TimeoutError:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        await proc.wait()


async def execute_ansible_stage(
    *,
    job_id: str,
    repo_url: str,
    commit_sha: str,
    scope: ScopeConfig,
    stage: Stage,
    keypair: EphemeralKeypair,
    ssh_cert_line: str,
    age_key: str,
    log_buffer: JobLogBuffer,
    only: tuple[str, ...] = (),
    skip_self: str | None = None,
    known_hosts_path: Path | None = None,
    git_token: str | None = None,
    timeout_seconds: float = 1200.0,
    kill_grace_seconds: float = 15.0,
    tmpfs_base: Path | None = None,
    ansible_bin: str = "ansible-playbook",
) -> ExecutionResult:
    """Run ansible-playbook for Stage 1 or Stage 2 with ephemeral tmpfs/ssh-agent/SOPS cleanup."""
    if known_hosts_path is not None and not known_hosts_path.is_file():
        raise ExecutionError(
            "missing_known_hosts", f"configured known_hosts file not found: {known_hosts_path}"
        )

    tmpfs_root = _pick_tmpfs_root(tmpfs_base)
    tmpfs_dir = tmpfs_root / f"sg-{secrets.token_hex(6)}"
    checkout_dir = Path(tempfile.mkdtemp(prefix=f"surgat-work-{job_id[:8]}-"))
    agent_proc: asyncio.subprocess.Process | None = None
    secrets_to_mask = (age_key, git_token or "")

    try:
        tmpfs_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
        os.chmod(tmpfs_dir, 0o700)

        agent_sock = tmpfs_dir / "a.sock"
        agent_proc = await asyncio.create_subprocess_exec(
            "ssh-agent",
            "-D",
            "-a",
            str(agent_sock),
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )

        # Wait briefly for agent socket creation
        for _ in range(50):
            if agent_sock.exists():
                break
            if agent_proc.returncode is not None:
                break
            await asyncio.sleep(0.02)
        if not agent_sock.exists():
            err_detail = ""
            if agent_proc.stderr is not None and agent_proc.returncode is not None:
                raw_err = await agent_proc.stderr.read()
                err_detail = raw_err.decode("utf-8", errors="replace").strip()
            raise ExecutionError(
                "ssh_agent_failed",
                f"ssh-agent failed to create socket ({agent_sock}): {err_detail}",
            )

        priv_key_path = tmpfs_dir / "id_ed25519"
        cert_for_add_path = tmpfs_dir / "id_ed25519-cert.pub"
        retained_cert_path = tmpfs_dir / "cert.pub"

        priv_pem = _format_openssh_private_key(keypair)
        try:
            fd = os.open(priv_key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(priv_pem)
            cert_for_add_path.write_text(ssh_cert_line.strip() + "\n", encoding="utf-8")
            os.chmod(cert_for_add_path, 0o600)

            add_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "SSH_AUTH_SOCK": str(agent_sock),
            }
            add_proc = await asyncio.create_subprocess_exec(
                "ssh-add",
                str(priv_key_path),
                env=add_env,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            _, add_err = await asyncio.wait_for(add_proc.communicate(), timeout=10.0)
            if add_proc.returncode != 0:
                raise ExecutionError(
                    "ssh_add_failed",
                    f"ssh-add failed: {add_err.decode('utf-8', errors='replace').strip()}",
                )
            # Retain ONLY the non-secret public cert.pub for explicit IdentityFile
            cert_for_add_path.rename(retained_cert_path)
        finally:
            # Wipe private key immediately before checkout/ansible execution
            _wipe_and_unlink(priv_key_path)
            priv_pem = b""

        log_buffer.append(f"[surgat] checking out {commit_sha[:12]} ({scope.playbook})")
        await checkout_detached_commit(repo_url, commit_sha, checkout_dir, git_token=git_token)

        ssh_args_parts = [
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            f"IdentityFile={shlex.quote(str(retained_cert_path))}",
        ]
        if known_hosts_path is not None:
            ssh_args_parts.extend(
                [
                    "-o",
                    "StrictHostKeyChecking=yes",
                    "-o",
                    f"UserKnownHostsFile={shlex.quote(str(known_hosts_path))}",
                ]
            )
        ansible_ssh_args = " ".join(ssh_args_parts)

        cmd = [ansible_bin, scope.playbook]
        if scope.inventory:
            cmd.extend(["-i", scope.inventory])
        if stage == Stage.CHECK:
            cmd.extend(["--check", "--diff"])
        cmd.extend(scope.extra_args)

        normalized_only = validate_only_targets(only)
        extra_vars: dict[str, object] = {}
        if normalized_only:
            extra_vars["only"] = list(normalized_only)
        if skip_self:
            extra_vars["skip_self"] = validate_only_targets([skip_self])[0]
        if extra_vars:
            cmd.extend(["-e", json.dumps(extra_vars, separators=(",", ":"))])

        child_env = {
            k: v
            for k, v in os.environ.items()
            if k not in {"SSH_AUTH_SOCK", "SOPS_AGE_KEY", "ANSIBLE_SSH_ARGS"}
        }
        child_env["SSH_AUTH_SOCK"] = str(agent_sock)
        child_env["ANSIBLE_SSH_ARGS"] = ansible_ssh_args
        child_env["SOPS_AGE_KEY"] = age_key
        child_env["ANSIBLE_FORCE_COLOR"] = "0"
        child_env["PYTHONUNBUFFERED"] = "1"

        only_label = ",".join(normalized_only) if normalized_only else "all"
        log_buffer.append(f"[surgat] starting {stage.value} run (only={only_label})")
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=str(checkout_dir),
            env=child_env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            start_new_session=True,
        )

        output_lines: list[str] = []
        timed_out = False

        async def _pump_stdout() -> None:
            assert proc.stdout is not None
            while True:
                raw_line = await proc.stdout.readline()
                if not raw_line:
                    break
                text = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                safe_line = _redact(text, secrets_to_mask)
                output_lines.append(safe_line)
                log_buffer.append(safe_line)

        pump_task = asyncio.create_task(_pump_stdout())
        try:
            await asyncio.wait_for(proc.wait(), timeout=timeout_seconds)
        except TimeoutError:
            timed_out = True
            log_buffer.append(
                f"[surgat] wall-clock timeout ({timeout_seconds:.0f}s) exceeded; "
                "sending SIGTERM to process group"
            )
            await _terminate_process_group(proc, kill_grace_seconds)
        finally:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(pump_task, timeout=5.0)
            if not pump_task.done():
                pump_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await pump_task

        return_code = -1 if timed_out else int(proc.returncode or 0)
        raw_output = "\n".join(output_lines)
        summary = parse_ansible_summary(raw_output)
        return ExecutionResult(
            return_code=return_code,
            timed_out=timed_out,
            raw_output=raw_output,
            diff_summary=summary,
        )
    finally:
        # Guaranteed cleanup: kill ssh-agent, wipe tmpfs dir, remove checkout dir
        if agent_proc is not None:
            await _terminate_process_group(agent_proc, grace_seconds=2.0)
        if tmpfs_dir.exists():
            shutil.rmtree(tmpfs_dir, ignore_errors=False)
        shutil.rmtree(checkout_dir, ignore_errors=True)
