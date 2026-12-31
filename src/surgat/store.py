"""Persistent SQLite passkey store (zero standing secrets) and RAM-only job state store."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import secrets
import sqlite3
import time
from collections.abc import Callable, Iterator
from pathlib import Path

from surgat.crypto import (
    EphemeralKeypair,
    compute_plan_hash,
    derive_apply_challenge,
    derive_check_challenge,
    generate_ephemeral_ed25519,
)
from surgat.models import (
    DiffSummary,
    JobRecord,
    JobRuntime,
    JobState,
    Stage,
    StageChallenge,
    StateTransitionError,
    StoredPasskey,
    validate_commit_sha,
    validate_only_targets,
)


def _hash_enroll_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


class PersistentPasskeyStore:
    """SQLite store holding ONLY WebAuthn passkey public keys and single-use enroll token hashes."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self._db_path, timeout=5.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA busy_timeout=5000")
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS passkeys (
                    credential_id BLOB PRIMARY KEY,
                    public_key BLOB NOT NULL,
                    sign_count INTEGER NOT NULL,
                    transports TEXT NOT NULL,
                    label TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    prf_supported INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS enroll_tokens (
                    token_hash TEXT PRIMARY KEY,
                    label TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    consumed INTEGER NOT NULL DEFAULT 0
                );
                """
            )

    def list_passkeys(self) -> list[StoredPasskey]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT credential_id, public_key, sign_count, transports, label, "
                "created_at, prf_supported FROM passkeys ORDER BY created_at ASC"
            ).fetchall()
        return [
            StoredPasskey(
                credential_id=bytes(r["credential_id"]),
                public_key=bytes(r["public_key"]),
                sign_count=int(r["sign_count"]),
                transports=tuple(json.loads(r["transports"])),
                label=str(r["label"]),
                created_at=float(r["created_at"]),
                prf_supported=bool(r["prf_supported"]),
            )
            for r in rows
        ]

    def get_passkey(self, credential_id: bytes) -> StoredPasskey | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT credential_id, public_key, sign_count, transports, label, "
                "created_at, prf_supported FROM passkeys WHERE credential_id = ?",
                (credential_id,),
            ).fetchone()
        if row is None:
            return None
        return StoredPasskey(
            credential_id=bytes(row["credential_id"]),
            public_key=bytes(row["public_key"]),
            sign_count=int(row["sign_count"]),
            transports=tuple(json.loads(row["transports"])),
            label=str(row["label"]),
            created_at=float(row["created_at"]),
            prf_supported=bool(row["prf_supported"]),
        )

    def add_passkey(self, passkey: StoredPasskey) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO passkeys (credential_id, public_key, sign_count, transports, "
                "label, created_at, prf_supported) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    passkey.credential_id,
                    passkey.public_key,
                    passkey.sign_count,
                    json.dumps(list(passkey.transports)),
                    passkey.label,
                    passkey.created_at,
                    1 if passkey.prf_supported else 0,
                ),
            )

    def update_sign_count(self, credential_id: bytes, new_sign_count: int) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE passkeys SET sign_count = ? WHERE credential_id = ?",
                (new_sign_count, credential_id),
            )

    def delete_passkey(self, credential_id: bytes) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM passkeys WHERE credential_id = ?", (credential_id,))
            return cur.rowcount > 0

    def create_enroll_token(
        self,
        *,
        label: str = "operator",
        ttl_seconds: int = 600,
        now: float | None = None,
    ) -> str:
        raw_token = secrets.token_urlsafe(32)
        expires_at = (time.time() if now is None else now) + ttl_seconds
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO enroll_tokens (token_hash, label, expires_at, consumed) "
                "VALUES (?, ?, ?, 0)",
                (_hash_enroll_token(raw_token), label, expires_at),
            )
        return raw_token

    def peek_enroll_token(self, raw_token: str, *, now: float | None = None) -> str | None:
        """Return token label if token exists, is unconsumed, and not expired."""
        current = time.time() if now is None else now
        with self._connect() as conn:
            row = conn.execute(
                "SELECT label, expires_at, consumed FROM enroll_tokens WHERE token_hash = ?",
                (_hash_enroll_token(raw_token),),
            ).fetchone()
        if row is None or int(row["consumed"]) != 0 or float(row["expires_at"]) <= current:
            return None
        return str(row["label"])

    def consume_enroll_token(self, raw_token: str, *, now: float | None = None) -> str | None:
        """Atomically consume a valid enrollment token and return its label, else None."""
        current = time.time() if now is None else now
        token_hash = _hash_enroll_token(raw_token)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT label, expires_at, consumed FROM enroll_tokens WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
            if row is None or int(row["consumed"]) != 0 or float(row["expires_at"]) <= current:
                return None
            cur = conn.execute(
                "UPDATE enroll_tokens SET consumed = 1 "
                "WHERE token_hash = ? AND consumed = 0 AND expires_at > ?",
                (token_hash, current),
            )
            if cur.rowcount != 1:
                return None
            return str(row["label"])


class InMemoryJobStore:
    """RAM-only job store (30m approval TTL; process restart fails closed)."""

    def __init__(
        self,
        *,
        approval_ttl_seconds: int = 1800,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._approval_ttl_seconds = approval_ttl_seconds
        self._clock = clock or time.time
        self._state_lock = asyncio.Lock()
        self.run_lock = asyncio.Lock()
        self._jobs: dict[str, JobRuntime] = {}

    def _now(self, now: float | None) -> float:
        return self._clock() if now is None else now

    async def create_job(
        self,
        *,
        repo: str,
        branch: str,
        scope: str,
        commit_sha: str,
        commit_message: str = "",
        author: str = "",
        only: tuple[str, ...] = (),
        suggested_only: tuple[str, ...] = (),
        has_shared_changes: bool = False,
        available_targets: tuple[str, ...] = (),
        now: float | None = None,
    ) -> tuple[JobRecord, list[JobRecord]]:
        """Create a PENDING_CHECK job and supersede any prior PENDING_CHECK for (repo, scope)."""
        pinned_sha = validate_commit_sha(commit_sha)
        normalized_only = validate_only_targets(only)
        normalized_suggested = validate_only_targets(suggested_only)
        normalized_available = validate_only_targets(available_targets)
        current = self._now(now)
        superseded: list[JobRecord] = []

        async with self._state_lock:
            for rt in self._jobs.values():
                rec = rt.record
                if rec.repo == repo and rec.scope == scope and rec.state == JobState.PENDING_CHECK:
                    rec.transition(JobState.SUPERSEDED, now=current)
                    if rec.active_challenge is not None:
                        rec.active_challenge.consumed = True
                        rec.active_challenge.keypair = None
                    superseded.append(rec)

            job_id = secrets.token_urlsafe(12)
            nonce = secrets.token_urlsafe(16)
            keypair = generate_ephemeral_ed25519()
            challenge = derive_check_challenge(
                job_id, pinned_sha, scope, keypair.public_key_ssh, nonce, only=normalized_only
            )
            record = JobRecord(
                job_id=job_id,
                repo=repo,
                branch=branch,
                scope=scope,
                commit_sha=pinned_sha,
                commit_message=commit_message,
                author=author,
                state=JobState.PENDING_CHECK,
                created_at=current,
                updated_at=current,
                only=normalized_only,
                suggested_only=normalized_suggested,
                has_shared_changes=has_shared_changes,
                available_targets=normalized_available,
                active_challenge=StageChallenge(
                    stage=Stage.CHECK,
                    nonce=nonce,
                    challenge=challenge,
                    keypair=keypair,
                    expires_at=current + self._approval_ttl_seconds,
                ),
            )
            self._jobs[job_id] = JobRuntime(record=record)
            return record, superseded

    def get_runtime(self, job_id: str) -> JobRuntime | None:
        return self._jobs.get(job_id)

    def list_jobs(self) -> list[JobRecord]:
        return sorted(
            (rt.record for rt in self._jobs.values()),
            key=lambda r: r.created_at,
            reverse=True,
        )

    async def claim_stage_for_execution(
        self,
        job_id: str,
        stage: Stage,
        *,
        expected_plan_hash: str | None = None,
        now: float | None = None,
    ) -> tuple[JobRecord, EphemeralKeypair, bytes]:
        """Atomically consume a pending stage challenge and transition to CHECKING / APPLYING."""
        current = self._now(now)
        async with self._state_lock:
            rt = self._jobs.get(job_id)
            if rt is None:
                raise KeyError(f"unknown job {job_id!r}")
            rec = rt.record

            expected_state = (
                JobState.PENDING_CHECK if stage == Stage.CHECK else JobState.AWAITING_APPLY
            )
            next_state = JobState.CHECKING if stage == Stage.CHECK else JobState.APPLYING

            if rec.state != expected_state:
                raise StateTransitionError(
                    "invalid_state",
                    f"job {job_id} is in state {rec.state}, expected {expected_state}",
                )

            ch = rec.active_challenge
            if ch is None or ch.consumed or ch.keypair is None:
                raise StateTransitionError("already_consumed", "stage challenge already consumed")

            if ch.stage != stage:
                raise StateTransitionError(
                    "stage_mismatch", f"active stage is {ch.stage}, requested {stage}"
                )

            if current > ch.expires_at:
                ch.consumed = True
                ch.keypair = None
                rec.transition(JobState.EXPIRED, now=current)
                raise StateTransitionError("expired", f"job {job_id} approval expired")

            if (
                stage == Stage.APPLY
                and expected_plan_hash is not None
                and rec.plan_hash != expected_plan_hash
            ):
                raise StateTransitionError(
                    "plan_hash_mismatch",
                    "submitted plan_hash does not match Stage 1 plan_hash",
                )

            if self.run_lock.locked():
                raise StateTransitionError(
                    "concurrent_run", "another Ansible deployment is currently active"
                )

            # Acquire run_lock atomically under _state_lock (non-blocking since locked() is False)
            await self.run_lock.acquire()

            # Single-use atomic consume + keypair extraction
            ch.consumed = True
            keypair = ch.keypair
            ch.keypair = None
            rec.transition(next_state, now=current)
            return rec, keypair, ch.challenge

    def release_run_lock(self) -> None:
        """Release the global execution lock if currently held."""
        if self.run_lock.locked():
            self.run_lock.release()

    async def complete_check_stage(
        self,
        job_id: str,
        raw_diff: str,
        diff_summary: DiffSummary,
        *,
        now: float | None = None,
    ) -> JobRecord:
        """Transition CHECKING -> AWAITING_APPLY with a brand-new Stage 2 ephemeral keypair."""
        current = self._now(now)
        async with self._state_lock:
            rt = self._jobs.get(job_id)
            if rt is None:
                raise KeyError(f"unknown job {job_id!r}")
            rec = rt.record
            plan_hash = compute_plan_hash(rec.commit_sha, rec.scope, raw_diff, only=rec.only)

            nonce = secrets.token_urlsafe(16)
            keypair_2 = generate_ephemeral_ed25519()
            challenge_2 = derive_apply_challenge(
                rec.job_id,
                rec.commit_sha,
                rec.scope,
                plan_hash,
                keypair_2.public_key_ssh,
                nonce,
                only=rec.only,
            )

            rec.transition(JobState.AWAITING_APPLY, now=current)
            rec.plan_hash = plan_hash
            rec.diff_summary = diff_summary
            rec.active_challenge = StageChallenge(
                stage=Stage.APPLY,
                nonce=nonce,
                challenge=challenge_2,
                keypair=keypair_2,
                expires_at=current + self._approval_ttl_seconds,
            )
            return rec

    async def complete_apply_stage(self, job_id: str, *, now: float | None = None) -> JobRecord:
        """Transition APPLYING -> DONE."""
        current = self._now(now)
        async with self._state_lock:
            rt = self._jobs.get(job_id)
            if rt is None:
                raise KeyError(f"unknown job {job_id!r}")
            rec = rt.record
            rec.transition(JobState.DONE, now=current)
            if rec.active_challenge is not None:
                rec.active_challenge.keypair = None
            return rec

    async def fail_job(self, job_id: str, error: str, *, now: float | None = None) -> JobRecord:
        """Transition job -> FAILED and wipe any remaining ephemeral keypair."""
        current = self._now(now)
        async with self._state_lock:
            rt = self._jobs.get(job_id)
            if rt is None:
                raise KeyError(f"unknown job {job_id!r}")
            rec = rt.record
            rec.transition(JobState.FAILED, now=current)
            if rec.active_challenge is not None:
                rec.active_challenge.consumed = True
                rec.active_challenge.keypair = None
            rec.error = error
            return rec

    async def sweep_expired(self, *, now: float | None = None) -> list[JobRecord]:
        """Transition all expired pending approvals to EXPIRED and wipe their keypairs."""
        current = self._now(now)
        expired: list[JobRecord] = []
        async with self._state_lock:
            for rt in self._jobs.values():
                rec = rt.record
                ch = rec.active_challenge
                if (
                    rec.state in {JobState.PENDING_CHECK, JobState.AWAITING_APPLY}
                    and ch is not None
                    and current > ch.expires_at
                ):
                    ch.consumed = True
                    ch.keypair = None
                    rec.transition(JobState.EXPIRED, now=current)
                    expired.append(rec)
        return expired
