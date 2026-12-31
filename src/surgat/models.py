"""Job state machine, stage challenge models, and SSE log buffer."""

from __future__ import annotations

import asyncio
import contextlib
import re
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum

from surgat.crypto import EphemeralKeypair

COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
ONLY_TARGET_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


class JobState(StrEnum):
    """Strict single-use job lifecycle states."""

    PENDING_CHECK = "PENDING_CHECK"
    CHECKING = "CHECKING"
    AWAITING_APPLY = "AWAITING_APPLY"
    APPLYING = "APPLYING"
    DONE = "DONE"
    FAILED = "FAILED"
    EXPIRED = "EXPIRED"
    SUPERSEDED = "SUPERSEDED"


class Stage(StrEnum):
    """Two-stage deployment approval phases."""

    CHECK = "check"
    APPLY = "apply"


ALLOWED_TRANSITIONS: dict[JobState, frozenset[JobState]] = {
    JobState.PENDING_CHECK: frozenset(
        {JobState.CHECKING, JobState.EXPIRED, JobState.SUPERSEDED, JobState.FAILED}
    ),
    JobState.CHECKING: frozenset({JobState.AWAITING_APPLY, JobState.FAILED}),
    JobState.AWAITING_APPLY: frozenset(
        {JobState.APPLYING, JobState.EXPIRED, JobState.SUPERSEDED, JobState.FAILED}
    ),
    JobState.APPLYING: frozenset({JobState.DONE, JobState.FAILED}),
    JobState.DONE: frozenset(),
    JobState.FAILED: frozenset(),
    JobState.EXPIRED: frozenset(),
    JobState.SUPERSEDED: frozenset(),
}

TERMINAL_STATES: frozenset[JobState] = frozenset(
    {JobState.DONE, JobState.FAILED, JobState.EXPIRED, JobState.SUPERSEDED}
)


class StateTransitionError(ValueError):
    """Raised on illegal state transitions, replays, expiries, or lock conflicts."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(slots=True)
class StageChallenge:
    """RAM-only ephemeral keypair + WebAuthn challenge bound to a single approval stage."""

    stage: Stage
    nonce: str
    challenge: bytes
    keypair: EphemeralKeypair | None
    expires_at: float
    consumed: bool = False


@dataclass(frozen=True, slots=True)
class DiffSummary:
    """Read-only summary of Stage 1 (--check --diff) output for notifications and PWA."""

    changed: int
    ok: int
    failed: int
    excerpt: str
    self_update_pending: bool = False


@dataclass(slots=True)
class JobRecord:
    """In-memory job record representing one pinned commit deployment."""

    job_id: str
    repo: str
    branch: str
    scope: str
    commit_sha: str
    commit_message: str
    author: str
    state: JobState
    created_at: float
    updated_at: float
    only: tuple[str, ...] = ()
    suggested_only: tuple[str, ...] = ()
    has_shared_changes: bool = False
    available_targets: tuple[str, ...] = ()
    plan_hash: str | None = None
    diff_summary: DiffSummary | None = None
    active_challenge: StageChallenge | None = None
    error: str | None = None

    def transition(self, new_state: JobState, *, now: float) -> None:
        """Advance state strictly according to ALLOWED_TRANSITIONS."""
        if new_state not in ALLOWED_TRANSITIONS[self.state]:
            raise StateTransitionError(
                "invalid_transition",
                f"cannot transition job {self.job_id} from {self.state} to {new_state}",
            )
        self.state = new_state
        self.updated_at = now


@dataclass(frozen=True, slots=True)
class LogEvent:
    """Single SSE event stored in a job's bounded log ring buffer."""

    seq: int
    event: str  # "log" | "state"
    data: str


class JobLogBuffer:
    """Bounded in-memory log buffer supporting SSE replay and live fan-out."""

    def __init__(self, *, max_events: int = 5000) -> None:
        self._events: deque[LogEvent] = deque(maxlen=max_events)
        self._next_seq = 1
        self._subscribers: set[asyncio.Queue[LogEvent | None]] = set()
        self._closed = False

    def append(self, data: str, *, event: str = "log") -> LogEvent:
        item = LogEvent(seq=self._next_seq, event=event, data=data)
        self._next_seq += 1
        self._events.append(item)
        for q in list(self._subscribers):
            if q.full():
                with contextlib.suppress(asyncio.QueueEmpty):
                    q.get_nowait()
            q.put_nowait(item)
        return item

    def close(self) -> None:
        self._closed = True
        for q in list(self._subscribers):
            if q.full():
                with contextlib.suppress(asyncio.QueueEmpty):
                    q.get_nowait()
            q.put_nowait(None)

    def subscribe(
        self, *, last_event_id: int = 0
    ) -> tuple[list[LogEvent], asyncio.Queue[LogEvent | None] | None]:
        replay = [ev for ev in self._events if ev.seq > last_event_id]
        if self._closed:
            return replay, None
        q: asyncio.Queue[LogEvent | None] = asyncio.Queue(maxsize=1024)
        self._subscribers.add(q)
        return replay, q

    def unsubscribe(self, q: asyncio.Queue[LogEvent | None]) -> None:
        self._subscribers.discard(q)

    def read_logs(self, *, since: int = 0, tail: int = 300) -> tuple[list[str], int, bool, bool]:
        """Return bounded log lines since a cursor for incremental JSON polling."""
        log_events = [ev for ev in self._events if ev.event == "log" and ev.seq > since]
        next_seq = self._next_seq - 1
        truncated = since == 0 and next_seq > len(self._events)
        if since == 0 and len(log_events) > tail:
            log_events = log_events[-tail:]
            truncated = True
        return [ev.data for ev in log_events], next_seq, truncated, self._closed


def validate_commit_sha(commit_sha: str) -> str:
    """Validate that commit_sha is an exact 40-char lowercase hex SHA."""
    normalized = commit_sha.strip().lower()
    if not COMMIT_SHA_RE.match(normalized):
        raise ValueError(f"commit_sha must be a 40-char hex SHA, got {commit_sha!r}")
    return normalized


def validate_only_targets(targets: Iterable[str] | None) -> tuple[str, ...]:
    """Validate, deduplicate, and sort Ansible `only` target names."""
    if targets is None:
        return ()
    cleaned: set[str] = set()
    for raw in targets:
        item = raw.strip()
        if not item:
            continue
        if not ONLY_TARGET_RE.match(item):
            raise ValueError(f"invalid only target {raw!r}: must match {ONLY_TARGET_RE.pattern}")
        cleaned.add(item)
    return tuple(sorted(cleaned))


@dataclass(frozen=True, slots=True)
class StoredPasskey:
    """Persistent WebAuthn passkey public key record (no secrets)."""

    credential_id: bytes
    public_key: bytes
    sign_count: int
    transports: tuple[str, ...]
    label: str
    created_at: float
    prf_supported: bool = False


@dataclass(slots=True)
class JobRuntime:
    """Container pairing a JobRecord with its SSE log buffer."""

    record: JobRecord
    logs: JobLogBuffer = field(default_factory=JobLogBuffer)
