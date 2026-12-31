"""Inbound Forgejo push webhook verification and outbound hermes-bridge notifications."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import httpx

from surgat.models import JobRecord, validate_commit_sha

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class ForgejoPushEvent:
    """Validated push metadata extracted from a Forgejo push webhook."""

    repo: str
    branch: str
    commit_sha: str
    commit_message: str
    author: str
    before_sha: str | None = None


def verify_forgejo_signature(
    raw_body: bytes,
    signature_header: str | None,
    secret: str,
) -> bool:
    """Verify Forgejo HMAC-SHA256 webhook signature in constant time (fails closed)."""
    if not secret or not signature_header:
        return False
    provided = signature_header.strip()
    if provided.startswith("sha256="):
        provided = provided[len("sha256=") :]
    expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, provided.lower())


def parse_forgejo_push(
    payload: dict[str, Any],
    *,
    expected_branch: str,
    default_repo_name: str,
) -> ForgejoPushEvent | None:
    """Parse a Forgejo push payload; returns None for ignored branches or branch deletions."""
    if payload.get("deleted") is True:
        return None
    ref = str(payload.get("ref", ""))
    if ref != f"refs/heads/{expected_branch}":
        return None
    after = str(payload.get("after", "")).strip().lower()
    if after == "0" * 40:
        return None
    commit_sha = validate_commit_sha(after)

    raw_before = str(payload.get("before", "")).strip().lower()
    before_sha: str | None = None
    if raw_before and raw_before != "0" * 40:
        try:
            before_sha = validate_commit_sha(raw_before)
        except ValueError:
            before_sha = None

    repo_obj = payload.get("repository")
    repo_name = (
        str(repo_obj.get("full_name", default_repo_name))
        if isinstance(repo_obj, dict)
        else default_repo_name
    )

    head_commit = payload.get("head_commit")
    message = ""
    author = ""
    if isinstance(head_commit, dict):
        raw_msg = head_commit.get("message")
        message = str(raw_msg).splitlines()[0] if raw_msg else ""
        hc_author = head_commit.get("author")
        if isinstance(hc_author, dict):
            author = str(hc_author.get("name") or hc_author.get("username") or "")
    if not author:
        pusher = payload.get("pusher")
        if isinstance(pusher, dict):
            author = str(pusher.get("username") or pusher.get("full_name") or "")

    return ForgejoPushEvent(
        repo=repo_name,
        branch=expected_branch,
        commit_sha=commit_sha,
        commit_message=message,
        author=author,
        before_sha=before_sha,
    )


def _iso_utc(ts: float | None) -> str | None:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, tz=UTC).isoformat().replace("+00:00", "Z")


def build_notification_payload(
    event: str,
    job: JobRecord,
    *,
    origin: str,
    timestamp: float | None = None,
) -> dict[str, Any]:
    """Build the read-only hermes-bridge webhook JSON payload (never includes secrets)."""
    expires_at = job.active_challenge.expires_at if job.active_challenge is not None else None
    diff_summary = None
    if job.diff_summary is not None:
        diff_summary = {
            "changed": job.diff_summary.changed,
            "ok": job.diff_summary.ok,
            "failed": job.diff_summary.failed,
            "excerpt": job.diff_summary.excerpt,
            "self_update_pending": job.diff_summary.self_update_pending,
        }
    return {
        "event": event,
        "job_id": job.job_id,
        "repo": job.repo,
        "branch": job.branch,
        "scope": job.scope,
        "only": list(job.only),
        "suggested_only": list(job.suggested_only),
        "has_shared_changes": job.has_shared_changes,
        "commit_sha": job.commit_sha,
        "commit_short": job.commit_sha[:8],
        "commit_message": job.commit_message,
        "author": job.author,
        "state": job.state.value,
        "plan_hash": job.plan_hash,
        "diff_summary": diff_summary,
        "approve_url": f"{origin.rstrip('/')}/#/jobs/{job.job_id}",
        "expires_at": _iso_utc(expires_at),
        "timestamp": _iso_utc(timestamp if timestamp is not None else job.updated_at),
    }


class NotificationClient:
    """Async outbound webhook notifier for hermes-bridge (Signal/Conduit)."""

    def __init__(
        self,
        *,
        notify_url: str | None,
        origin: str,
        bearer_token: str = "",
        hmac_secret: str = "",
        transport: httpx.AsyncBaseTransport | None = None,
        max_retries: int = 2,
    ) -> None:
        self._notify_url = notify_url
        self._origin = origin
        self._bearer_token = bearer_token
        self._hmac_secret = hmac_secret
        self._transport = transport
        self._max_retries = max_retries

    async def send(self, event: str, job: JobRecord) -> bool:
        """Deliver a notification with bounded retries; never raises into job lifecycle."""
        if not self._notify_url:
            return False

        payload = build_notification_payload(event, job, origin=self._origin)
        raw_body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "X-Surgat-Event": event,
        }
        if self._bearer_token:
            headers["Authorization"] = f"Bearer {self._bearer_token}"
        if self._hmac_secret:
            sig = hmac.new(self._hmac_secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
            headers["X-Surgat-Signature-256"] = f"sha256={sig}"

        async with httpx.AsyncClient(timeout=10.0, transport=self._transport) as client:
            for attempt in range(self._max_retries + 1):
                try:
                    resp = await client.post(self._notify_url, content=raw_body, headers=headers)
                    if resp.status_code < 500:
                        return 200 <= resp.status_code < 300
                except httpx.HTTPError as exc:
                    logger.warning(
                        "notification %s for job %s failed (attempt %d): %s",
                        event,
                        job.job_id,
                        attempt + 1,
                        exc,
                    )
                if attempt < self._max_retries:
                    await asyncio.sleep(0.2 * (attempt + 1))
        return False
