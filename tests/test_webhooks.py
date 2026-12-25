"""Tests for Forgejo inbound HMAC webhooks and hermes-bridge outbound notifications."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json

import httpx

from surgat.models import DiffSummary, JobRecord, JobState
from surgat.webhooks import (
    NotificationClient,
    build_notification_payload,
    parse_forgejo_push,
    verify_forgejo_signature,
)

SHA_1 = "a" * 40


def test_verify_forgejo_signature_and_parse_push() -> None:
    body = b'{"ref":"refs/heads/main","after":"' + SHA_1.encode() + b'"}'
    secret = "super-webhook-secret"
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()

    assert verify_forgejo_signature(body, f"sha256={digest}", secret) is True
    assert verify_forgejo_signature(body, digest, secret) is True
    assert verify_forgejo_signature(body, "sha256=" + "0" * 64, secret) is False
    assert verify_forgejo_signature(body, None, secret) is False
    assert verify_forgejo_signature(body, f"sha256={digest}", "") is False

    ev = parse_forgejo_push(
        {
            "ref": "refs/heads/main",
            "after": SHA_1,
            "repository": {"full_name": "org/example-deployment"},
            "head_commit": {"message": "chore: bump caddy\n\nbody", "author": {"name": "alice"}},
        },
        expected_branch="main",
        default_repo_name="org/fallback",
    )
    assert ev is not None
    assert ev.commit_sha == SHA_1
    assert ev.commit_message == "chore: bump caddy"
    assert ev.author == "alice"

    # Non-matching branch or deletion -> ignored (None)
    assert (
        parse_forgejo_push(
            {"ref": "refs/heads/feature", "after": SHA_1},
            expected_branch="main",
            default_repo_name="org/fallback",
        )
        is None
    )
    assert (
        parse_forgejo_push(
            {"ref": "refs/heads/main", "after": "0" * 40},
            expected_branch="main",
            default_repo_name="org/fallback",
        )
        is None
    )


def test_notification_client_sends_signed_hermes_bridge_payload() -> None:
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200, json={"ok": True})

    job = JobRecord(
        job_id="job-123",
        repo="org/example-deployment",
        branch="main",
        scope="site",
        commit_sha=SHA_1,
        commit_message="chore: update",
        author="alice",
        state=JobState.AWAITING_APPLY,
        created_at=1000.0,
        updated_at=1010.0,
        plan_hash="sha256:abc",
        diff_summary=DiffSummary(changed=2, ok=10, failed=0, excerpt="changed: [h1]"),
    )

    payload = build_notification_payload(
        "job.apply_pending", job, origin="https://surgat.example.ts.net"
    )
    assert payload["approve_url"] == "https://surgat.example.ts.net/#/jobs/job-123"
    assert payload["diff_summary"]["changed"] == 2

    client = NotificationClient(
        notify_url="https://hermes.example.ts.net/hooks/surgat",
        origin="https://surgat.example.ts.net",
        bearer_token="tok-1",
        hmac_secret="hmac-1",
        transport=httpx.MockTransport(handler),
    )
    ok = asyncio.run(client.send("job.apply_pending", job))
    assert ok is True
    assert len(captured) == 1
    req = captured[0]
    assert req.headers["X-Surgat-Event"] == "job.apply_pending"
    assert req.headers["Authorization"] == "Bearer tok-1"
    expected_sig = hmac.new(b"hmac-1", req.content, hashlib.sha256).hexdigest()
    assert req.headers["X-Surgat-Signature-256"] == f"sha256={expected_sig}"
    parsed = json.loads(req.content)
    assert parsed["plan_hash"] == "sha256:abc"
