"""Production FastAPI ASGI application for surgat."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from surgat.config import ScopeConfig, SurgatConfig
from surgat.crypto import (
    CertVerificationError,
    EphemeralKeypair,
    parse_openssh_ed25519_pubkey,
    verify_ssh_cert,
)
from surgat.executor import (
    CommitInspection,
    ExecutionResult,
    execute_ansible_stage,
    inspect_commit_targets,
    resolve_remote_ref,
)
from surgat.models import (
    JobLogBuffer,
    JobRecord,
    JobState,
    Stage,
    StateTransitionError,
    StoredPasskey,
    validate_only_targets,
)
from surgat.store import InMemoryJobStore, PersistentPasskeyStore
from surgat.webauthn_gate import WebAuthnGate, WebAuthnGateError
from surgat.webhooks import NotificationClient, parse_forgejo_push, verify_forgejo_signature

ExecutorFn = Callable[..., Awaitable[ExecutionResult]]
RefResolverFn = Callable[[str, str, str | None], Awaitable[tuple[str, str, str]]]
CommitInspectorFn = Callable[..., Awaitable[CommitInspection]]
AssertionVerifierFn = Callable[[dict[str, Any], bytes], StoredPasskey]


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


class _RegisterOptionsReq(BaseModel):
    enroll_token: str = Field(min_length=1)
    label: str | None = Field(default=None, max_length=64)


class _RegisterVerifyReq(BaseModel):
    enroll_token: str = Field(min_length=1)
    credential: dict[str, Any]
    prf_supported: bool = False


class _ManualJobReq(BaseModel):
    scope: str | None = None
    ref: str | None = None
    only: list[str] | None = None


class _ApproveJobReq(BaseModel):
    stage: Stage
    assertion: dict[str, Any]
    ssh_cert: str = Field(min_length=1)
    age_key: str = Field(min_length=1)
    plan_hash: str | None = None


def _serialize_job(job: JobRecord, gate: WebAuthnGate | None = None) -> dict[str, Any]:
    diff_summary = None
    if job.diff_summary is not None:
        diff_summary = {
            "changed": job.diff_summary.changed,
            "ok": job.diff_summary.ok,
            "failed": job.diff_summary.failed,
            "excerpt": job.diff_summary.excerpt,
            "self_update_pending": job.diff_summary.self_update_pending,
        }

    active_stage: dict[str, Any] | None = None
    ch = job.active_challenge
    if (
        ch is not None
        and not ch.consumed
        and ch.keypair is not None
        and job.state in {JobState.PENDING_CHECK, JobState.AWAITING_APPLY}
    ):
        auth_options: dict[str, Any] | None = None
        if gate is not None:
            try:
                auth_options = gate.build_authentication_options(ch.challenge)
            except WebAuthnGateError:
                auth_options = None
        active_stage = {
            "stage": ch.stage.value,
            "nonce": ch.nonce,
            "challenge_b64url": _b64url_encode(ch.challenge),
            "ephemeral_pubkey_ssh": ch.keypair.public_key_ssh,
            "expires_at": int(ch.expires_at),
            "auth_options": auth_options,
        }

    return {
        "job_id": job.job_id,
        "repo": job.repo,
        "branch": job.branch,
        "scope": job.scope,
        "only": list(job.only),
        "suggested_only": list(job.suggested_only),
        "has_shared_changes": job.has_shared_changes,
        "available_targets": list(job.available_targets),
        "commit_sha": job.commit_sha,
        "commit_short": job.commit_sha[:8],
        "commit_message": job.commit_message,
        "author": job.author,
        "state": job.state.value,
        "created_at": int(job.created_at),
        "updated_at": int(job.updated_at),
        "plan_hash": job.plan_hash,
        "diff_summary": diff_summary,
        "error": job.error,
        "active_stage": active_stage,
    }


async def _default_ref_resolver(
    repo_url: str, ref: str, git_token: str | None
) -> tuple[str, str, str]:
    return await resolve_remote_ref(repo_url, ref, git_token=git_token)


def create_app(
    config: SurgatConfig,
    *,
    clock: Callable[[], float] | None = None,
    notifier: NotificationClient | None = None,
    executor: ExecutorFn | None = None,
    ref_resolver: RefResolverFn | None = None,
    commit_inspector: CommitInspectorFn | None = None,
    assertion_verifier: AssertionVerifierFn | None = None,
    web_dir: Path | None = None,
    env: dict[str, str] | None = None,
) -> FastAPI:
    """Construct the production surgat FastAPI application."""
    now_fn = clock or time.time
    cert_policy = config.ssh.resolve_cert_policy()
    passkey_store = PersistentPasskeyStore(config.server.data_dir / "state.db")
    job_store = InMemoryJobStore(
        approval_ttl_seconds=config.server.approval_ttl_seconds,
        clock=now_fn,
    )
    gate = WebAuthnGate(
        passkey_store,
        rp_id=config.server.rp_id,
        rp_name=config.server.rp_name,
        origin=config.server.origin,
        clock=now_fn,
    )

    forgejo_secret = config.resolve_secret_env(config.webhooks.forgejo_secret_env, env)
    git_token = config.resolve_secret_env(config.repo.git_token_env, env) or None
    notify_client = notifier or NotificationClient(
        notify_url=config.webhooks.notify_url,
        origin=config.server.origin,
        bearer_token=config.resolve_secret_env(config.webhooks.notify_token_env, env),
        hmac_secret=config.resolve_secret_env(config.webhooks.notify_hmac_secret_env, env),
    )
    exec_fn: ExecutorFn = executor or execute_ansible_stage
    resolve_fn: RefResolverFn = ref_resolver or _default_ref_resolver
    inspect_fn: CommitInspectorFn = commit_inspector or inspect_commit_targets
    verify_assertion_fn: AssertionVerifierFn = assertion_verifier or gate.verify_assertion

    app = FastAPI(title="surgat", docs_url=None, redoc_url=None)
    app.state.passkey_store = passkey_store
    app.state.job_store = job_store
    app.state.gate = gate
    background_tasks: set[asyncio.Task[None]] = set()
    app.state.background_tasks = background_tasks

    def _spawn_background(coro: Awaitable[Any]) -> asyncio.Task[None]:
        async def _wrapper() -> None:
            await coro

        task = asyncio.create_task(_wrapper())
        background_tasks.add(task)
        task.add_done_callback(background_tasks.discard)
        return task

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Any) -> Any:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith(("/api/", "/webhooks/")):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/config/public")
    async def get_public_config() -> dict[str, Any]:
        import hashlib

        ca_raw = parse_openssh_ed25519_pubkey(cert_policy.ca_pubkey_ssh)
        # Reconstruct wire fingerprint
        wire_blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + ca_raw
        ca_fp = "SHA256:" + base64.b64encode(hashlib.sha256(wire_blob).digest()).decode(
            "ascii"
        ).rstrip("=")
        passkeys = passkey_store.list_passkeys()
        return {
            "rp_id": config.server.rp_id,
            "rp_name": config.server.rp_name,
            "origin": config.server.origin,
            "repo": config.repo.name,
            "default_branch": config.repo.default_branch,
            "default_scope": config.repo.default_scope,
            "scopes": sorted(config.repo.scopes.keys()),
            "self_service": config.repo.self_service,
            "cert_policy": {
                "principal": cert_policy.principal,
                "source_address": cert_policy.source_address,
                "max_ttl_seconds": cert_policy.max_ttl_seconds,
                "ca_fingerprint_sha256": ca_fp,
            },
            "passkeys_count": len(passkeys),
            "passkeys": [
                {
                    "label": pk.label,
                    "prf_supported": pk.prf_supported,
                    "created_at": int(pk.created_at),
                }
                for pk in passkeys
            ],
        }

    @app.post("/api/webauthn/register/options")
    async def register_options(req: _RegisterOptionsReq) -> dict[str, Any]:
        try:
            return await gate.begin_registration(req.enroll_token, label=req.label)
        except WebAuthnGateError as exc:
            status = 401 if exc.code == "invalid_enroll_token" else 400
            raise HTTPException(
                status_code=status, detail={"code": exc.code, "message": str(exc)}
            ) from exc

    @app.post("/api/webauthn/register/verify", status_code=201)
    async def register_verify(req: _RegisterVerifyReq) -> dict[str, Any]:
        try:
            pk = await gate.finish_registration(
                req.enroll_token,
                req.credential,
                prf_supported=req.prf_supported,
            )
        except WebAuthnGateError as exc:
            status = 401 if exc.code == "invalid_enroll_token" else 400
            raise HTTPException(
                status_code=status, detail={"code": exc.code, "message": str(exc)}
            ) from exc
        return {
            "credential_id": _b64url_encode(pk.credential_id),
            "label": pk.label,
            "prf_supported": pk.prf_supported,
        }

    @app.post("/webhooks/push")
    async def forgejo_push_webhook(
        request: Request,
        x_hub_signature_256: str | None = Header(default=None),
        x_forgejo_signature: str | None = Header(default=None),
        x_forgejo_event: str | None = Header(default=None),
    ) -> Any:
        raw_body = await request.body()
        sig_header = x_hub_signature_256 or x_forgejo_signature
        if not verify_forgejo_signature(raw_body, sig_header, forgejo_secret):
            raise HTTPException(
                status_code=401,
                detail={"code": "invalid_signature", "message": "invalid webhook HMAC signature"},
            )

        if x_forgejo_event and x_forgejo_event != "push":
            return {"ignored": True, "reason": f"event {x_forgejo_event!r} ignored"}

        try:
            payload = json.loads(raw_body)
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail="invalid JSON payload") from exc

        push_event = parse_forgejo_push(
            payload,
            expected_branch=config.repo.default_branch,
            default_repo_name=config.repo.name,
        )
        if push_event is None:
            from fastapi.responses import JSONResponse

            return JSONResponse(status_code=202, content={"ignored": True})

        inspection = CommitInspection(
            suggested_only=(),
            has_shared_changes=True,
            available_targets=(),
        )
        with contextlib.suppress(Exception):
            inspection = await inspect_fn(
                config.repo.url,
                push_event.commit_sha,
                before_sha=push_event.before_sha,
                git_token=git_token,
                self_service=config.repo.self_service,
            )

        job, _superseded = await job_store.create_job(
            repo=push_event.repo,
            branch=push_event.branch,
            scope=config.repo.default_scope,
            commit_sha=push_event.commit_sha,
            commit_message=push_event.commit_message,
            author=push_event.author,
            suggested_only=inspection.suggested_only,
            has_shared_changes=inspection.has_shared_changes,
            available_targets=inspection.available_targets,
        )
        _spawn_background(notify_client.send("job.check_pending", job))
        from fastapi.responses import JSONResponse

        return JSONResponse(
            status_code=201,
            content={
                "job_id": job.job_id,
                "commit_sha": job.commit_sha,
                "state": job.state.value,
                "only": list(job.only),
                "suggested_only": list(job.suggested_only),
                "has_shared_changes": job.has_shared_changes,
                "approve_url": f"{config.server.origin.rstrip('/')}/#/jobs/{job.job_id}",
            },
        )

    @app.get("/api/jobs")
    async def list_jobs() -> list[dict[str, Any]]:
        expired = await job_store.sweep_expired()
        for exp_job in expired:
            _spawn_background(notify_client.send("job.expired", exp_job))
        return [_serialize_job(j) for j in job_store.list_jobs()]

    @app.post("/api/jobs", status_code=201)
    async def create_manual_job(req: _ManualJobReq) -> dict[str, Any]:
        scope = req.scope or config.repo.default_scope
        if scope not in config.repo.scopes:
            raise HTTPException(
                status_code=400,
                detail={"code": "unknown_scope", "message": f"unknown scope {scope!r}"},
            )
        try:
            validated_only = validate_only_targets(req.only)
        except ValueError as exc:
            raise HTTPException(
                status_code=400,
                detail={"code": "invalid_only", "message": str(exc)},
            ) from exc
        ref = req.ref or config.repo.default_branch
        try:
            sha, msg, author = await resolve_fn(config.repo.url, ref, git_token)
        except Exception as exc:
            raise HTTPException(
                status_code=502,
                detail={"code": "git_resolve_failed", "message": str(exc)},
            ) from exc

        inspection = CommitInspection(
            suggested_only=(),
            has_shared_changes=False,
            available_targets=(),
        )
        with contextlib.suppress(Exception):
            inspection = await inspect_fn(
                config.repo.url,
                sha,
                before_sha=None,
                git_token=git_token,
                self_service=config.repo.self_service,
            )

        job, _ = await job_store.create_job(
            repo=config.repo.name,
            branch=ref,
            scope=scope,
            commit_sha=sha,
            commit_message=msg,
            author=author,
            only=validated_only,
            suggested_only=inspection.suggested_only,
            has_shared_changes=inspection.has_shared_changes,
            available_targets=inspection.available_targets,
        )
        _spawn_background(notify_client.send("job.check_pending", job))
        return _serialize_job(job, gate)

    @app.get("/api/jobs/{job_id}")
    async def get_job(job_id: str) -> dict[str, Any]:
        expired = await job_store.sweep_expired()
        for exp_job in expired:
            _spawn_background(notify_client.send("job.expired", exp_job))
        rt = job_store.get_runtime(job_id)
        if rt is None:
            raise HTTPException(status_code=404, detail="job not found")
        return _serialize_job(rt.record, gate)

    @app.post("/api/jobs/{job_id}/cancel")
    async def cancel_job(job_id: str) -> dict[str, Any]:
        rt = job_store.get_runtime(job_id)
        if rt is None:
            raise HTTPException(status_code=404, detail="job not found")
        if rt.record.state not in {JobState.PENDING_CHECK, JobState.AWAITING_APPLY}:
            raise HTTPException(
                status_code=409,
                detail={"code": "not_cancellable", "message": f"job in state {rt.record.state}"},
            )
        rec = await job_store.fail_job(job_id, "cancelled by operator")
        rt.logs.append(json.dumps({"state": rec.state.value}), event="state")
        rt.logs.close()
        return _serialize_job(rec)

    @app.post("/api/jobs/{job_id}/approve", status_code=202)
    async def approve_job(job_id: str, req: _ApproveJobReq) -> dict[str, Any]:
        try:
            rec, keypair, expected_challenge = await job_store.claim_stage_for_execution(
                job_id,
                req.stage,
                expected_plan_hash=req.plan_hash,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="job not found") from exc
        except StateTransitionError as exc:
            raise HTTPException(
                status_code=409, detail={"code": exc.code, "message": str(exc)}
            ) from exc

        rt = job_store.get_runtime(job_id)
        assert rt is not None

        # Verify WebAuthn assertion & OpenSSH cert; on failure release run_lock and fail job
        try:
            try:
                verify_assertion_fn(req.assertion, expected_challenge)
            except Exception as exc:
                raise HTTPException(
                    status_code=403,
                    detail={"code": "webauthn_failed", "message": str(exc)},
                ) from exc

            try:
                verify_ssh_cert(
                    req.ssh_cert,
                    keypair.public_key_bytes,
                    cert_policy,
                    now=int(now_fn()),
                )
            except CertVerificationError as exc:
                raise HTTPException(
                    status_code=403,
                    detail={"code": exc.code, "message": str(exc)},
                ) from exc
        except HTTPException as exc:
            await job_store.fail_job(job_id, f"approval rejected: {exc.detail}")
            rt.logs.append(json.dumps({"state": JobState.FAILED.value}), event="state")
            rt.logs.close()
            job_store.release_run_lock()
            raise

        scope_cfg: ScopeConfig = config.repo.scopes[rec.scope]
        ssh_cert_line = req.ssh_cert
        age_key = req.age_key

        async def _run_stage(
            kp: EphemeralKeypair,
            cert_str: str,
            age_secret: str,
            log_buf: JobLogBuffer,
        ) -> None:
            try:
                log_buf.append(json.dumps({"state": rec.state.value}), event="state")
                res = await exec_fn(
                    job_id=rec.job_id,
                    repo_url=config.repo.url,
                    commit_sha=rec.commit_sha,
                    scope=scope_cfg,
                    stage=req.stage,
                    keypair=kp,
                    ssh_cert_line=cert_str,
                    age_key=age_secret,
                    log_buffer=log_buf,
                    only=rec.only,
                    skip_self=config.repo.self_service,
                    known_hosts_path=config.ssh.known_hosts_path,
                    git_token=git_token,
                    timeout_seconds=float(config.server.run_timeout_seconds),
                    kill_grace_seconds=float(config.server.kill_grace_seconds),
                )
                if res.timed_out:
                    failed = await job_store.fail_job(rec.job_id, "wall-clock timeout exceeded")
                    log_buf.append(json.dumps({"state": failed.state.value}), event="state")
                    log_buf.close()
                    await notify_client.send("job.failed", failed)
                elif res.return_code != 0:
                    failed = await job_store.fail_job(
                        rec.job_id, f"ansible-playbook exited with code {res.return_code}"
                    )
                    log_buf.append(json.dumps({"state": failed.state.value}), event="state")
                    log_buf.close()
                    await notify_client.send("job.failed", failed)
                elif req.stage == Stage.CHECK:
                    updated = await job_store.complete_check_stage(
                        rec.job_id, res.raw_output, res.diff_summary
                    )
                    log_buf.append(
                        json.dumps({"state": updated.state.value, "plan_hash": updated.plan_hash}),
                        event="state",
                    )
                    await notify_client.send("job.apply_pending", updated)
                else:
                    done = await job_store.complete_apply_stage(rec.job_id)
                    log_buf.append(json.dumps({"state": done.state.value}), event="state")
                    log_buf.close()
                    await notify_client.send("job.completed", done)
            except Exception as exc:
                failed = await job_store.fail_job(rec.job_id, f"executor error: {exc}")
                log_buf.append(f"[surgat] error: {exc}")
                log_buf.append(json.dumps({"state": failed.state.value}), event="state")
                log_buf.close()
                await notify_client.send("job.failed", failed)
            finally:
                job_store.release_run_lock()

        _spawn_background(_run_stage(keypair, ssh_cert_line, age_key, rt.logs))
        return {"job_id": rec.job_id, "state": rec.state.value}

    @app.get("/api/jobs/{job_id}/logs")
    async def get_job_logs(
        job_id: str,
        since: int = 0,
        tail: int = 300,
    ) -> dict[str, Any]:
        rt = job_store.get_runtime(job_id)
        if rt is None:
            raise HTTPException(status_code=404, detail="job not found")
        clamped_since = max(0, since)
        clamped_tail = max(1, min(tail, 5000))
        lines, next_seq, truncated, closed = rt.logs.read_logs(
            since=clamped_since,
            tail=clamped_tail,
        )
        return {
            "job_id": rt.record.job_id,
            "state": rt.record.state.value,
            "closed": closed,
            "next_seq": next_seq,
            "truncated": truncated,
            "lines": lines,
        }

    @app.get("/api/jobs/{job_id}/stream")
    async def stream_job_logs(
        job_id: str,
        last_event_id: str | None = Header(default=None),
        since: int = 0,
    ) -> StreamingResponse:
        rt = job_store.get_runtime(job_id)
        if rt is None:
            raise HTTPException(status_code=404, detail="job not found")

        cursor = since
        if last_event_id and last_event_id.isdigit():
            cursor = max(cursor, int(last_event_id))

        replay, queue = rt.logs.subscribe(last_event_id=cursor)

        async def _event_gen() -> AsyncIterator[str]:
            try:
                for ev in replay:
                    yield f"id: {ev.seq}\nevent: {ev.event}\ndata: {ev.data}\n\n"
                while queue is not None:
                    try:
                        item = await asyncio.wait_for(queue.get(), timeout=15.0)
                    except TimeoutError:
                        yield ": keepalive\n\n"
                        continue
                    if item is None:
                        break
                    yield f"id: {item.seq}\nevent: {item.event}\ndata: {item.data}\n\n"
                yield f"event: end\ndata: {json.dumps({'state': rt.record.state.value})}\n\n"
            finally:
                if queue is not None:
                    rt.logs.unsubscribe(queue)

        return StreamingResponse(
            _event_gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
        )

    if web_dir is not None and web_dir.is_dir():
        app.mount("/", StaticFiles(directory=str(web_dir), html=True), name="web")

    return app
