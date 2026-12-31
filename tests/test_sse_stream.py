"""SSE replay, live termination, and browser log stream behavior."""

from __future__ import annotations

import asyncio
import json
import re
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Any, NoReturn

import pytest

if TYPE_CHECKING:
    from fastapi import FastAPI
    from httpx import Response
    from starlette.types import Message, Receive, Scope, Send

    from surgat.models import JobRuntime

WEB = Path(__file__).resolve().parents[1] / "web"
TERMINAL_STATES = ("DONE", "FAILED", "EXPIRED", "SUPERSEDED")


@pytest.fixture
def stream_job(tmp_path: Path) -> tuple[FastAPI, JobRuntime]:
    from surgat.app import create_app
    from surgat.config import RepoConfig, ScopeConfig, ServerConfig, SSHConfig, SurgatConfig
    from surgat.crypto import generate_ephemeral_ed25519

    async def executor(**kwargs: Any) -> NoReturn:
        pytest.fail("Streaming must not execute a job")

    def verifier(*args: Any) -> NoReturn:
        pytest.fail("Streaming must not verify an assertion")

    config = SurgatConfig(
        server=ServerConfig(rp_id="example.test", origin="https://example.test", data_dir=tmp_path),
        ssh=SSHConfig(ca_pubkey_ssh=generate_ephemeral_ed25519().public_key_ssh),
        repo=RepoConfig(
            name="org/repo",
            url="https://example.test/org/repo.git",
            scopes={"site": ScopeConfig(playbook="site.yml")},
        ),
    )
    app = create_app(config, executor=executor, assertion_verifier=verifier, env={})
    store = app.state.job_store
    job, _ = asyncio.run(
        store.create_job(repo="org/repo", branch="main", scope="site", commit_sha="1" * 40)
    )
    runtime = store.get_runtime(job.job_id)
    assert runtime is not None
    runtime.logs.append("first line")
    return app, runtime


def read_frames(response: Response) -> list[dict[str, str]]:
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    frames = []
    fields = {}
    for line in response.text.splitlines():
        if not line:
            if fields:
                frames.append(fields)
                fields = {}
        elif not line.startswith(":"):
            name, _, value = line.partition(":")
            fields[name] = value.removeprefix(" ")
    assert not fields, "Final SSE frame must end with a blank line"
    return frames


@pytest.mark.parametrize("terminal", ["DONE", "FAILED"])
@pytest.mark.parametrize("connection", ["closed", "reattach", "caught_up", "live"])
def test_stream_ends_after_replay_or_live_delivery(
    stream_job: tuple[FastAPI, JobRuntime], terminal: str, connection: str
) -> None:
    from fastapi.testclient import TestClient

    from surgat.models import JobState

    app, runtime = stream_job
    job = runtime.record
    job.transition(JobState.CHECKING, now=job.updated_at)
    runtime.logs.append(json.dumps({"state": "CHECKING"}), event="state")

    def finish() -> None:
        runtime.logs.append("last line")
        if terminal == "DONE":
            job.transition(JobState.AWAITING_APPLY, now=job.updated_at)
            job.transition(JobState.APPLYING, now=job.updated_at)
        job.transition(JobState(terminal), now=job.updated_at)
        runtime.logs.append(json.dumps({"state": job.state.value}), event="state")
        runtime.logs.close()

    if connection != "live":
        finish()

    async def stream(scope: Scope, receive: Receive, send: Send) -> None:
        # TestClient buffers the body. Finish only after the live subscriber receives replay.
        async def send_and_finish(message: Message) -> None:
            await send(message)
            if connection == "live" and message.get("body") and job.state == JobState.CHECKING:
                finish()

        async with asyncio.timeout(5):
            await app(scope, receive, send_and_finish)

    cursor = {"reattach": 1, "caught_up": 4}.get(connection, 0)
    headers = {"Last-Event-ID": str(cursor)} if cursor else {}
    response = TestClient(stream).get(f"/api/jobs/{job.job_id}/stream", headers=headers)
    frames = read_frames(response)
    expected = [
        ("1", "log", "first line"),
        ("2", "state", {"state": "CHECKING"}),
        ("3", "log", "last line"),
        ("4", "state", {"state": terminal}),
    ]
    replay = [
        (
            frame["id"],
            frame["event"],
            json.loads(frame["data"]) if frame["event"] == "state" else frame["data"],
        )
        for frame in frames
        if frame["event"] != "end"
    ]
    assert replay == expected[cursor:]
    assert [frame["event"] for frame in frames].count("end") == 1
    assert frames[-1]["event"] == "end"
    assert json.loads(frames[-1]["data"]) == {"state": terminal}


# Manual queues keep frame scheduling and debounce independent of wall-clock time.
JS_HARNESS = r"""
import assert from "node:assert/strict";
import { createLogStreamController, TERMINAL_JOB_STATES } from "./js/stream.js";
const input = JSON.parse(process.argv[1]);

function setup(options = {}) {
  const renders = [], states = [], closes = [];
  const flushes = new Map(), timers = new Map();
  const source = new EventTarget();
  let closeCount = 0;
  source.close = () => { closeCount++; };
  const controller = createLogStreamController({
    url: "/api/jobs/test/stream",
    onRender: (text, meta) => renders.push({ text, meta }),
    onState: payload => states.push(payload),
    onClose: byEnd => closes.push(byEnd),
    createEventSource: () => source,
    scheduleFlush(fn) {
      const handle = Symbol();
      flushes.set(handle, fn);
      return handle;
    },
    cancelFlush: handle => flushes.delete(handle),
    setTimer(fn, ms) {
      const handle = Symbol();
      timers.set(handle, { fn, ms });
      return handle;
    },
    clearTimer: handle => timers.delete(handle),
    ...options,
  });
  function emit(type, data) {
    source.dispatchEvent(new MessageEvent(type, { data }));
  }
  function runFlush() {
    assert.equal(flushes.size, 1);
    const [handle, fn] = flushes.entries().next().value;
    flushes.delete(handle);
    fn();
  }
  function runTimer(delay) {
    assert.equal(timers.size, 1);
    const [handle, timer] = timers.entries().next().value;
    assert.equal(timer.ms, delay);
    timers.delete(handle);
    timer.fn();
  }
  function assertOpen() {
    assert.equal(controller.isClosed(), false);
    assert.equal(closeCount, 0);
    assert.deepEqual(closes, []);
  }
  function assertClosed() {
    assert.equal(controller.isClosed(), true);
    assert.equal(closeCount, 1);
    assert.equal(closes.length, 1);
  }
  return { controller, emit, renders, states, closes, flushes, timers,
           runFlush, runTimer, assertOpen, assertClosed };
}

function assertLateEventsIgnored(stream) {
  const before = structuredClone([stream.renders, stream.states, stream.closes]);
  stream.emit("log", "late");
  stream.emit("state", '{"state":"CHECKING"}');
  stream.emit("end", '{"state":"DONE"}');
  stream.controller.flushNow();
  assert.equal(stream.flushes.size, 0);
  assert.equal(stream.timers.size, 0);
  assert.deepEqual([stream.renders, stream.states, stream.closes], before);
  stream.assertClosed();
}
"""


def run_js(script: str, payload: object = None) -> None:
    result = subprocess.run(
        ["node", "--input-type=module", "-e", JS_HARNESS + script, json.dumps(payload)],
        cwd=WEB,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_terminal_states_export() -> None:
    run_js(
        """
        assert.ok(TERMINAL_JOB_STATES instanceof Set);
        assert.deepEqual(TERMINAL_JOB_STATES, new Set(input));
        """,
        TERMINAL_STATES,
    )


@pytest.mark.parametrize("max_lines", [None, 50], ids=["default", "custom"])
def test_burst_renders_once_with_bounded_tail(max_lines: int | None) -> None:
    run_js(
        r"""
        const stream = setup(input === null ? {} : { maxLines: input });
        const limit = input ?? 2000;
        const lines = Array.from({ length: 5000 }, (_, i) => `line ${i}`);
        for (const line of lines) stream.emit("log", line);
        assert.equal(stream.renders.length, 0);
        stream.runFlush();
        assert.equal(stream.renders.length, 1);
        const { text, meta } = stream.renders[0];
        assert.equal(meta.totalLines, 5000);
        assert.equal(meta.retainedLines, limit);
        assert.equal(meta.truncated, true);
        assert.deepEqual(text.trimEnd().split(/\r?\n/), lines.slice(-limit));

        stream.emit("log", "next");
        stream.controller.flushNow();
        assert.equal(stream.renders.length, 2);
        assert.equal(stream.renders[1].meta.totalLines, 5001);
        assert.equal(stream.renders[1].meta.retainedLines, limit);
        assert.deepEqual(stream.renders[1].text.trimEnd().split(/\r?\n/),
                         [...lines.slice(1 - limit), "next"]);
        stream.assertOpen();
        """,
        max_lines,
    )


def test_end_flushes_pending_logs_and_closes_once() -> None:
    run_js(
        r"""
        const stream = setup();
        stream.emit("log", "first");
        stream.emit("log", "second");
        assert.equal(stream.renders.length, 0);
        stream.emit("end", '{"state":"DONE"}');
        stream.assertClosed();
        assert.deepEqual(stream.closes, [true]);
        assert.equal(stream.renders.length, 1);
        const { text, meta } = stream.renders[0];
        assert.deepEqual(text.trimEnd().split(/\r?\n/), ["first", "second"]);
        assert.equal(meta.truncated, false);
        assert.equal(meta.totalLines, 2);
        assert.equal(meta.retainedLines, 2);
        assertLateEventsIgnored(stream);
        """
    )


@pytest.mark.parametrize("state", ["CHECKING", "AWAITING_APPLY", "APPLYING"])
def test_nonterminal_state_is_debounced_without_closing(state: str) -> None:
    run_js(
        """
        const stream = setup();
        const payload = { state: input, detail: "progress" };
        stream.emit("state", JSON.stringify(payload));
        stream.assertOpen();
        assert.deepEqual(stream.states, []);
        stream.runTimer(100);
        assert.deepEqual(stream.states, [payload]);
        stream.assertOpen();
        """,
        state,
    )


def test_rapid_states_deliver_only_latest_payload() -> None:
    run_js(
        """
        const stream = setup({ stateDebounceMs: 25 });
        stream.emit("state", '{"state":"CHECKING"}');
        stream.emit("state", '{"state":"AWAITING_APPLY"}');
        const latest = { state: "APPLYING", progress: 3 };
        stream.emit("state", JSON.stringify(latest));
        assert.deepEqual(stream.states, []);
        stream.runTimer(25);
        assert.deepEqual(stream.states, [latest]);
        stream.assertOpen();
        """
    )


@pytest.mark.parametrize("state", TERMINAL_STATES)
def test_terminal_state_flushes_and_closes_without_waiting_for_end(state: str) -> None:
    run_js(
        """
        const stream = setup();
        stream.emit("state", '{"state":"CHECKING"}');
        stream.emit("log", "final output");
        const payload = { state: input, detail: "finished" };
        stream.emit("state", JSON.stringify(payload));
        stream.assertClosed();
        assert.deepEqual(stream.states, [payload]);
        assert.equal(stream.renders.length, 1);
        assert.equal(stream.renders[0].text.trimEnd(), "final output");
        assertLateEventsIgnored(stream);
        """,
        state,
    )


def test_malformed_state_reports_null_and_stream_recovers() -> None:
    run_js(
        """
        const stream = setup();
        stream.emit("state", '{"state":');
        if (stream.timers.size) stream.runTimer(100);
        assert.deepEqual(stream.states, [null]);
        stream.assertOpen();
        stream.emit("log", "still running");
        stream.runFlush();
        assert.equal(stream.renders[0].text.trimEnd(), "still running");
        stream.emit("state", '{"state":"APPLYING"}');
        stream.runTimer(100);
        assert.deepEqual(stream.states, [null, { state: "APPLYING" }]);
        stream.assertOpen();
        """
    )


def test_close_cancels_both_pending_callbacks_and_is_idempotent() -> None:
    run_js(
        """
        const stream = setup();
        stream.emit("log", "pending");
        stream.emit("state", '{"state":"CHECKING"}');
        assert.equal(stream.flushes.size, 1);
        assert.equal(stream.timers.size, 1);
        stream.controller.close();
        stream.assertClosed();
        assert.equal(stream.flushes.size, 0);
        assert.equal(stream.timers.size, 0);
        stream.controller.close();
        assertLateEventsIgnored(stream);
        """
    )


def test_controller_rejects_missing_or_invalid_required_options() -> None:
    run_js(
        """
        for (const url of [undefined, "", null, 42, {}]) {
          assert.throws(() => setup({ url }), TypeError);
        }
        for (const onRender of [undefined, null, "render", {}]) {
          assert.throws(() => setup({ onRender }), TypeError);
        }
        """
    )


def test_error_without_global_event_source_closes_only_when_closed() -> None:
    run_js(
        r"""
        globalThis.EventSource = undefined;
        const source = new EventTarget();
        source.readyState = 0;
        let closeCount = 0;
        source.close = () => { closeCount++; };
        const stream = setup({ createEventSource: () => source });
        source.dispatchEvent(new MessageEvent("log", { data: "pending" }));
        source.dispatchEvent(new Event("error"));
        stream.assertOpen();
        assert.equal(stream.renders.length, 0);

        source.readyState = 2;
        source.dispatchEvent(new Event("error"));
        assert.equal(stream.controller.isClosed(), true);
        assert.deepEqual(stream.closes, [false]);
        assert.equal(stream.renders.length, 1);
        assert.equal(stream.renders[0].text, "pending\n");
        assert.equal(stream.flushes.size, 0);
        source.dispatchEvent(new Event("error"));
        assert.equal(closeCount, 1);
        """
    )


def test_controller_rejects_invalid_max_lines() -> None:
    run_js(
        """
        for (const maxLines of [0, -1, 1.5, NaN, Infinity, "2", null]) {
          assert.throws(() => setup({ maxLines }), {
            name: "RangeError",
            message: "maxLines must be a positive integer",
          });
        }
        """
    )


def test_terminal_state_closes_when_callback_throws() -> None:
    run_js(
        """
        const listeners = new Map();
        let closeCount = 0;
        const source = {
          addEventListener: (type, listener) => listeners.set(type, listener),
          close: () => { closeCount++; },
        };
        const stream = setup({
          createEventSource: () => source,
          onState() { throw new Error("callback failed"); },
        });
        assert.throws(() => listeners.get("state")({ data: '{"state":"DONE"}' }),
                      /callback failed/);
        assert.equal(stream.controller.isClosed(), true);
        assert.equal(closeCount, 1);
        """
    )


def test_app_imports_stream_controller() -> None:
    app = (WEB / "js/app.js").read_text(encoding="utf-8")
    assert re.search(
        r"""import\s*\{[^}]*\bcreateLogPoller\b[^}]*\}\s*from\s*['"]\./stream\.js['"]""",
        app,
    )
    assert "new EventSource" not in app


def test_app_avoids_per_line_dom_append_in_log_listener() -> None:
    app = (WEB / "js/app.js").read_text(encoding="utf-8")
    assert "textContent +=" not in app


def test_service_worker_self_unregisters_without_fetch_handler() -> None:
    worker = (WEB / "sw.js").read_text(encoding="utf-8")
    assert "registration.unregister()" in worker
    assert 'addEventListener("fetch"' not in worker
    assert "addEventListener('fetch'" not in worker


def test_app_unregisters_legacy_service_worker() -> None:
    app = (WEB / "js/app.js").read_text(encoding="utf-8")
    assert "getRegistrations()" in app
    assert 'serviceWorker.register("/sw.js")' not in app


def test_logs_endpoint_returns_bounded_tail_and_incremental_since(
    stream_job: tuple[FastAPI, JobRuntime],
) -> None:
    import httpx

    app, rt = stream_job
    job_id = rt.record.job_id

    async def run() -> None:
        for i in range(10):
            rt.logs.append(f"line-{i}")

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            r404 = await client.get("/api/jobs/nonexistent/logs")
            assert r404.status_code == 404

            r1 = await client.get(f"/api/jobs/{job_id}/logs", params={"since": 0, "tail": 4})
            assert r1.status_code == 200
            d1 = r1.json()
            assert d1["lines"] == ["line-6", "line-7", "line-8", "line-9"]
            assert d1["truncated"] is True
            assert d1["closed"] is False
            cursor = d1["next_seq"]

            rt.logs.append("line-10")
            rt.logs.close()
            r2 = await client.get(f"/api/jobs/{job_id}/logs", params={"since": cursor, "tail": 4})
            assert r2.status_code == 200
            d2 = r2.json()
            assert d2["lines"] == ["line-10"]
            assert d2["truncated"] is False
            assert d2["closed"] is True
            assert d2["next_seq"] > cursor

    asyncio.run(run())


def test_log_poller_polls_incrementally_pauses_when_hidden_and_stops_on_close() -> None:
    script = f"""
import assert from "node:assert/strict";
import {{ createLogPoller }} from {json.dumps(str((WEB / "js/stream.js").resolve()))};

const requests = [];
const renders = [];
const states = [];
const closes = [];
const timers = new Map();
let nextTimerId = 1;

const responses = [
  {{ state: "CHECKING", closed: false, next_seq: 100, truncated: true, lines: ["a", "b"] }},
  {{ state: "AWAITING_APPLY", closed: false, next_seq: 102, truncated: false, lines: ["c"] }},
  {{ state: "DONE", closed: true, next_seq: 103, truncated: false, lines: ["d"] }},
];
let idx = 0;

const docListeners = new Map();
const fakeDoc = {{
  visibilityState: "visible",
  addEventListener: (ev, fn) => docListeners.set(ev, fn),
  removeEventListener: (ev) => docListeners.delete(ev),
}};

const poller = createLogPoller({{
  url: "/api/jobs/j1/logs",
  maxLines: 3,
  intervalMs: 1000,
  initialState: "CHECKING",
  doc: fakeDoc,
  fetchFn: async (u) => {{
    requests.push(u);
    const body = responses[idx++];
    return {{ ok: true, status: 200, json: async () => body }};
  }},
  setTimer: (fn, ms) => {{
    const id = nextTimerId++;
    timers.set(id, {{ fn, ms }});
    return id;
  }},
  clearTimer: (id) => timers.delete(id),
  onRender: (text, meta) => renders.push({{ text, meta }}),
  onState: (s) => states.push(s),
  onClose: (byEnd) => closes.push(byEnd),
}});

await new Promise((r) => setTimeout(r, 10));
assert.equal(requests[0], "/api/jobs/j1/logs?since=0&tail=3");
assert.equal(renders.length, 1);
assert.equal(renders[0].meta.truncated, true);
assert.equal(states.length, 0);
assert.equal(timers.size, 1);

// Hide document -> cancels scheduled timer
fakeDoc.visibilityState = "hidden";
docListeners.get("visibilitychange")();
assert.equal(timers.size, 0);

// Show document -> immediately polls with since=100
fakeDoc.visibilityState = "visible";
docListeners.get("visibilitychange")();
await new Promise((r) => setTimeout(r, 10));
assert.equal(requests[1], "/api/jobs/j1/logs?since=100&tail=3");
assert.deepEqual(states, [{{ state: "AWAITING_APPLY" }}]);
assert.equal(poller.isClosed(), false);

// Trigger next timer -> receives DONE + closed=true -> stops polling
const [[tid, t]] = Array.from(timers.entries());
timers.delete(tid);
t.fn();
await new Promise((r) => setTimeout(r, 10));
assert.equal(requests[2], "/api/jobs/j1/logs?since=102&tail=3");
assert.equal(renders[2].meta.retainedLines, 3);
assert.deepEqual(states, [{{ state: "AWAITING_APPLY" }}, {{ state: "DONE" }}]);
assert.equal(poller.isClosed(), true);
assert.deepEqual(closes, [true]);
assert.equal(timers.size, 0);
assert.equal(docListeners.size, 0);
"""
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", script],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
