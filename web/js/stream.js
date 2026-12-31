/**
 * Bounded, batched SSE log stream controller for surgat job output.
 */

export const TERMINAL_JOB_STATES = Object.freeze(
  new Set(["DONE", "FAILED", "EXPIRED", "SUPERSEDED"]),
);

/**
 * Create a bounded, batched SSE log stream controller.
 *
 * @param {object} options
 * @param {string} options.url
 * @param {(text: string, meta: { truncated: boolean, totalLines: number, retainedLines: number }) => void} options.onRender
 * @param {(statePayload: object | null) => void} [options.onState]
 * @param {(closedByEnd: boolean) => void} [options.onClose]
 * @param {number} [options.maxLines=2000]
 * @param {number} [options.stateDebounceMs=100]
 * @param {(url: string) => EventSource} [options.createEventSource]
 * @param {(fn: () => void) => any} [options.scheduleFlush]
 * @param {(handle: any) => void} [options.cancelFlush]
 * @param {(fn: () => void, ms: number) => any} [options.setTimer]
 * @param {(handle: any) => void} [options.clearTimer]
 * @returns {{ close: () => void, flushNow: () => void, isClosed: () => boolean }}
 */
export function createLogStreamController(options) {
  if (typeof options?.url !== "string" || !options.url.trim()) {
    throw new TypeError("url must be a non-empty string");
  }
  if (typeof options.onRender !== "function") {
    throw new TypeError("onRender must be a function");
  }
  const {
    url, onRender, onState, onClose,
    maxLines = 2000,
    stateDebounceMs = 100,
    createEventSource = (url) => new EventSource(url),
    scheduleFlush = (fn) => requestAnimationFrame(fn),
    cancelFlush = (handle) => cancelAnimationFrame(handle),
    setTimer = setTimeout,
    clearTimer = clearTimeout,
  } = options;

  if (!Number.isInteger(maxLines) || maxLines < 1) {
    throw new RangeError("maxLines must be a positive integer");
  }

  const es = createEventSource(url);
  const lines = [];
  let totalLines = 0;
  let pendingFlush = null;
  let stateTimer = null;
  let closed = false;

  function render() {
    pendingFlush = null;
    if (closed) return;
    const retainedLines = lines.length;
    const truncated = totalLines > retainedLines;
    const start = totalLines % maxLines;
    const tail = truncated ? lines.slice(start).concat(lines.slice(0, start)) : lines;
    onRender(tail.join("\n") + "\n", { totalLines, retainedLines, truncated });
  }

  function flushNow() {
    if (pendingFlush === null) return;
    cancelFlush(pendingFlush);
    render();
  }

  function cancelStateTimer() {
    if (stateTimer !== null) clearTimer(stateTimer);
    stateTimer = null;
  }

  function close(byEnd = false) {
    if (closed) return;
    closed = true;
    if (pendingFlush !== null) cancelFlush(pendingFlush);
    pendingFlush = null;
    cancelStateTimer();
    es.close();
    onClose?.(byEnd);
  }

  es.addEventListener("log", (event) => {
    if (closed) return;
    lines[totalLines % maxLines] = event.data;
    totalLines++;
    if (pendingFlush === null) pendingFlush = scheduleFlush(render);
  });

  es.addEventListener("state", (event) => {
    if (closed) return;
    let payload;
    try {
      payload = JSON.parse(event.data);
    } catch {
      payload = null;
    }
    cancelStateTimer();
    if (TERMINAL_JOB_STATES.has(payload?.state)) {
      flushNow();
      try {
        onState?.(payload);
      } finally {
        close();
      }
      return;
    }
    stateTimer = setTimer(() => {
      stateTimer = null;
      if (!closed) onState?.(payload);
    }, stateDebounceMs);
  });

  es.addEventListener("end", () => {
    flushNow();
    close(true);
  });

  es.addEventListener("error", () => {
    if (closed) return;
    if (es.readyState === (es.CLOSED ?? globalThis.EventSource?.CLOSED ?? 2)) {
      flushNow();
      close();
    }
  });

  return { close: () => close(), flushNow, isClosed: () => closed };
}

/**
 * Create an incremental JSON log poller (iOS Safari-safe alternative to long-lived EventSource).
 *
 * Fetches `GET <url>?since=<cursor>&tail=<maxLines>` on a fixed interval, pauses while the
 * document is hidden, caps retained lines in memory/DOM, and stops on terminal/closed jobs.
 *
 * @param {object} options
 * @param {string} options.url - Base logs endpoint URL (e.g. `/api/jobs/${id}/logs`)
 * @param {(text: string, meta: { truncated: boolean, retainedLines: number }) => void} options.onRender
 * @param {(statePayload: { state: string }) => void} [options.onState]
 * @param {(closedByEnd: boolean) => void} [options.onClose]
 * @param {number} [options.maxLines=300]
 * @param {number} [options.intervalMs=1000]
 * @param {number} [options.errorBackoffMs=3000]
 * @param {(url: string, init?: RequestInit) => Promise<Response>} [options.fetchFn]
 * @param {(fn: () => void, ms: number) => any} [options.setTimer]
 * @param {(handle: any) => void} [options.clearTimer]
 * @param {{ visibilityState?: string, addEventListener?: Function, removeEventListener?: Function } | null} [options.doc]
 * @returns {{ close: () => void, pollNow: () => Promise<void>, isClosed: () => boolean }}
 */
export function createLogPoller(options) {
  if (typeof options?.url !== "string" || !options.url.trim()) {
    throw new TypeError("url must be a non-empty string");
  }
  if (typeof options.onRender !== "function") {
    throw new TypeError("onRender must be a function");
  }
  const {
    url,
    onRender,
    onState,
    onClose,
    maxLines = 300,
    intervalMs = 1000,
    errorBackoffMs = 3000,
    initialState = null,
    fetchFn = (u, init) => fetch(u, init),
    setTimer = setTimeout,
    clearTimer = clearTimeout,
    doc = typeof document !== "undefined" ? document : null,
  } = options;

  if (!Number.isInteger(maxLines) || maxLines < 1) {
    throw new RangeError("maxLines must be a positive integer");
  }

  let cursor = 0;
  let lines = [];
  let truncated = false;
  let lastState = typeof initialState === "string" ? initialState : null;
  let timer = null;
  let inflight = null;
  let closed = false;
  let polling = false;

  function clearScheduled() {
    if (timer !== null) {
      clearTimer(timer);
      timer = null;
    }
  }

  function close(byEnd = false) {
    if (closed) return;
    closed = true;
    clearScheduled();
    if (inflight) {
      inflight.abort();
      inflight = null;
    }
    if (doc?.removeEventListener) {
      doc.removeEventListener("visibilitychange", handleVisibility);
    }
    onClose?.(byEnd);
  }

  function scheduleNext(delayMs) {
    if (closed) return;
    if (doc?.visibilityState === "hidden") return;
    clearScheduled();
    timer = setTimer(() => {
      timer = null;
      void pollNow();
    }, delayMs);
  }

  function handleVisibility() {
    if (closed) return;
    if (doc?.visibilityState === "hidden") {
      clearScheduled();
    } else {
      void pollNow();
    }
  }

  async function pollNow() {
    if (closed || polling) return;
    polling = true;
    clearScheduled();
    const controller = typeof AbortController === "function" ? new AbortController() : null;
    inflight = controller;
    let nextDelay = intervalMs;
    try {
      const sep = url.includes("?") ? "&" : "?";
      const reqUrl = `${url}${sep}since=${cursor}&tail=${maxLines}`;
      const res = await fetchFn(reqUrl, {
        cache: "no-store",
        ...(controller ? { signal: controller.signal } : {}),
      });
      if (closed) return;
      if (res.status === 404) {
        close(false);
        return;
      }
      if (!res.ok) {
        nextDelay = errorBackoffMs;
        return;
      }
      const data = await res.json();
      if (closed) return;

      if (typeof data.next_seq === "number" && data.next_seq > cursor) {
        cursor = data.next_seq;
      }
      if (data.truncated) {
        truncated = true;
      }
      const incoming = Array.isArray(data.lines) ? data.lines : [];
      if (incoming.length > 0) {
        lines = lines.concat(incoming);
        if (lines.length > maxLines) {
          lines = lines.slice(lines.length - maxLines);
          truncated = true;
        }
        const prefix = truncated
          ? `… (showing last ${lines.length} lines)\n`
          : "";
        onRender(prefix + lines.join("\n") + "\n", {
          truncated,
          retainedLines: lines.length,
        });
      }

      const state = typeof data.state === "string" ? data.state : null;
      const stateChanged = state !== null && lastState !== null && state !== lastState;
      const isTerminal = state !== null && TERMINAL_JOB_STATES.has(state);
      if (state !== null) {
        lastState = state;
      }
      if (stateChanged) {
        try {
          onState?.({ state });
        } finally {
          if (data.closed || isTerminal) {
            close(true);
          }
        }
        return;
      }
      if (data.closed || isTerminal) {
        close(true);
      }
    } catch {
      if (!closed) {
        nextDelay = errorBackoffMs;
      }
    } finally {
      if (inflight === controller) {
        inflight = null;
      }
      polling = false;
      if (!closed) {
        scheduleNext(nextDelay);
      }
    }
  }

  if (doc?.addEventListener) {
    doc.addEventListener("visibilitychange", handleVisibility);
  }
  void pollNow();

  return { close: () => close(false), pollNow, isClosed: () => closed };
}
