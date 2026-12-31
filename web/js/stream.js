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
