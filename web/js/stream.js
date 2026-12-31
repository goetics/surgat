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
  void options;
  throw new Error("NotImplementedError: createLogStreamController");
}
