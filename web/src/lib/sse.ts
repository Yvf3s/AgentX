"use client";
// SSE client for a run's event stream.
//
// The durable journal is the authority; this stream is a view over it. Three
// consequences shape the code below:
//
//   1. Every message that carries an id advances the cursor, whether or not we
//      recognise its kind. A new backend event kind must not stall resume.
//   2. `snapshot` means "your cursor is older than the journal retains" — the
//      caller must refetch state rather than trust a gap. We surface it instead of
//      pretending the stream is continuous.
//   3. A server-initiated `close` is NORMAL: the run reached a terminal state and
//      the server ended the stream. EventSource reports that same close as an
//      error with readyState CLOSED, so without a guard the client would reconnect
//      forever in a tight loop against a finished run.
//
// Hence: one listener per event (never register the same name twice), a terminal
// flag set by `close`, and an exponential backoff bounded by a cap.

export type SSEMessage = { event: string; id: string; data: unknown };

/** Journal event kinds the server emits, plus the stream control events. */
//
// This list must contain EVERY kind the runtime emits that the cockpit renders. A missing
// kind is not an error at runtime: EventSource simply never dispatches it, and the view
// silently shows history only. `step.agent` was missing exactly that way.
const EVENT_KINDS = [
  "run.created",
  "run.started",
  "run.finished",
  "model.turn",
  // The model's chain of thought for one round, before that round's tools ran.
  "model.reasoning",
  "tool.call",
  "tool.result",
  "task.claimed",
  "operator.message",
  "intent.confirmed",
  "planner.decision",
  "worker.report",
  "worker.budget",
  "budget.spend",
  // Per-agent steps: the execution trace's primary row.
  "step.agent",
  // task lifecycle rows are journalled as "task.<status>" (internal/work).
  "task.pending",
  "task.running",
  "task.succeeded",
  "task.failed",
  "task.cancelled",
  "task.unverified",
  "task.blocked",
];

export type StreamHandlers = {
  /** One journal event, in seq order. */
  onEvent: (m: SSEMessage) => void;
  /** The server told us to refetch: our cursor is stale. */
  onSnapshot: () => void;
  /** The stream is connected. */
  onOpen?: () => void;
  /** The stream ended because the run is terminal. No reconnect follows. */
  onClose?: () => void;
  /** A transient failure; a reconnect has been scheduled. */
  onError?: () => void;
};

const BASE_DELAY = 1000;
const MAX_DELAY = 15000;

export function openRunStream(runID: string, handlers: StreamHandlers): () => void {
  let cursor = "";
  let es: EventSource | null = null;
  let closed = false;
  let terminal = false;
  let attempt = 0;
  let retry: ReturnType<typeof setTimeout> | null = null;

  const connect = () => {
    if (closed || terminal) return;
    const url = `/api/v1/runs/${encodeURIComponent(runID)}/stream` + (cursor ? `?after=${cursor}` : "");
    es = new EventSource(url, { withCredentials: true });

    const handle = (ev: MessageEvent) => {
      // Advance the cursor from EVERY identified message, listed kind or not.
      if (ev.lastEventId) cursor = ev.lastEventId;
      let data: unknown = ev.data;
      try {
        data = JSON.parse(ev.data as string);
      } catch {
        /* a non-JSON data line is still delivered raw */
      }
      handlers.onEvent({ event: ev.type, id: ev.lastEventId, data });
    };

    const onOpen = () => {
      attempt = 0;
      handlers.onOpen?.();
    };

    const onSnapshot = () => handlers.onSnapshot?.();

    const onClose = () => {
      // Terminal: stop permanently. Reconnecting would hammer a finished run.
      terminal = true;
      es?.close();
      handlers.onClose?.();
    };

    // Exactly one listener per name. Registering the same name twice delivered a
    // duplicated `open` and double-ran the close path.
    es.addEventListener("open", onOpen);
    es.addEventListener("snapshot", onSnapshot);
    es.addEventListener("close", onClose);
    for (const kind of EVENT_KINDS) {
      es.addEventListener(kind, handle as EventListener);
    }
    // Unnamed messages (defensive: the server always names its events).
    es.onmessage = handle;

    es.onerror = () => {
      // A server close is reported here too, with readyState CLOSED. If that close
      // was the terminal signal, `terminal` is already set and we must not retry.
      if (closed || terminal) return;
      handlers.onError?.();
      es?.close();
      attempt += 1;
      const delay = Math.min(MAX_DELAY, BASE_DELAY * 2 ** (attempt - 1));
      if (retry) clearTimeout(retry);
      retry = setTimeout(connect, delay);
    };
  };

  connect();
  return () => {
    closed = true;
    if (retry) clearTimeout(retry);
    es?.close();
  };
}

/** asRecord normalises an SSE payload for rendering. */
export function asRecord(data: unknown): Record<string, unknown> {
  if (data && typeof data === "object" && !Array.isArray(data)) return data as Record<string, unknown>;
  return { value: data };
}