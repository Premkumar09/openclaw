import type { ProcessSession } from "./bash-process-registry.js";
import { tail } from "./bash-process-registry.js";
import { enqueueSystemEvent } from "../infra/system-events.js";
import { requestHeartbeatNow } from "../infra/heartbeat-wake.js";

export const DEFAULT_NOTIFY_TAIL_CHARS = 400;

/**
 * Normalizes output for notifications by collapsing whitespace.
 */
export function normalizeNotifyOutput(value: string): string {
  return value.replace(/\s+/g, " ").trim();
}

/**
 * Sends exit notification for backgrounded processes if configured.
 */
export function maybeNotifyOnExit(session: ProcessSession, status: "completed" | "failed"): void {
  if (!session.backgrounded || !session.notifyOnExit || session.exitNotified) {
    return;
  }
  const sessionKey = session.sessionKey?.trim();
  if (!sessionKey) {
    return;
  }
  session.exitNotified = true;
  const exitLabel = session.exitSignal
    ? `signal ${session.exitSignal}`
    : `code ${session.exitCode ?? 0}`;
  const output = normalizeNotifyOutput(
    tail(session.tail || session.aggregated || "", DEFAULT_NOTIFY_TAIL_CHARS),
  );
  const summary = output
    ? `Exec ${status} (${session.id.slice(0, 8)}, ${exitLabel}) :: ${output}`
    : `Exec ${status} (${session.id.slice(0, 8)}, ${exitLabel})`;
  enqueueSystemEvent(summary, { sessionKey });
  requestHeartbeatNow({ reason: `exec:${session.id}:exit` });
}

/**
 * Emits a system event for exec-related notifications.
 */
export function emitExecSystemEvent(
  text: string,
  opts: { sessionKey?: string; contextKey?: string },
): void {
  const sessionKey = opts.sessionKey?.trim();
  if (!sessionKey) {
    return;
  }
  enqueueSystemEvent(text, { sessionKey, contextKey: opts.contextKey });
  requestHeartbeatNow({ reason: "exec-event" });
}
