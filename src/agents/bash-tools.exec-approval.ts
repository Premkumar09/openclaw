import crypto from "node:crypto";

const DEFAULT_APPROVAL_RUNNING_NOTICE_MS = 10_000;
const APPROVAL_SLUG_LENGTH = 8;

/**
 * Creates a short approval slug from an approval ID.
 */
export function createApprovalSlug(id: string): string {
  return id.slice(0, APPROVAL_SLUG_LENGTH);
}

/**
 * Resolves the approval running notice interval in milliseconds.
 */
export function resolveApprovalRunningNoticeMs(value?: number): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return DEFAULT_APPROVAL_RUNNING_NOTICE_MS;
  }
  if (value <= 0) {
    return 0;
  }
  return Math.floor(value);
}

/**
 * Generates a unique approval ID.
 */
export function generateApprovalId(): string {
  return crypto.randomUUID();
}
