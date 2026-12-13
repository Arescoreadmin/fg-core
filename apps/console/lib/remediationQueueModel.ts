/**
 * remediationQueueModel.ts — FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001 (I-4.1).
 *
 * This subsystem is NOT standalone. It is a tenant-scoped component of the
 * Field Assessment Engagement Substrate.
 *
 * Pure decision logic of the assessor RemediationQueuePanel, extracted so it
 * is tested behaviourally: which step is offered in each task state, how
 * attachment integrity reads, and when a decision may be submitted. Core is
 * the authority and refuses anything this logic offers wrongly (for example
 * a VERIFIED decision citing an attachment whose stored bytes changed).
 */

export type AttachmentIntegrity =
  | 'BYTES_MATCH'
  | 'RECORD_MISSING'
  | 'RECORD_MISMATCH'
  | 'BYTES_UNAVAILABLE'
  | 'BYTES_MISMATCH'
  | 'NOT_CHECKED';

export interface QueueAttachment {
  evidence_event_id: string;
  artifact_id: string;
  filename: string;
  size_bytes: number;
  sha256: string;
  integrity: AttachmentIntegrity | string;
}

export const INTEGRITY_LABEL: Readonly<Record<string, { label: string; ok: boolean }>> = {
  BYTES_MATCH: { label: 'Integrity verified (stored bytes match the ledger digest)', ok: true },
  RECORD_MISSING: { label: 'Integrity failure: artifact record missing', ok: false },
  RECORD_MISMATCH: { label: 'Integrity failure: artifact record differs from the ledger', ok: false },
  BYTES_UNAVAILABLE: { label: 'Integrity failure: stored bytes unavailable', ok: false },
  BYTES_MISMATCH: { label: 'Integrity failure: stored bytes changed', ok: false },
  NOT_CHECKED: { label: 'Integrity not checked', ok: false },
};

export function integrityLabel(integrity: string): { label: string; ok: boolean } {
  return INTEGRITY_LABEL[integrity] ?? { label: `Integrity unknown (${integrity})`, ok: false };
}

export function attachmentsFor(
  attachments: ReadonlyArray<QueueAttachment> | undefined,
  evidenceEventId: string,
): QueueAttachment[] {
  return (attachments ?? []).filter((a) => a.evidence_event_id === evidenceEventId);
}

export interface StepControls {
  canStart: boolean;
  canDecide: boolean;
  canClose: boolean;
  /** Attachment bytes are served to the verifier of this remediation only. */
  attachmentsOpenable: boolean;
}

export function stepControls(taskState: string): StepControls {
  return {
    canStart: taskState === 'READY_FOR_REVIEW',
    canDecide: taskState === 'VERIFYING',
    canClose: taskState === 'APPROVED',
    attachmentsOpenable: taskState === 'VERIFYING' || taskState === 'APPROVED' || taskState === 'COMPLETED',
  };
}

export type DecisionCheck = { ok: true } | { ok: false; reason: string };

/** Mirrors core's decision preconditions so the assessor sees why early. */
export function decisionCheck(input: {
  outcome: string;
  rationale: string;
  cited: ReadonlyArray<string>;
  attachments: ReadonlyArray<QueueAttachment> | undefined;
}): DecisionCheck {
  if (!input.rationale.trim()) return { ok: false, reason: 'A customer-visible rationale is required.' };
  if (input.outcome !== 'VERIFIED') return { ok: true };
  if (input.cited.length === 0) {
    return { ok: false, reason: 'A VERIFIED decision must cite the evidence reviewed.' };
  }
  const failing = (input.attachments ?? []).filter(
    (a) => input.cited.includes(a.evidence_event_id) && !integrityLabel(a.integrity).ok,
  );
  if (failing.length > 0) {
    return {
      ok: false,
      reason: `Cited evidence has attachments that failed integrity (${failing.map((a) => a.filename).join(', ')}).`,
    };
  }
  return { ok: true };
}

export function downloadErrorMessage(status: number, code: string): string {
  if (status === 409 || code === 'ATTACHMENT_INTEGRITY_FAILURE') {
    return 'The attachment failed its integrity check and is withheld.';
  }
  if (status === 403) {
    return 'Only the verifier who started this verification can open its attachments.';
  }
  if (status === 404) return 'The attachment is not available.';
  return `The attachment could not be opened (${code}).`;
}
