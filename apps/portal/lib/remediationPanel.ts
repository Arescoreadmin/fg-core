/**
 * remediationPanel.ts — FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001 (I-4.1).
 *
 * This subsystem is NOT standalone. It is a tenant-scoped component of the
 * Field Assessment Engagement Substrate.
 *
 * Pure decision logic of GovernedRemediationPanel (which controls are offered
 * for a customer remediation view, how history events read, how refusals are
 * explained), extracted so it is tested behaviourally. Presentation only:
 * core decides every action and refuses anything this logic would offer
 * wrongly.
 */

export interface PanelRemediation {
  state: string;
  owner_assigned: boolean;
  owner_is_you: boolean;
  evidence_count: number;
  closed: boolean;
  verification: { independently_verified: boolean };
}

export interface PanelControls {
  canTakeOwnership: boolean;
  canRecordWork: boolean;
  canAttachFiles: boolean;
  canRequestVerification: boolean;
  showVerifiedMeaning: boolean;
  readOnlyReason: string | null;
}

export function panelControls(r: PanelRemediation, canAct: boolean): PanelControls {
  const active = canAct && !r.closed;
  const working = r.state === 'ASSIGNED' || r.state === 'IN_PROGRESS';
  const canRecordWork = active && r.owner_assigned && working;
  let readOnlyReason: string | null = null;
  if (!canAct) readOnlyReason = 'Your portal role can view remediation but not act on it.';
  else if (r.closed) readOnlyReason = 'This remediation is closed.';
  else if (r.owner_assigned && !working) readOnlyReason = 'Awaiting independent verification.';
  return {
    canTakeOwnership: active && !r.owner_assigned,
    canRecordWork,
    canAttachFiles: canRecordWork,
    canRequestVerification:
      canRecordWork && r.owner_is_you && r.state === 'IN_PROGRESS' && r.evidence_count > 0,
    showVerifiedMeaning: r.verification.independently_verified,
    readOnlyReason,
  };
}

export const ERROR_MESSAGE: Readonly<Record<string, string>> = {
  REMEDIATION_ROLE_REQUIRED: 'Your portal role can view remediation but not act on it.',
  REMEDIATION_OWNER_ONLY: 'Only the remediation owner can do this.',
  REMEDIATION_OWNER_REQUIRED: 'Assign an owner before recording work.',
  REMEDIATION_EVIDENCE_REQUIRED: 'Submit evidence before requesting verification.',
  REMEDIATION_NOT_ACCEPTING_WORK: 'This remediation is not accepting changes right now.',
  REMEDIATION_NOT_READY: 'Record work and submit evidence before requesting verification.',
  FINDING_NOT_FOUND: 'This finding is not currently available for remediation.',
  ATTACHMENT_TOO_MANY: 'Too many files: attach at most 5 at a time.',
  ATTACHMENT_OVERSIZED: 'The attached files are too large (4 MB in total).',
  ATTACHMENT_EMPTY: 'An attached file is empty.',
  ATTACHMENT_UNSUPPORTED_TYPE: 'This file type cannot be attached.',
  ATTACHMENT_CONTENT_MISMATCH: 'A file does not match its type (for example, a renamed file).',
  ATTACHMENT_DIGEST_MISMATCH: 'A file changed during upload. Please attach it again.',
  ATTACHMENT_NOT_FOUND: 'This attachment is not available.',
  ATTACHMENT_INTEGRITY_FAILURE: 'This attachment failed its integrity check and is withheld.',
  IDEMPOTENCY_KEY_REUSED: 'This submission changed while it was being sent. Please submit again.',
  PORTAL_ATTACHMENT_TOO_LARGE: 'The attached files are too large (4 MB in total).',
};

export const GENERIC_ERROR = 'The action could not be completed. Please try again.';

export function errorMessage(code: string | null | undefined): string {
  return (code && ERROR_MESSAGE[code]) || GENERIC_ERROR;
}

/** A refusal that means "your request was not what core recorded" leaves
 * the idempotency key in place; a content change needs a fresh key. */
export function keepKeyAfterError(code: string | null | undefined): boolean {
  return code !== 'IDEMPOTENCY_KEY_REUSED' && !(code || '').startsWith('ATTACHMENT_');
}

export interface HistoryAttachment {
  artifact_id: string;
  filename: string;
  content_type: string;
  size_bytes: number;
  sha256: string;
}

/** Attachment records of a history event (validated shape only). */
export function historyAttachments(details: Record<string, unknown>): HistoryAttachment[] {
  const raw = details.attachments;
  if (!Array.isArray(raw)) return [];
  return raw.filter(
    (a): a is HistoryAttachment =>
      !!a &&
      typeof a === 'object' &&
      typeof (a as HistoryAttachment).artifact_id === 'string' &&
      /^[0-9a-f-]{1,64}$/i.test((a as HistoryAttachment).artifact_id) &&
      typeof (a as HistoryAttachment).filename === 'string' &&
      typeof (a as HistoryAttachment).sha256 === 'string' &&
      typeof (a as HistoryAttachment).size_bytes === 'number',
  );
}

export function actorLabel(actorKind: string, byYou: boolean): string {
  if (actorKind === 'customer_member') return byYou ? 'You' : 'Your organization';
  if (actorKind === 'verifier') return 'FrostGate verifier';
  return 'FrostGate closure authority';
}

/** Display label of a framework mapping. Core projects mappings either as
 * strings or as {framework, control} records; an object is never rendered
 * as a React child (defect found by the I-4.1 browser run). */
export function mappingLabel(m: unknown): string {
  if (typeof m === 'string') return m;
  if (m && typeof m === 'object') {
    const r = m as { framework?: unknown; control?: unknown };
    const parts = [r.framework, r.control].filter((p): p is string => typeof p === 'string' && p.length > 0);
    if (parts.length > 0) return parts.join(' ');
  }
  return '';
}
