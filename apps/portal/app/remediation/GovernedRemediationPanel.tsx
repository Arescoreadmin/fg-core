'use client';

/**
 * GovernedRemediationPanel — FG-C1-CUSTOMER-REMEDIATION-LOOP-001 (C1-GAP-0005).
 *
 * This subsystem is NOT standalone. It is a tenant-scoped component of the
 * Field Assessment Engagement Substrate.
 *
 * Customers record ownership, progress and evidence for a released finding
 * and request independent verification. Verification and closure are
 * FrostGate decisions; nothing here can mark a finding resolved. Every write
 * keeps its Idempotency-Key until it succeeds, so a retry is recorded once,
 * and the panel re-reads Core after every action or refusal.
 */

import { useCallback, useEffect, useState } from 'react';
import {
  portalApi,
  PortalApiError,
  type CustomerRemediationDetail,
  type RemediationEvidenceType,
  type RemediationHistoryEvent,
} from '@/lib/portalApi';

const EVIDENCE_TYPES: { value: RemediationEvidenceType; label: string }[] = [
  { value: 'DOCUMENT', label: 'Document' },
  { value: 'SCREENSHOT', label: 'Screenshot' },
  { value: 'CONFIGURATION_EXPORT', label: 'Configuration export' },
  { value: 'TICKET_REFERENCE', label: 'Change or ticket reference' },
  { value: 'ATTESTATION', label: 'Attestation' },
  { value: 'OTHER', label: 'Other' },
];

const EVENT_LABEL: Record<string, string> = {
  REMEDIATION_OPENED: 'Remediation opened',
  OWNER_ASSIGNED: 'Owner assigned',
  PROGRESS_RECORDED: 'Progress recorded',
  EVIDENCE_SUBMITTED: 'Evidence submitted',
  VERIFICATION_REQUESTED: 'Verification requested',
  VERIFICATION_STARTED: 'Independent verification started',
  VERIFICATION_DECIDED: 'Verification decision',
  REMEDIATION_CLOSED: 'Closed after verification',
};

const ERROR_MESSAGE: Record<string, string> = {
  REMEDIATION_ROLE_REQUIRED: 'Your portal role can view remediation but not act on it.',
  REMEDIATION_OWNER_ONLY: 'Only the remediation owner can do this.',
  REMEDIATION_OWNER_REQUIRED: 'Assign an owner before recording work.',
  REMEDIATION_EVIDENCE_REQUIRED: 'Submit evidence before requesting verification.',
  REMEDIATION_NOT_ACCEPTING_WORK: 'This remediation is not accepting changes right now.',
  REMEDIATION_NOT_READY: 'Record work and submit evidence before requesting verification.',
  FINDING_NOT_FOUND: 'This finding is not currently available for remediation.',
};

function newKey(): string {
  const c = globalThis.crypto as Crypto | undefined;
  return `rem-${c?.randomUUID ? c.randomUUID() : `${Date.now()}-${Math.random().toString(36).slice(2)}`}`;
}

function describe(e: unknown): string {
  if (e instanceof PortalApiError) {
    return ERROR_MESSAGE[e.code] ?? 'The action could not be completed. Please try again.';
  }
  return 'The action could not be completed. Please try again.';
}

function HistoryItem({ event }: { event: RemediationHistoryEvent }) {
  const d = event.details as Record<string, unknown>;
  const who =
    event.actor_kind === 'customer_member'
      ? event.by_you
        ? 'You'
        : 'Your organization'
      : event.actor_kind === 'verifier'
        ? 'FrostGate verifier'
        : 'FrostGate closure authority';
  return (
    <li className="text-xs space-y-0.5">
      <p className="text-foreground">
        <span className="font-medium">{EVENT_LABEL[event.event_type] ?? event.event_type}</span>
        <span className="text-muted"> · {who} · {new Date(event.recorded_at).toLocaleString()}</span>
      </p>
      {typeof d.note === 'string' && d.note && <p className="text-muted">{d.note}</p>}
      {typeof d.summary === 'string' && (
        <p className="text-muted">
          {d.summary}{' '}
          <span className="font-mono text-[10px]" title="Recorded SHA-256 of this submission">
            sha256 {event.content_sha256.slice(0, 12)}…
          </span>
        </p>
      )}
      {typeof d.outcome === 'string' && (
        <p className={d.outcome === 'VERIFIED' ? 'text-green-300' : 'text-amber-200'}>
          {d.outcome === 'VERIFIED' ? 'Verified' : d.outcome === 'NOT_REMEDIATED' ? 'Not remediated' : 'Insufficient evidence'}
          {typeof d.rationale === 'string' && ` — ${d.rationale}`}
        </p>
      )}
    </li>
  );
}

export default function GovernedRemediationPanel({
  engagementId,
  findingId,
  onChanged,
}: {
  engagementId: string;
  findingId: string;
  onChanged?: () => void;
}) {
  const [detail, setDetail] = useState<CustomerRemediationDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [keys, setKeys] = useState<Record<string, string>>({});
  const [note, setNote] = useState('');
  const [summary, setSummary] = useState('');
  const [details, setDetails] = useState('');
  const [evidenceType, setEvidenceType] = useState<RemediationEvidenceType>('DOCUMENT');
  const [reference, setReference] = useState('');

  const load = useCallback(() => {
    portalApi
      .getRemediation(engagementId, findingId)
      .then((d) => {
        setDetail(d);
        setLoadError(null);
      })
      .catch((e) => setLoadError(describe(e)));
  }, [engagementId, findingId]);

  useEffect(() => {
    load();
  }, [load]);

  const keyFor = (action: string) => {
    if (keys[action]) return keys[action];
    const k = newKey();
    setKeys((prev) => ({ ...prev, [action]: k }));
    return k;
  };

  const act = async (
    action: 'owner' | 'progress' | 'evidence' | 'verification-request',
    payload: Record<string, unknown>,
  ) => {
    setBusy(true);
    setActionError(null);
    const key = keyFor(action);
    try {
      const res = await portalApi.remediationAction(engagementId, findingId, action, payload, key);
      setDetail((prev) => (prev ? { ...prev, remediation: res.remediation } : prev));
      setKeys((prev) => {
        const next = { ...prev };
        delete next[action];
        return next;
      });
      if (res.remediation.closed) onChanged?.();
      if (action === 'evidence') {
        setSummary('');
        setDetails('');
        setReference('');
      } else if (action !== 'owner') {
        setNote('');
      }
    } catch (e) {
      setActionError(describe(e));
    } finally {
      setBusy(false);
      load();
    }
  };

  if (loadError) {
    return <p className="text-xs text-muted" role="status">{loadError}</p>;
  }
  if (!detail) {
    return <div className="h-12 rounded bg-surface-2 animate-pulse" aria-busy="true" />;
  }

  const r = detail.remediation;
  const working = r.state === 'ASSIGNED' || r.state === 'IN_PROGRESS';
  const canAct = detail.can_act && !r.closed;

  return (
    <section
      className="rounded border border-border bg-surface-2 p-3 space-y-3"
      aria-label="governed-remediation"
    >
      <div className="flex flex-wrap items-center gap-2">
        <p className="text-xs font-semibold text-muted uppercase tracking-wider">Remediation</p>
        <span
          className={`rounded px-1.5 py-0.5 text-xs border ${
            r.verification.independently_verified
              ? 'border-green-500/40 bg-green-500/10 text-green-300'
              : r.status.code === 'ACTION_REQUIRED'
                ? 'border-amber-500/40 bg-amber-500/10 text-amber-200'
                : 'border-border text-foreground'
          }`}
          data-status={r.status.code}
        >
          {r.status.label}
        </span>
        <span className="text-xs text-muted">
          {r.owner_assigned ? (r.owner_is_you ? 'Owner: you' : 'Owner assigned') : 'No owner yet'}
        </span>
      </div>
      {r.status.next_action && <p className="text-xs text-foreground">{r.status.next_action}</p>}

      {r.verification.latest_outcome && (
        <div className="rounded border border-border p-2 text-xs space-y-1">
          <p className="font-medium text-foreground">
            Latest independent verification:{' '}
            {r.verification.latest_outcome === 'VERIFIED' ? 'Verified' : 'Further action required'}
          </p>
          {r.verification.latest_rationale && <p className="text-muted">{r.verification.latest_rationale}</p>}
          {r.verification.latest_limitations.length > 0 && (
            <ul className="list-disc pl-4 text-muted">
              {r.verification.latest_limitations.map((l) => (
                <li key={l}>{l}</li>
              ))}
            </ul>
          )}
        </div>
      )}

      {actionError && (
        <p className="rounded border border-red-500/30 bg-red-500/10 p-2 text-xs text-red-200" role="alert">
          {actionError}
        </p>
      )}

      {canAct && !r.owner_assigned && (
        <button
          type="button"
          disabled={busy}
          className="rounded border border-border px-3 py-1.5 text-xs font-medium text-foreground disabled:opacity-50"
          onClick={() => act('owner', {})}
        >
          Take ownership
        </button>
      )}

      {canAct && r.owner_assigned && working && (
        <div className="space-y-3">
          <form
            className="space-y-1.5"
            onSubmit={(e) => {
              e.preventDefault();
              if (note.trim()) act('progress', { note: note.trim() });
            }}
          >
            <label className="text-[11px] text-muted" htmlFor={`progress-${findingId}`}>
              Progress note
            </label>
            <textarea
              id={`progress-${findingId}`}
              className="w-full rounded border border-border bg-surface-3 p-2 text-xs text-foreground"
              rows={2}
              maxLength={2000}
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
            <button type="submit" disabled={busy || !note.trim()} className="rounded border border-border px-3 py-1 text-xs disabled:opacity-50">
              Record progress
            </button>
          </form>

          <form
            className="space-y-1.5"
            onSubmit={(e) => {
              e.preventDefault();
              if (!summary.trim()) return;
              act('evidence', {
                summary: summary.trim(),
                details: details.trim() || undefined,
                evidence_type: evidenceType,
                references: reference.trim() ? [{ label: reference.trim() }] : [],
              });
            }}
          >
            <p className="text-[11px] text-muted">Submit evidence</p>
            <label className="sr-only" htmlFor={`summary-${findingId}`}>Evidence summary</label>
            <input
              id={`summary-${findingId}`}
              className="w-full rounded border border-border bg-surface-3 p-2 text-xs text-foreground"
              placeholder="What was changed and how it addresses the finding"
              maxLength={500}
              value={summary}
              onChange={(e) => setSummary(e.target.value)}
            />
            <label className="sr-only" htmlFor={`details-${findingId}`}>Evidence details</label>
            <textarea
              id={`details-${findingId}`}
              className="w-full rounded border border-border bg-surface-3 p-2 text-xs text-foreground"
              rows={2}
              maxLength={8000}
              placeholder="Details (optional)"
              value={details}
              onChange={(e) => setDetails(e.target.value)}
            />
            <div className="flex flex-wrap gap-2">
              <label className="sr-only" htmlFor={`type-${findingId}`}>Evidence type</label>
              <select
                id={`type-${findingId}`}
                className="rounded border border-border bg-surface-3 p-1 text-xs text-foreground"
                value={evidenceType}
                onChange={(e) => setEvidenceType(e.target.value as RemediationEvidenceType)}
              >
                {EVIDENCE_TYPES.map((t) => (
                  <option key={t.value} value={t.value}>{t.label}</option>
                ))}
              </select>
              <label className="sr-only" htmlFor={`ref-${findingId}`}>Reference</label>
              <input
                id={`ref-${findingId}`}
                className="flex-1 min-w-0 rounded border border-border bg-surface-3 p-1 text-xs text-foreground"
                placeholder="Reference (ticket, document name)"
                maxLength={200}
                value={reference}
                onChange={(e) => setReference(e.target.value)}
              />
            </div>
            <p className="text-[11px] text-muted">{r.evidence_meaning}</p>
            <button type="submit" disabled={busy || !summary.trim()} className="rounded border border-border px-3 py-1 text-xs disabled:opacity-50">
              Submit evidence
            </button>
          </form>

          {r.owner_is_you && r.state === 'IN_PROGRESS' && r.evidence_count > 0 && (
            <button
              type="button"
              disabled={busy}
              className="rounded border border-blue-500/40 bg-blue-500/10 px-3 py-1.5 text-xs font-medium text-blue-200 disabled:opacity-50"
              onClick={() => act('verification-request', {})}
            >
              Request independent verification
            </button>
          )}
        </div>
      )}

      {r.verification.independently_verified && (
        <p className="text-[11px] text-muted">{r.verified_meaning}</p>
      )}

      {r.history.length > 0 && (
        <details className="text-xs">
          <summary className="cursor-pointer text-muted">History ({r.history.length})</summary>
          <ol className="mt-2 space-y-2">
            {r.history.map((ev) => (
              <HistoryItem key={ev.event_id} event={ev} />
            ))}
          </ol>
        </details>
      )}
    </section>
  );
}
