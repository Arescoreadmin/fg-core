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
 *
 * FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001 (I-4.1): evidence may carry
 * attached files (multipart through the BFF). The browser computes each
 * SHA-256 and sends it as the expected digest; core recomputes it, binds the
 * server digest into the remediation ledger and re-verifies the stored bytes
 * on every read. Decision logic lives in lib/remediationPanel.ts and
 * lib/remediationAttachments.ts (behaviourally tested).
 */

import { useCallback, useEffect, useRef, useState } from 'react';
import {
  portalApi,
  PortalApiError,
  type CustomerRemediationActionResult,
  type CustomerRemediationDetail,
  type RemediationEvidenceType,
  type RemediationHistoryEvent,
} from '@/lib/portalApi';
import {
  REMEDIATION_ATTACHMENT_CONTENT_TYPES,
  buildEvidenceFormData,
  effectiveContentType,
  formatBytes,
  sha256Hex,
  validateSelection,
} from '@/lib/remediationAttachments';
import {
  actorLabel,
  errorMessage,
  historyAttachments,
  keepKeyAfterError,
  panelControls,
} from '@/lib/remediationPanel';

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

function newKey(): string {
  const c = globalThis.crypto as Crypto | undefined;
  return `rem-${c?.randomUUID ? c.randomUUID() : `${Date.now()}-${Math.random().toString(36).slice(2)}`}`;
}

function describe(e: unknown): string {
  return errorMessage(e instanceof PortalApiError ? e.code : null);
}

function errorCode(e: unknown): string | null {
  return e instanceof PortalApiError ? e.code : null;
}

function HistoryItem({
  event,
  onDownload,
}: {
  event: RemediationHistoryEvent;
  onDownload: (artifactId: string, filename: string) => void;
}) {
  const d = event.details as Record<string, unknown>;
  const who = actorLabel(event.actor_kind, event.by_you);
  const files = historyAttachments(d);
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
      {files.length > 0 && (
        <ul className="pl-2 space-y-0.5" aria-label="attachments">
          {files.map((f) => (
            <li key={f.artifact_id} className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                className="underline text-foreground"
                onClick={() => onDownload(f.artifact_id, f.filename)}
              >
                {f.filename}
              </button>
              <span className="text-muted">{formatBytes(f.size_bytes)}</span>
              <span className="font-mono text-[10px] text-muted" title="Server-computed SHA-256 recorded in the remediation ledger">
                sha256 {f.sha256.slice(0, 12)}…
              </span>
            </li>
          ))}
        </ul>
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
  const [files, setFiles] = useState<File[]>([]);
  const [fileProblem, setFileProblem] = useState<string | null>(null);
  const fileInput = useRef<HTMLInputElement | null>(null);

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

  const dropKey = (action: string) =>
    setKeys((prev) => {
      const next = { ...prev };
      delete next[action];
      return next;
    });

  const act = async (
    action: 'owner' | 'progress' | 'evidence' | 'verification-request',
    payload: Record<string, unknown>,
  ) => {
    setBusy(true);
    setActionError(null);
    // Evidence with files is a different request: it has its own key.
    const withFiles = action === 'evidence' && files.length > 0;
    const keyName = withFiles ? 'evidence-attachments' : action;
    const key = withFiles ? keyFor(keyName) : keyFor(action);
    try {
      let res: CustomerRemediationActionResult;
      if (withFiles) {
        const prepared = await Promise.all(
          files.map(async (f) => ({
            blob: f,
            name: f.name,
            contentType: effectiveContentType(f.name, f.type),
            sha256: await sha256Hex(await f.arrayBuffer()),
          })),
        );
        res = await portalApi.submitRemediationEvidenceWithFiles(
          engagementId,
          findingId,
          buildEvidenceFormData(payload, prepared),
          key,
        );
      } else {
        res = await portalApi.remediationAction(engagementId, findingId, action, payload, key);
      }
      setDetail((prev) => (prev ? { ...prev, remediation: res.remediation } : prev));
      dropKey(keyName);
      if (res.remediation.closed) onChanged?.();
      if (action === 'evidence') {
        setSummary('');
        setDetails('');
        setReference('');
        setFiles([]);
        if (fileInput.current) fileInput.current.value = '';
      } else if (action !== 'owner') {
        setNote('');
      }
    } catch (e) {
      setActionError(describe(e));
      if (!keepKeyAfterError(errorCode(e))) dropKey(keyName);
    } finally {
      setBusy(false);
      load();
    }
  };

  const chooseFiles = (list: FileList | null) => {
    const chosen = list ? Array.from(list) : [];
    const check = validateSelection(chosen.map((f) => ({ name: f.name, size: f.size, type: f.type })));
    if (!check.ok) {
      setFiles([]);
      setFileProblem(check.message);
      if (fileInput.current) fileInput.current.value = '';
      return;
    }
    setFileProblem(null);
    setFiles(chosen);
  };

  const download = async (artifactId: string, filename: string) => {
    setActionError(null);
    try {
      const blob = await portalApi.downloadRemediationAttachment(engagementId, findingId, artifactId);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      a.rel = 'noopener';
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
    } catch (e) {
      setActionError(e instanceof PortalApiError && e.status === 409 ? errorMessage('ATTACHMENT_INTEGRITY_FAILURE') : describe(e));
    }
  };

  if (loadError) {
    return <p className="text-xs text-muted" role="status">{loadError}</p>;
  }
  if (!detail) {
    return <div className="h-12 rounded bg-surface-2 animate-pulse" aria-busy="true" />;
  }

  const r = detail.remediation;
  const controls = panelControls(r, detail.can_act);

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

      {controls.canTakeOwnership && (
        <button
          type="button"
          disabled={busy}
          className="rounded border border-border px-3 py-1.5 text-xs font-medium text-foreground disabled:opacity-50"
          onClick={() => act('owner', {})}
        >
          Take ownership
        </button>
      )}

      {controls.canRecordWork && (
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
            {controls.canAttachFiles && (
              <div className="space-y-1">
                <label className="text-[11px] text-muted" htmlFor={`files-${findingId}`}>
                  Attach files (optional; up to 5, 4 MB in total)
                </label>
                <input
                  id={`files-${findingId}`}
                  ref={fileInput}
                  type="file"
                  multiple
                  accept={REMEDIATION_ATTACHMENT_CONTENT_TYPES.join(',')}
                  className="block w-full text-xs text-foreground"
                  onChange={(e) => chooseFiles(e.target.files)}
                />
                {fileProblem && (
                  <p className="text-xs text-amber-200" role="alert">{fileProblem}</p>
                )}
                {files.length > 0 && (
                  <ul className="text-[11px] text-muted" aria-label="selected-files">
                    {files.map((f) => (
                      <li key={`${f.name}-${f.size}`}>{f.name} · {formatBytes(f.size)}</li>
                    ))}
                  </ul>
                )}
              </div>
            )}
            <p className="text-[11px] text-muted">{r.evidence_meaning}</p>
            <button type="submit" disabled={busy || !summary.trim()} className="rounded border border-border px-3 py-1 text-xs disabled:opacity-50">
              Submit evidence
            </button>
          </form>

          {controls.canRequestVerification && (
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

      {controls.showVerifiedMeaning && (
        <p className="text-[11px] text-muted">{r.verified_meaning}</p>
      )}

      {r.history.length > 0 && (
        <details className="text-xs">
          <summary className="cursor-pointer text-muted">History ({r.history.length})</summary>
          <ol className="mt-2 space-y-2">
            {r.history.map((ev) => (
              <HistoryItem key={ev.event_id} event={ev} onDownload={download} />
            ))}
          </ol>
        </details>
      )}
    </section>
  );
}
