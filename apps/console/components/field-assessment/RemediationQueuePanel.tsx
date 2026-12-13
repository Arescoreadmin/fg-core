'use client';

/**
 * RemediationQueuePanel — FG-C1-CUSTOMER-REMEDIATION-LOOP-001 (C1-GAP-0005).
 *
 * This subsystem is NOT standalone. It is a tenant-scoped component of the
 * Field Assessment Engagement Substrate.
 *
 * Assessor workflow for the governed customer remediation loop: the queue,
 * the full decision history with ledger integrity, evidence review,
 * verification start and decision (evidence.review, named human) and governed
 * closure (finding.close, a different named human). Core enforces every rule;
 * this panel only presents them. Broader console completeness is I-8.
 *
 * FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001 (I-4.1): customer attachments are
 * listed per evidence submission with their integrity (re-derived by core
 * from the stored bytes); the verifier opens them through the console BFF as
 * a named human. Decision logic lives in lib/remediationQueueModel.ts.
 */

import { useCallback, useEffect, useState } from 'react';
import { Button, Input } from '@fg/ui';
import { Alert, AlertDescription } from '@fg/ui';
import {
  fieldAssessmentApi,
  FieldAssessmentApiError,
  type RemediationDecisionInput,
  type RemediationDetail,
  type RemediationQueueItem,
} from '@/lib/fieldAssessmentApi';
import {
  attachmentsFor,
  decisionCheck,
  downloadErrorMessage,
  integrityLabel,
  stepControls,
} from '@/lib/remediationQueueModel';

const STATES = ['', 'READY_FOR_REVIEW', 'VERIFYING', 'APPROVED', 'IN_PROGRESS', 'ASSIGNED', 'OPEN', 'COMPLETED'];
const METHODS: RemediationDecisionInput['method'][] = [
  'EVIDENCE_REVIEW',
  'CONFIGURATION_INSPECTION',
  'RETEST',
  'INTERVIEW',
  'TECHNICAL_SCAN',
];

function key(): string {
  const c = globalThis.crypto as Crypto | undefined;
  return `rq-${c?.randomUUID ? c.randomUUID() : `${Date.now()}-${Math.random().toString(36).slice(2)}`}`;
}

function errorText(e: unknown): string {
  if (e instanceof FieldAssessmentApiError) return `${e.code} (HTTP ${e.status})`;
  return 'Request failed';
}

export function RemediationQueuePanel({ engagementId }: { engagementId: string }) {
  const [state, setState] = useState('READY_FOR_REVIEW');
  const [items, setItems] = useState<RemediationQueueItem[]>([]);
  const [total, setTotal] = useState(0);
  const [selected, setSelected] = useState<RemediationDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [pendingKey, setPendingKey] = useState<string | null>(null);
  const [outcome, setOutcome] = useState<RemediationDecisionInput['outcome']>('INSUFFICIENT_EVIDENCE');
  const [method, setMethod] = useState<RemediationDecisionInput['method']>('EVIDENCE_REVIEW');
  const [rationale, setRationale] = useState('');
  const [limitations, setLimitations] = useState('');
  const [internalNotes, setInternalNotes] = useState('');
  const [cited, setCited] = useState<string[]>([]);
  const [closeReason, setCloseReason] = useState('');

  const [queueRevision, setQueueRevision] = useState(0);
  const loadQueue = useCallback(() => setQueueRevision((revision) => revision + 1), []);

  useEffect(() => {
    // A superseded filter request must not replace the current queue. Mutation
    // refreshes use the latest filter through this effect, rather than a stale closure.
    let current = true;
    fieldAssessmentApi
      .listRemediationQueue(engagementId, { state: state || undefined, limit: 50 })
      .then((page) => {
        if (!current) return;
        setItems(page.items);
        setTotal(page.total_count);
      })
      .catch((e) => {
        if (current) setError(errorText(e));
      });
    return () => { current = false; };
  }, [engagementId, state, queueRevision]);

  const open = (rid: string) => {
    setError(null);
    setCited([]);
    fieldAssessmentApi
      .getRemediation(engagementId, rid)
      .then(setSelected)
      .catch((e) => setError(errorText(e)));
  };

  const run = async (fn: (k: string) => Promise<RemediationDetail>) => {
    setBusy(true);
    setError(null);
    const k = pendingKey ?? key();
    setPendingKey(k);
    try {
      const res = await fn(k);
      setSelected(res);
      setPendingKey(null);
      setRationale('');
      setInternalNotes('');
      setCloseReason('');
      setCited([]);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
      loadQueue();
    }
  };

  const evidence = (selected?.events ?? []).filter((e) => e.event_type === 'EVIDENCE_SUBMITTED');
  const steps = stepControls(selected?.task_state ?? '');
  const check = decisionCheck({ outcome, rationale, cited, attachments: selected?.attachments });

  const download = async (artifactId: string, filename: string) => {
    if (!selected) return;
    setError(null);
    try {
      const blob = await fieldAssessmentApi.downloadRemediationAttachment(
        engagementId,
        selected.remediation_id,
        artifactId,
      );
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      a.rel = 'noopener';
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
    } catch (e) {
      setError(
        e instanceof FieldAssessmentApiError ? downloadErrorMessage(e.status, e.code) : 'Request failed',
      );
    }
  };

  return (
    <div className="space-y-4" aria-label="remediation-queue">
      <div className="flex flex-wrap items-center gap-2">
        <label className="text-xs text-muted" htmlFor="rq-state">State</label>
        <select
          id="rq-state"
          className="rounded border border-border bg-surface-2 p-1 text-xs"
          value={state}
          onChange={(e) => setState(e.target.value)}
        >
          {STATES.map((s) => (
            <option key={s} value={s}>{s || 'All'}</option>
          ))}
        </select>
        <span className="text-xs text-muted">{total} remediation(s)</span>
      </div>

      {error && (
        <Alert variant="destructive">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}

      <ul className="divide-y divide-border rounded border border-border">
        {items.length === 0 && <li className="p-3 text-xs text-muted">No remediations in this state.</li>}
        {items.map((it) => (
          <li key={it.remediation_id}>
            <button
              type="button"
              className="w-full p-3 text-left text-xs hover:bg-surface-2"
              onClick={() => open(it.remediation_id)}
            >
              <span className="font-medium text-foreground">{it.title}</span>
              <span className="ml-2 text-muted">{it.task_state} · {it.priority} · finding {it.finding_id}</span>
            </button>
          </li>
        ))}
      </ul>

      {selected && (
        <section className="space-y-3 rounded border border-border p-3" aria-label="remediation-detail">
          <div className="flex flex-wrap gap-2 text-xs">
            <span className="font-medium text-foreground">State: {selected.task_state}</span>
            <span className={selected.ledger_integrity === 'VERIFIED' ? 'text-success' : 'text-danger'}>
              Ledger {selected.ledger_integrity}
            </span>
            {selected.ledger_problems.length > 0 && (
              <span className="text-danger">{selected.ledger_problems.join(', ')}</span>
            )}
          </div>

          <ol className="space-y-2 text-xs">
            {selected.events.map((ev) => (
              <li key={ev.event_id} className="rounded bg-surface-2 p-2">
                <p className="text-foreground">
                  #{ev.sequence} {ev.event_type} · {ev.actor_kind} · {ev.recorded_at}
                </p>
                <pre className="mt-1 max-h-40 overflow-auto font-mono text-[11px] text-muted">
                  {JSON.stringify(ev.payload, null, 2)}
                </pre>
                {ev.internal_payload && (
                  <pre className="mt-1 font-mono text-[11px] text-warning">
                    internal: {JSON.stringify(ev.internal_payload)}
                  </pre>
                )}
                <p className="font-mono text-[10px] text-muted">sha256 {ev.content_sha256}</p>
                {attachmentsFor(selected.attachments, ev.event_id).length > 0 && (
                  <ul className="mt-1 space-y-1" aria-label="customer-attachments">
                    {attachmentsFor(selected.attachments, ev.event_id).map((a) => {
                      const integrity = integrityLabel(a.integrity);
                      return (
                        <li key={a.artifact_id} className="flex flex-wrap items-center gap-2">
                          <span className="text-foreground">{a.filename}</span>
                          <span className="text-muted">{a.size_bytes} B</span>
                          <span
                            className={integrity.ok ? 'text-success' : 'text-danger'}
                            data-integrity={a.integrity}
                          >
                            {integrity.label}
                          </span>
                          <span className="font-mono text-[10px] text-muted">sha256 {a.sha256}</span>
                          {steps.attachmentsOpenable && integrity.ok && (
                            <button
                              type="button"
                              className="underline text-foreground"
                              onClick={() => download(a.artifact_id, a.filename)}
                            >
                              Open
                            </button>
                          )}
                        </li>
                      );
                    })}
                  </ul>
                )}
              </li>
            ))}
          </ol>

          {steps.canStart && (
            <Button
              disabled={busy}
              onClick={() =>
                run((k) => fieldAssessmentApi.startRemediationVerification(engagementId, selected.remediation_id, k))
              }
            >
              Start verification
            </Button>
          )}

          {steps.canDecide && (
            <form
              className="space-y-2"
              onSubmit={(e) => {
                e.preventDefault();
                run((k) =>
                  fieldAssessmentApi.decideRemediationVerification(
                    engagementId,
                    selected.remediation_id,
                    {
                      outcome,
                      method,
                      rationale: rationale.trim(),
                      limitations: limitations.split('\n').map((l) => l.trim()).filter(Boolean),
                      evidence_event_ids: cited,
                      internal_notes: internalNotes.trim() || undefined,
                    },
                    k,
                  ),
                );
              }}
            >
              <p className="text-xs font-semibold text-muted">Evidence reviewed</p>
              {evidence.map((ev) => (
                <label key={ev.event_id} className="flex items-center gap-2 text-xs">
                  <input
                    type="checkbox"
                    checked={cited.includes(ev.event_id)}
                    onChange={(e) =>
                      setCited((prev) =>
                        e.target.checked ? [...prev, ev.event_id] : prev.filter((x) => x !== ev.event_id),
                      )
                    }
                  />
                  #{ev.sequence} {String((ev.payload as { summary?: string }).summary ?? '')}
                </label>
              ))}
              <div className="flex flex-wrap gap-2">
                <select
                  aria-label="Outcome"
                  className="rounded border border-border bg-surface-2 p-1 text-xs"
                  value={outcome}
                  onChange={(e) => setOutcome(e.target.value as RemediationDecisionInput['outcome'])}
                >
                  <option value="VERIFIED">Verified</option>
                  <option value="INSUFFICIENT_EVIDENCE">Insufficient evidence</option>
                  <option value="NOT_REMEDIATED">Not remediated</option>
                </select>
                <select
                  aria-label="Method"
                  className="rounded border border-border bg-surface-2 p-1 text-xs"
                  value={method}
                  onChange={(e) => setMethod(e.target.value as RemediationDecisionInput['method'])}
                >
                  {METHODS.map((m) => (
                    <option key={m} value={m}>{m}</option>
                  ))}
                </select>
              </div>
              <Input
                aria-label="Customer-visible rationale"
                placeholder="Customer-visible rationale"
                value={rationale}
                onChange={(e) => setRationale(e.target.value)}
              />
              <textarea
                aria-label="Limitations"
                className="w-full rounded border border-border bg-surface-2 p-2 text-xs"
                placeholder="Limitations (one per line, customer-visible)"
                value={limitations}
                onChange={(e) => setLimitations(e.target.value)}
              />
              <textarea
                aria-label="Internal notes"
                className="w-full rounded border border-border bg-surface-2 p-2 text-xs"
                placeholder="Internal notes (never shown to the customer)"
                value={internalNotes}
                onChange={(e) => setInternalNotes(e.target.value)}
              />
              {!check.ok && rationale.trim() && <p className="text-xs text-warning">{check.reason}</p>}
              <Button type="submit" disabled={busy || !check.ok}>
                Record decision
              </Button>
            </form>
          )}

          {steps.canClose && (
            <form
              className="space-y-2"
              onSubmit={(e) => {
                e.preventDefault();
                run((k) =>
                  fieldAssessmentApi.closeRemediation(engagementId, selected.remediation_id, closeReason.trim(), k),
                );
              }}
            >
              <p className="text-xs text-muted">
                Closure requires finding.close and must be performed by someone other than the verifier.
              </p>
              <Input
                aria-label="Closure decision reason"
                placeholder="Closure decision reason"
                value={closeReason}
                onChange={(e) => setCloseReason(e.target.value)}
              />
              <Button type="submit" disabled={busy || !closeReason.trim()}>
                Close remediation
              </Button>
            </form>
          )}
        </section>
      )}
    </div>
  );
}
