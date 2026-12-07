'use client';

/**
 * DeliveredReports — FG-C1-PORTAL-GOVERNED-DELIVERY-001 (C1-GAP-0003).
 *
 * This subsystem is NOT standalone. It is a tenant-scoped component of the
 * Field Assessment Engagement Substrate.
 *
 * Lists the assessment reports delivered to the signed-in named portal
 * membership. Core decides availability on every request (canonical release,
 * signed authorization, exact artifact identity); this view only shows it.
 * Acknowledgment is an explicit POST, never a side effect of viewing or
 * downloading.
 */

import { useCallback, useEffect, useRef, useState } from 'react';
import {
  portalApi,
  PortalApiError,
  type PortalDelivery,
} from '@/lib/portalApi';

const PAGE_SIZE = 20;

function formatDate(iso: string | null): string {
  if (!iso) return '';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

function deliveryError(e: unknown): string {
  if (e instanceof PortalApiError) {
    if (e.status === 403) return 'You do not have access to this delivery.';
    if (e.status === 404) return 'This delivery could not be found.';
    if (e.status === 409) return 'This report is not currently available. Contact your assessor.';
  }
  return 'Something went wrong. Please try again.';
}

function saveBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = window.document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function DeliveryRow({
  engagementId,
  delivery,
  onChange,
}: {
  engagementId: string;
  delivery: PortalDelivery;
  onChange: () => void;
}) {
  const [busy, setBusy] = useState<'download' | 'ack' | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const available = delivery.availability === 'AVAILABLE';

  async function download() {
    setBusy('download');
    setMessage(null);
    try {
      const blob = await portalApi.downloadDelivery(engagementId, delivery.delivery_id);
      saveBlob(blob, `frostgate-assessment-report-v${delivery.report_version}.json`);
    } catch (e) {
      setMessage(deliveryError(e));
    } finally {
      setBusy(null);
    }
  }

  async function acknowledge() {
    setBusy('ack');
    setMessage(null);
    try {
      await portalApi.acknowledgeDelivery(
        engagementId,
        delivery.delivery_id,
        delivery.artifact_sha256,
      );
      onChange();
    } catch (e) {
      setMessage(deliveryError(e));
    } finally {
      setBusy(null);
    }
  }

  return (
    <li
      className="rounded border border-border bg-surface-2 p-3 space-y-2"
      aria-label={`Delivered report version ${delivery.report_version}`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <p className="text-sm font-medium text-foreground">
            Assessment report, version {delivery.report_version}
          </p>
          <p className="text-xs text-muted">
            Made available {formatDate(delivery.made_available_at)}
          </p>
        </div>
        <span
          className={`inline-flex items-center rounded px-1.5 py-0.5 text-xs border font-medium ${
            available
              ? 'border-green-500/30 bg-green-500/5 text-green-300'
              : 'border-border bg-surface-3 text-muted'
          }`}
        >
          {available ? 'Released' : 'Not currently available'}
        </span>
      </div>

      <p className="text-xs text-muted break-all">
        SHA-256 of the delivered file: <span className="font-mono">{delivery.artifact_sha256}</span>
      </p>

      <div className="flex flex-wrap items-center gap-2">
        {available && (
          <button
            type="button"
            className="px-2 py-1 rounded border border-border text-xs hover:bg-surface-3 disabled:opacity-40"
            onClick={download}
            disabled={busy !== null}
            aria-busy={busy === 'download'}
          >
            {busy === 'download' ? 'Downloading…' : 'Download report'}
          </button>
        )}
        {delivery.receipt.acknowledged ? (
          <span className="text-xs text-green-300">
            Receipt acknowledged {formatDate(delivery.receipt.acknowledged_at)}
          </span>
        ) : (
          available && (
            <button
              type="button"
              className="px-2 py-1 rounded border border-border text-xs hover:bg-surface-3 disabled:opacity-40"
              onClick={acknowledge}
              disabled={busy !== null}
              aria-busy={busy === 'ack'}
            >
              {busy === 'ack' ? 'Recording…' : 'Acknowledge receipt'}
            </button>
          )
        )}
      </div>
      {!delivery.receipt.acknowledged && available && (
        <p className="text-xs text-muted">
          Acknowledging confirms you received this file. It is not acceptance of the findings,
          risk acceptance or approval of remediation.
        </p>
      )}
      {message && (
        <p className="text-xs text-red-300" role="alert">
          {message}
        </p>
      )}
    </li>
  );
}

export function DeliveredReports({ engagementId }: { engagementId: string }) {
  const [items, setItems] = useState<PortalDelivery[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const seqRef = useRef(0);

  const load = useCallback(
    async (nextOffset: number) => {
      const seq = ++seqRef.current;
      setLoading(true);
      setError(null);
      try {
        const result = await portalApi.listDeliveries(engagementId, {
          limit: PAGE_SIZE,
          offset: nextOffset,
        });
        if (seq !== seqRef.current) return;
        setItems(result.items);
        setTotal(result.total_count);
      } catch (e) {
        if (seq !== seqRef.current) return;
        // Deliveries are available only to named portal users.
        setError(e instanceof PortalApiError && e.status === 403 ? null : deliveryError(e));
        setItems([]);
        setTotal(0);
      } finally {
        if (seq === seqRef.current) setLoading(false);
      }
    },
    [engagementId],
  );

  useEffect(() => {
    setOffset(0);
    load(0);
  }, [load]);

  if (!loading && !error && total === 0) return null;

  return (
    <section className="space-y-2" aria-labelledby="delivered-reports-heading">
      <h2 id="delivered-reports-heading" className="text-base font-semibold text-foreground">
        Delivered to you
      </h2>
      {loading && <div className="h-16 rounded border border-border bg-surface-2 animate-pulse" aria-busy="true" />}
      {error && !loading && (
        <div className="rounded border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-200" role="alert">
          {error}
        </div>
      )}
      {!loading && items.length > 0 && (
        <ul className="space-y-2">
          {items.map((d) => (
            <DeliveryRow
              key={d.delivery_id}
              engagementId={engagementId}
              delivery={d}
              onChange={() => load(offset)}
            />
          ))}
        </ul>
      )}
      {total > PAGE_SIZE && (
        <div className="flex items-center justify-center gap-2 text-xs text-muted">
          <button
            type="button"
            className="px-2 py-1 rounded border border-border disabled:opacity-40"
            onClick={() => {
              const o = Math.max(0, offset - PAGE_SIZE);
              setOffset(o);
              load(o);
            }}
            disabled={offset === 0}
            aria-label="Previous deliveries"
          >
            ‹ Prev
          </button>
          <button
            type="button"
            className="px-2 py-1 rounded border border-border disabled:opacity-40"
            onClick={() => {
              const o = offset + PAGE_SIZE;
              setOffset(o);
              load(o);
            }}
            disabled={offset + PAGE_SIZE >= total}
            aria-label="Next deliveries"
          >
            Next ›
          </button>
        </div>
      )}
    </section>
  );
}
