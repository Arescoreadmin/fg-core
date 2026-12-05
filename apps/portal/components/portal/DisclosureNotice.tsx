'use client';

/**
 * DisclosureNotice — FG-C1-PORTAL-RELEASE-BOUNDARY-001 (C1-GAP-0002).
 *
 * This subsystem is NOT standalone. It is a tenant-scoped component of the
 * Field Assessment Engagement Substrate.
 *
 * Renders the server-decided disclosure state. The browser never decides
 * what is released; it only explains the state core returned.
 */

import type { DisclosureInfo } from '@/lib/portalApi';

export default function DisclosureNotice({ disclosure }: { disclosure?: DisclosureInfo | null }) {
  if (!disclosure) return null;
  if (disclosure.state === 'NOT_RELEASED') {
    return (
      <div data-testid="disclosure-not-released" role="status" className="mb-4 rounded border border-border bg-surface-2 p-4 text-xs text-muted">
        <p className="text-sm font-medium text-foreground">Your assessment report has not been released yet</p>
        <p className="mt-1">
          Findings, severity counts and remediation guidance appear here after the assessment team completes
          independent quality review and releases your report.
        </p>
      </div>
    );
  }
  if (disclosure.state === 'DRAFT_REVIEW') {
    return (
      <div data-testid="disclosure-draft-review" role="status" className="mb-4 rounded border border-amber-500/30 bg-amber-500/10 p-4 text-xs text-amber-200">
        <p className="text-sm font-semibold">Draft for your review — not a released report</p>
        <p className="mt-1">
          Shown from draft report version {disclosure.report_version ?? '—'}. Content may change before release.
        </p>
      </div>
    );
  }
  return (
    <p data-testid="disclosure-released" className="mb-3 text-xs text-muted">
      From released report version {disclosure.report_version ?? '—'}.
    </p>
  );
}

export function WithheldNotice({ what }: { what: string }) {
  return (
    <div data-testid="disclosure-withheld" role="status" className="rounded border border-border bg-surface-2 p-4 text-xs text-muted">
      {what} is not shared in the client portal. Your released report contains the reviewed results.
    </div>
  );
}
