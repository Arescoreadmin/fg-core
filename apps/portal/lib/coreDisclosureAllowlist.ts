/**
 * coreDisclosureAllowlist.ts — FG-C1-PORTAL-RELEASE-BOUNDARY-001 (C1-GAP-0002).
 *
 * This subsystem is NOT standalone. It is a tenant-scoped component of the
 * Field Assessment Engagement Substrate.
 *
 * Exact (method, route-template) allowlist for engagement routes the portal
 * BFF may forward to core.  It MUST be a subset of the core customer
 * disclosure registry (services/field_assessment/customer_disclosure.py
 * CUSTOMER_ROUTE_REGISTRY); tests/security/test_portal_disclosure_parity.py
 * fails the build on any drift.  Core remains the enforcement authority —
 * this list only narrows what the BFF will attempt.
 *
 * Format is parsed by the parity test: one entry per line,
 *   { method: 'GET', template: 'field-assessment/engagements/{engagement_id}' },
 */

export const ENGAGEMENT_ROUTE_PREFIX = 'field-assessment/engagements';

export const ENGAGEMENT_DISCLOSURE_ALLOWLIST: ReadonlyArray<{ method: string; template: string }> = [
  { method: 'GET', template: 'field-assessment/engagements' },
  { method: 'GET', template: 'field-assessment/engagements/{engagement_id}' },
  { method: 'GET', template: 'field-assessment/engagements/{engagement_id}/summary' },
  { method: 'GET', template: 'field-assessment/engagements/{engagement_id}/findings' },
  { method: 'GET', template: 'field-assessment/engagements/{engagement_id}/findings/{finding_id}' },
  { method: 'GET', template: 'field-assessment/engagements/{engagement_id}/remediation-roadmap' },
  { method: 'GET', template: 'field-assessment/engagements/{engagement_id}/reports' },
  { method: 'GET', template: 'field-assessment/engagements/{engagement_id}/reports/{version}' },
  { method: 'GET', template: 'field-assessment/engagements/{engagement_id}/reports/{version}/export' },
  { method: 'POST', template: 'field-assessment/engagements/{engagement_id}/reports/{version}/verify' },
  { method: 'GET', template: 'field-assessment/engagements/{engagement_id}/deliveries' },
  { method: 'GET', template: 'field-assessment/engagements/{engagement_id}/deliveries/{delivery_id}/artifact' },
  { method: 'POST', template: 'field-assessment/engagements/{engagement_id}/deliveries/{delivery_id}/receipt' },
  // FG-C1-CUSTOMER-REMEDIATION-LOOP-001: governed remediation (verification and closure are operator-only).
  { method: 'GET', template: 'field-assessment/engagements/{engagement_id}/remediation' },
  { method: 'GET', template: 'field-assessment/engagements/{engagement_id}/remediation/{finding_id}' },
  { method: 'POST', template: 'field-assessment/engagements/{engagement_id}/remediation/{finding_id}/owner' },
  { method: 'POST', template: 'field-assessment/engagements/{engagement_id}/remediation/{finding_id}/progress' },
  { method: 'POST', template: 'field-assessment/engagements/{engagement_id}/remediation/{finding_id}/evidence' },
  // FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001: evidence file attachments (multipart) and their read-back.
  { method: 'POST', template: 'field-assessment/engagements/{engagement_id}/remediation/{finding_id}/evidence-attachments' },
  { method: 'GET', template: 'field-assessment/engagements/{engagement_id}/remediation/{finding_id}/attachments/{artifact_id}' },
  { method: 'POST', template: 'field-assessment/engagements/{engagement_id}/remediation/{finding_id}/verification-request' },
];

const SEGMENT = /^[A-Za-z0-9_-]{1,128}$/;
const VERSION = /^\d{1,9}$/;

function segmentMatches(templatePart: string, actual: string): boolean {
  if (templatePart === '{version}') return VERSION.test(actual);
  if (templatePart.startsWith('{') && templatePart.endsWith('}')) return SEGMENT.test(actual);
  return templatePart === actual;
}

/** True when the path is under the engagement prefix (governed by this list). */
export function isEngagementPath(path: string[]): boolean {
  return path.join('/') === ENGAGEMENT_ROUTE_PREFIX || path.join('/').startsWith(`${ENGAGEMENT_ROUTE_PREFIX}/`);
}

/** Exact-template match; HEAD is treated as GET.  Anything else is denied. */
export function isEngagementRouteAllowed(path: string[], method: string): boolean {
  const m = method === 'HEAD' ? 'GET' : method;
  if (path.some((p) => p === '' || p === '.' || p === '..')) return false;
  return ENGAGEMENT_DISCLOSURE_ALLOWLIST.some(({ method: allowed, template }) => {
    if (allowed !== m) return false;
    const parts = template.split('/');
    if (parts.length !== path.length) return false;
    return parts.every((part, i) => segmentMatches(part, path[i]));
  });
}
