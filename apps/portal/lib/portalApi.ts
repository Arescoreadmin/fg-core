/**
 * portalApi.ts
 *
 * Typed BFF client for the FrostGate Client Portal.
 * All requests are routed through the portal BFF proxy at /api/core,
 * which injects X-Tenant-ID server-side. The client never sends tenant_id.
 *
 * Security contract:
 *   - No tenant_id, UPN, or raw scan payloads in any request body.
 *   - Attestation submits go to pending_operator_review (operator must approve).
 *   - All reads are governance:read gated at the backend.
 *   - Writes (attestation POST, verify POST) are explicitly enumerated here.
 */

const BASE = '/api/core';

export class PortalApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = 'PortalApiError';
  }
}

/** Server-decided customer disclosure state (FG-C1-PORTAL-RELEASE-BOUNDARY-001). */
export interface DisclosureInfo {
  state: 'RELEASED' | 'DRAFT_REVIEW' | 'NOT_RELEASED';
  basis: string;
  report_version: number | null;
  report_generated_at: string | null;
  is_draft: boolean;
}

/** Core withheld this surface from portal customers (operator-only). */
export function isDisclosureWithheld(e: unknown): boolean {
  return e instanceof PortalApiError && e.status === 403 && e.code === 'PORTAL_DISCLOSURE_DENIED';
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    ...init,
    cache: 'no-store',
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers as Record<string, string> | undefined),
    },
  });
  if (!res.ok) {
    let code = `HTTP_${res.status}`;
    try {
      const body = await res.json();
      if (typeof body?.code === 'string') code = body.code;
    } catch {
      // ignore parse errors
    }
    throw new PortalApiError(res.status, code, `API error ${res.status}`);
  }
  return res.json() as Promise<T>;
}

// FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001: multipart (attachments). The
// browser sets the multipart boundary; no JSON Content-Type is forced.
async function requestMultipart<T>(path: string, form: FormData, headers: Record<string, string>): Promise<T> {
  const res = await fetch(`${BASE}${path}`, { method: 'POST', body: form, headers, cache: 'no-store' });
  if (!res.ok) {
    let code = `HTTP_${res.status}`;
    try {
      const body = await res.json();
      if (typeof body?.code === 'string') code = body.code;
      else if (typeof body?.detail?.code === 'string') code = body.detail.code;
    } catch {
      // ignore parse errors
    }
    throw new PortalApiError(res.status, code, `API error ${res.status}`);
  }
  return res.json() as Promise<T>;
}

async function requestBlob(path: string): Promise<Blob> {
  const res = await fetch(`${BASE}${path}`, { cache: 'no-store' });
  if (!res.ok) {
    throw new PortalApiError(res.status, `HTTP_${res.status}`, `Download error ${res.status}`);
  }
  return res.blob();
}

// ─── Types ────────────────────────────────────────────────────────────────────

export interface EngagementSummary {
  id: string;
  client_name: string;
  assessment_type: string;
  status: string;
  created_at: string;
  updated_at: string;
}

export interface EngagementListResponse {
  items: EngagementSummary[];
  cursor: string | null;
  total_count: number;
}

export interface FindingSummary {
  finding_id: string;
  title: string;
  finding_type: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  status: string;
  framework_mappings: string[];
  nist_ai_rmf_mappings: string[];
  remediation_hint: string | null;
  remediation_priority: number;
  effort_level: 'low' | 'medium' | 'high';
  created_at: string;
}

export interface FindingListResponse {
  items: FindingSummary[];
  /** null when nothing is disclosed (withheld is not zero). */
  total_count: number | null;
  disclosure?: DisclosureInfo;
}

export interface ReportVersionSummary {
  report_id: string;
  version: number;
  report_type: string | null;
  status: string;
  compiled_at: string;
  compiled_by: string | null;
  report_state?: {
    state?: string;
    marking?: string;
    release_blockers?: string[];
  } | null;
  manifest_hash?: string | null;
}

export interface ReportVersionListResponse {
  items: ReportVersionSummary[];
  total: number;
}

export interface ReportDocument {
  report_id: string;
  version: number;
  report_type: string | null;
  compiled_by: string | null;
  manifest_hash: string;
  section_hashes: Record<string, string>;
  signature: string | null;
  generated_at: string;
  schema_version: string;
  report: Record<string, unknown>;
}

// FG-C1-PORTAL-GOVERNED-DELIVERY-001: deliveries addressed to the signed-in
// named portal membership (customer projection; no internal identifiers).
export interface DeliveryReceiptStatus {
  acknowledged: boolean;
  acknowledged_at: string | null;
}

export interface PortalDelivery {
  delivery_id: string;
  artifact_type: 'assessment_report';
  artifact_format: 'application/json';
  report_version: number;
  made_available_at: string;
  availability: 'AVAILABLE' | 'NOT_CURRENTLY_AVAILABLE';
  artifact_sha256: string;
  artifact_bytes: number;
  manifest_hash: string | null;
  receipt: DeliveryReceiptStatus;
}

export interface PortalDeliveryList {
  items: PortalDelivery[];
  total_count: number;
  limit: number;
  offset: number;
  schema_version: string;
}

export interface DeliveryAcknowledgment {
  delivery_id: string;
  acknowledged: true;
  acknowledged_at: string;
  created: boolean;
  report_version: number;
  artifact_sha256: string;
  meaning: string;
  schema_version: string;
}

export interface ReportVerifyResult {
  valid: boolean;
  manifest_hash: string;
  verified_at: string | null;
}

export interface VerificationBundleComponentSummary {
  name: string;
  count: number;
  hash: string;
}

export interface VerificationBundle {
  bundle_id: string;
  engagement_id: string;
  bundle_hash: string;
  manifest_hash: string;
  verification_status: 'verified' | 'incomplete' | 'tamper_detected';
  coverage_status: 'complete' | 'partial' | 'missing_report' | 'missing_evidence' | 'missing_decisions' | 'tampered' | 'unknown';
  generated_by: string;
  generated_at: string;
  finding_count: number;
  evidence_count: number;
  interview_count: number;
  decision_count: number;
  risk_acceptance_count: number;
  exception_count: number;
  audit_event_count: number;
  engagement_audit_event_count: number;
  chain_of_custody_count: number;
  has_report: boolean;
  report_artifact_hash: string | null;
  report_artifact_hash_status: 'available' | 'not_available';
  tamper_details: string[] | null;
  component_summary: VerificationBundleComponentSummary[];
}

export interface VerificationBundleManifest {
  bundle_id: string;
  engagement_id: string;
  manifest_hash: string;
  bundle_hash: string;
  generated_at: string;
  generated_by: string;
  verification_status: 'verified' | 'incomplete' | 'tamper_detected';
  component_summary: VerificationBundleComponentSummary[];
}

export interface GovernanceAsset {
  asset_id: string;
  asset_name: string;
  asset_type: string;
  risk_tier: string;
  status: string;
  last_attested_at: string | null;
  next_attestation_due: string | null;
  owner_email: string | null;
}

export interface GovernanceAssetListResponse {
  items: GovernanceAsset[];
  total: number;
}

export interface AttestationRecord {
  attestation_id: string;
  asset_id: string;
  attestation_type: string;
  status: string;
  statement: string;
  notes: string | null;
  owner_email: string;
  effective_from: string | null;
  effective_until: string | null;
  attested_at: string;
}

export interface SubmitAttestationPayload {
  owner_email: string;
  attestation_type: string;
  statement: string;
  notes?: string;
}

export interface AttestationHealthSummary {
  compliant: number;
  due_soon: number;
  overdue: number;
  never_attested: number;
  total: number;
  health_pct: number;
}

export interface AffectedEntitySummary {
  entity_type: string;
  count: number;
  label: string;
}

export interface FindingExplanation {
  finding_id: string;
  finding_type: string;
  severity: string;
  title: string;
  plain_summary: string;
  what_it_means: string;
  affected_entities: AffectedEntitySummary[];
  registry_recommendation: string;
  remediation_steps: string[];
  evidence_count: number;
  source_scan_ids: string[];
  last_seen: string;
  explanation_confidence: number;
  signals_used: string[];
  framework_impact: string[];
  template: string;
  explanation_version: string;
  generated_at: string;
  schema_version: string;
}

export interface RemediationPhaseFinding {
  finding_id: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  status: string;
  finding_type: string;
  remediation_hint: string | null;
  remediation_priority: number;
  effort_level: 'low' | 'medium' | 'high' | 'not_estimated';
  nist_ai_rmf_mappings: Array<string | { framework?: string; control?: string }>;
  framework_mappings: string[];
  nist_controls_addressed: number;
}

export interface RemediationPhase {
  phase_id: string;
  label: string;
  window: string;
  findings: RemediationPhaseFinding[];
  compliance_delta_pct: number | null;
  nist_controls_addressed: number;
}

export interface RemediationRoadmap {
  engagement_id: string;
  current_coverage_pct: number | null;
  projected_coverage_pct: number | null;
  phases: RemediationPhase[];
  /** null when nothing is disclosed (withheld is not zero). */
  total_open_findings: number | null;
  schema_version: string;
  disclosure?: DisclosureInfo;
}

// FG-C1-CUSTOMER-REMEDIATION-LOOP-001 — governed customer remediation.
// Customers record ownership, progress and evidence and request verification;
// only an independent FrostGate verifier verifies and a separate authority
// closes. There is no customer "mark as resolved" operation.
export interface RemediationStatusInfo {
  code: string;
  label: string;
  next_action: string | null;
}

export interface RemediationHistoryEvent {
  event_id: string;
  sequence: number;
  event_type: string;
  actor_kind: 'customer_member' | 'verifier' | 'closure_authority';
  by_you: boolean;
  from_state: string | null;
  to_state: string | null;
  recorded_at: string;
  report_version: number | null;
  content_sha256: string;
  details: Record<string, unknown>;
}

export interface CustomerRemediation {
  remediation_id: string | null;
  state: string;
  status: RemediationStatusInfo;
  owner_assigned: boolean;
  owner_is_you: boolean;
  evidence_count: number;
  verification: {
    requested: boolean;
    latest_outcome: string | null;
    latest_rationale: string | null;
    latest_method: string | null;
    latest_limitations: string[];
    decided_at: string | null;
    independently_verified: boolean;
  };
  closed: boolean;
  closed_at: string | null;
  history: RemediationHistoryEvent[];
  evidence_meaning: string;
  verified_meaning: string;
  schema_version: string;
}

export interface CustomerRemediationDetail {
  finding: FindingSummary;
  remediation: CustomerRemediation;
  can_act: boolean;
  schema_version: string;
}

export interface CustomerRemediationActionResult {
  finding: FindingSummary;
  remediation: CustomerRemediation;
  event_id: string;
  created: boolean;
  schema_version: string;
}

export type RemediationEvidenceType =
  | 'DOCUMENT'
  | 'SCREENSHOT'
  | 'CONFIGURATION_EXPORT'
  | 'TICKET_REFERENCE'
  | 'ATTESTATION'
  | 'OTHER';

export interface RemediationEvidenceInput {
  summary: string;
  details?: string;
  evidence_type: RemediationEvidenceType;
  references: { label: string; uri?: string; sha256?: string }[];
  supersedes_event_id?: string;
}

export interface ContinuityGap {
  asset_id: string;
  asset_type: string;
  asset_name: string;
  risk_tier: string;
  days_overdue: number;
  staleness_index: number;
}

export interface ContinuityGapsResponse {
  items: ContinuityGap[];
  total: number;
}

export type ResponseStatus =
  | 'implemented'
  | 'partial'
  | 'not_implemented'
  | 'not_assessed'
  | 'not_applicable';

export interface QuestionnaireControlResponse {
  id: string;
  control_id: string;
  category: string;
  control_name: string;
  response_status: ResponseStatus;
  evidence_text: string | null;
  confidence_score: number | null;
  assessor_id: string | null;
  updated_at: string;
  evidence_sources: string[];
  scan_finding_count: number;
  fused_confidence: number | null;
}

export interface Questionnaire {
  id: string;
  engagement_id: string;
  framework: string;
  framework_version: string;
  status: string;
  submitted_at: string | null;
  submitted_by: string | null;
  schema_version: string;
  created_at: string;
  updated_at: string;
  responses: QuestionnaireControlResponse[];
}

export interface EngagementDetail extends EngagementSummary {
  client_domain: string | null;
  assessor_id: string;
  scheduled_date: string | null;
  engagement_metadata: Record<string, unknown> | null;
  schema_version: string;
}

export interface EngagementCounts {
  engagement_id: string;
  scan_results: number | null;
  document_analyses: number | null;
  field_observations: number | null;
  normalized_findings: number | null;
  evidence_links: number | null;
  open_findings: number | null;
  critical_findings: number | null;
  findings_by_severity: Record<string, number>;
  resolved_findings?: number | null;
  high_findings?: number | null;
  disclosure?: DisclosureInfo;
}

interface BackendEngagementSummary {
  engagement_id: string;
  total_scan_results?: number;
  total_document_analyses?: number;
  total_observations?: number;
  total_findings?: number;
  total_evidence_links?: number;
  findings_by_severity?: Record<string, number>;
  open_findings_count?: number;
  open_findings?: number;
  critical_findings_count?: number;
  critical_findings?: number;
  high_findings_count?: number;
  resolved_findings_count?: number;
  disclosure?: DisclosureInfo;
}

export interface ScanResult {
  id: string;
  engagement_id: string;
  source_type: string;
  schema_version: string;
  collected_at: string;
  evidence_hash: string;
  object_count: number;
  finding_count: number | null;
  created_at: string;
}

export interface ScanResultDetail extends ScanResult {
  normalized_payload: Record<string, unknown> | null;
}

export interface EngagementDocument {
  id: string;
  engagement_id: string;
  document_name: string;
  document_classification: string;
  document_hash: string | null;
  version_label: string | null;
  approved_by: string | null;
  approval_date: string | null;
  freshness_date: string | null;
  analysis_findings: string[];
  gaps_identified: string[];
  created_at: string;
  updated_at: string;
}

export interface Observation {
  id: string;
  engagement_id: string;
  domain: string;
  observation_type: 'gap' | 'strength' | 'concern' | 'finding' | 'note' | 'interview';
  severity: string;
  title: string;
  description: string;
  interview_role: string | null;
  linked_finding_ids: string[];
  assessor_id: string;
  created_at: string;
}

export interface EvidenceLink {
  id: string;
  engagement_id: string;
  source_entity_type: string;
  source_entity_id: string;
  evidence_entity_type: string;
  evidence_entity_id: string;
  link_metadata: Record<string, unknown> | null;
  created_at: string;
}

export interface AuditEvent {
  id: string;
  engagement_id: string;
  event_type: string;
  actor: string;
  reason_code: string | null;
  payload: Record<string, unknown>;
  created_at: string;
}

// ─── API Client ───────────────────────────────────────────────────────────────

export const portalApi = {
  // Engagements
  listEngagements(params?: { limit?: number; offset?: number }): Promise<EngagementListResponse> {
    const qs = new URLSearchParams();
    if (params?.limit != null) qs.set('limit', String(params.limit));
    if (params?.offset != null) qs.set('offset', String(params.offset));
    const q = qs.toString();
    return request(`/field-assessment/engagements${q ? `?${q}` : ''}`);
  },

  // Findings (read-only)
  listFindings(
    engagementId: string,
    params?: { severity?: string; status?: string; limit?: number; offset?: number },
  ): Promise<FindingListResponse> {
    const qs = new URLSearchParams();
    if (params?.severity) qs.set('severity', params.severity);
    if (params?.status) qs.set('status', params.status);
    if (params?.limit != null) qs.set('limit', String(params.limit));
    if (params?.offset != null) qs.set('offset', String(params.offset));
    const q = qs.toString();
    return request<Omit<FindingListResponse, 'items'> & { items: Array<FindingSummary & { id?: string }> }>(
      `/field-assessment/engagements/${engagementId}/findings${q ? `?${q}` : ''}`,
    ).then((response) => ({
      ...response,
      // The canonical API names the stable finding identity `id`; the portal
      // view model uses `finding_id`. Normalize at this boundary for React keys.
      items: response.items.map((finding) => ({
        ...finding,
        finding_id: finding.finding_id ?? finding.id ?? '',
      })),
    }));
  },

  // Reports
  listReports(
    engagementId: string,
    params?: { limit?: number; offset?: number },
  ): Promise<ReportVersionListResponse> {
    const query = new URLSearchParams({ engagement_id: engagementId });
    if (params?.limit != null) query.set('limit', String(params.limit));
    if (params?.offset != null) query.set('offset', String(params.offset));
    return request(`/portal/engagement/reports?${query.toString()}`);
  },

  getReport(engagementId: string, version: number): Promise<ReportDocument> {
    return request(`/field-assessment/engagements/${engagementId}/reports/${version}`);
  },

  exportReport(engagementId: string, version: number, format: 'json' | 'pdf'): Promise<Blob> {
    return requestBlob(
      `/field-assessment/engagements/${engagementId}/reports/${version}/export?format=${format}`,
    );
  },

  verifyReport(engagementId: string, version: number): Promise<ReportVerifyResult> {
    return request(`/field-assessment/engagements/${engagementId}/reports/${version}/verify`, {
      method: 'POST',
    });
  },

  // Governed deliveries (named portal membership)
  listDeliveries(
    engagementId: string,
    params?: { limit?: number; offset?: number },
  ): Promise<PortalDeliveryList> {
    const qs = new URLSearchParams();
    if (params?.limit != null) qs.set('limit', String(params.limit));
    if (params?.offset != null) qs.set('offset', String(params.offset));
    const q = qs.toString();
    return request(`/field-assessment/engagements/${engagementId}/deliveries${q ? `?${q}` : ''}`);
  },

  downloadDelivery(engagementId: string, deliveryId: string): Promise<Blob> {
    return requestBlob(
      `/field-assessment/engagements/${engagementId}/deliveries/${deliveryId}/artifact`,
    );
  },

  acknowledgeDelivery(
    engagementId: string,
    deliveryId: string,
    artifactSha256: string,
  ): Promise<DeliveryAcknowledgment> {
    return request(
      `/field-assessment/engagements/${engagementId}/deliveries/${deliveryId}/receipt`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ artifact_sha256: artifactSha256 }),
      },
    );
  },

  // Governance Assets
  listAssets(params?: { limit?: number; offset?: number }): Promise<GovernanceAsset[]> {
    const qs = new URLSearchParams();
    if (params?.limit != null) qs.set('limit', String(params.limit));
    if (params?.offset != null) qs.set('offset', String(params.offset));
    const q = qs.toString();
    return request(`/governance/assets${q ? `?${q}` : ''}`);
  },

  listAttestations(assetId: string): Promise<AttestationRecord[]> {
    return request(`/governance/assets/${assetId}/attestations`);
  },

  submitAttestation(
    assetId: string,
    payload: SubmitAttestationPayload,
  ): Promise<AttestationRecord> {
    return request(`/governance/assets/${assetId}/attestations`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  // Continuity
  getAttestationHealth(): Promise<AttestationHealthSummary> {
    return request('/governance/assets/attestation-health');
  },

  explainFinding(engagementId: string, findingId: string): Promise<FindingExplanation> {
    return request(
      `/field-assessment/engagements/${engagementId}/findings/${findingId}/explain`,
    );
  },

  listContinuityGaps(params?: {
    risk_tier?: string;
    days_overdue_min?: number;
  }): Promise<ContinuityGapsResponse> {
    const qs = new URLSearchParams();
    if (params?.risk_tier) qs.set('risk_tier', params.risk_tier);
    if (params?.days_overdue_min != null)
      qs.set('days_overdue_min', String(params.days_overdue_min));
    const q = qs.toString();
    return request(`/governance/assets/continuity-gaps${q ? `?${q}` : ''}`);
  },

  // Coverage matrix
  listQuestionnaires(engagementId: string): Promise<Questionnaire[]> {
    return request(`/field-assessment/engagements/${engagementId}/questionnaires`);
  },

  // Remediation roadmap
  getRemediationRoadmap(engagementId: string): Promise<RemediationRoadmap> {
    return request(`/field-assessment/engagements/${engagementId}/remediation-roadmap`);
  },

  // Governed customer remediation (FG-C1-CUSTOMER-REMEDIATION-LOOP-001).
  // Every write carries an Idempotency-Key the caller keeps until success, so
  // a retried submission is recorded once.
  getRemediation(engagementId: string, findingId: string): Promise<CustomerRemediationDetail> {
    return request(`/field-assessment/engagements/${engagementId}/remediation/${findingId}`);
  },

  remediationAction(
    engagementId: string,
    findingId: string,
    action: 'owner' | 'progress' | 'evidence' | 'verification-request',
    payload: Record<string, unknown>,
    idempotencyKey: string,
  ): Promise<CustomerRemediationActionResult> {
    return request(
      `/field-assessment/engagements/${engagementId}/remediation/${findingId}/${action}`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
        headers: { 'Idempotency-Key': idempotencyKey },
      },
    );
  },

  // FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001: evidence with attached files
  // (multipart; core recomputes and binds each SHA-256) and their read-back.
  submitRemediationEvidenceWithFiles(
    engagementId: string,
    findingId: string,
    form: FormData,
    idempotencyKey: string,
  ): Promise<CustomerRemediationActionResult> {
    return requestMultipart(
      `/field-assessment/engagements/${engagementId}/remediation/${findingId}/evidence-attachments`,
      form,
      { 'Idempotency-Key': idempotencyKey },
    );
  },

  downloadRemediationAttachment(engagementId: string, findingId: string, artifactId: string): Promise<Blob> {
    return requestBlob(
      `/field-assessment/engagements/${engagementId}/remediation/${findingId}/attachments/${artifactId}`,
    );
  },

  // Engagement detail
  getEngagement(engagementId: string): Promise<EngagementDetail> {
    return request(`/field-assessment/engagements/${engagementId}`);
  },

  async getEngagementSummary(engagementId: string): Promise<EngagementCounts> {
    const raw = await request<BackendEngagementSummary>(`/field-assessment/engagements/${engagementId}/summary`);
    const severity = raw.findings_by_severity ?? {};
    return {
      engagement_id: raw.engagement_id,
      scan_results: raw.total_scan_results ?? null,
      document_analyses: raw.total_document_analyses ?? null,
      field_observations: raw.total_observations ?? null,
      normalized_findings: raw.total_findings ?? null,
      evidence_links: raw.total_evidence_links ?? null,
      open_findings: raw.open_findings_count ?? raw.open_findings ?? null,
      critical_findings: raw.critical_findings_count ?? raw.critical_findings ?? severity.critical ?? null,
      high_findings: raw.high_findings_count ?? severity.high ?? null,
      resolved_findings: raw.resolved_findings_count ?? null,
      findings_by_severity: severity,
      disclosure: raw.disclosure,
    };
  },

  // Scans (read-only)
  listScans(engagementId: string): Promise<ScanResult[]> {
    return request(`/field-assessment/engagements/${engagementId}/scan-results`);
  },

  getScan(engagementId: string, scanResultId: string): Promise<ScanResultDetail> {
    return request(`/field-assessment/engagements/${engagementId}/scan-results/${scanResultId}`);
  },

  // Documents (read-only)
  listDocuments(engagementId: string): Promise<EngagementDocument[]> {
    return request(`/field-assessment/engagements/${engagementId}/document-analyses`);
  },

  // Observations & interviews (read-only)
  listObservations(
    engagementId: string,
    params?: { observation_type?: string },
  ): Promise<Observation[]> {
    const qs = new URLSearchParams();
    if (params?.observation_type) qs.set('observation_type', params.observation_type);
    const q = qs.toString();
    return request(
      `/field-assessment/engagements/${engagementId}/observations${q ? `?${q}` : ''}`,
    );
  },

  // Evidence links (read-only)
  listEvidenceLinks(engagementId: string): Promise<EvidenceLink[]> {
    return request(`/field-assessment/engagements/${engagementId}/evidence-links`);
  },

  // Audit trail (read-only)
  listAuditEvents(engagementId: string): Promise<AuditEvent[]> {
    return request(`/field-assessment/engagements/${engagementId}/audit-events`);
  },

  // Verification Bundle (PR 52) — read-only in portal
  getVerificationBundle(engagementId: string): Promise<VerificationBundle> {
    return request(`/field-assessment/engagements/${engagementId}/verification-bundle`);
  },

  getVerificationBundleManifest(engagementId: string): Promise<VerificationBundleManifest> {
    return request(`/field-assessment/engagements/${engagementId}/verification-bundle/manifest`);
  },
} as const;
