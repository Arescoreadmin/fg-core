import { NextRequest, NextResponse } from 'next/server';
import { auth } from '@/auth';
import type { Session } from 'next-auth';
import { createHmac } from 'crypto';
import {
  canAccessCoreApiPath,
  isPlatformAdminSession,
  isTenantAdminSession,
  resolveConsolePrincipal,
  resolveTenantRequestAuthority,
} from '@/lib/consoleAccess';
import { getRateLimitStore, getBffRateLimitConfig, classifyRateLimitFailure } from '@/lib/rateLimitStore';
import {
  BFF_RATE_LIMIT_POLICY_VERSION,
  classifyBffRoute,
  deriveAuthenticatedRateLimitKey,
  derivePublicInvitationRateLimitKeys,
  getPublicInvitationRateLimitConfig,
  isWellFormedInvitationToken,
  resolveLimiterKeyMaterial,
  type BffRouteClassification,
  type RateLimitScope,
} from '@/lib/bffRateLimitPolicy';
import { getTenantApiKey } from '@/lib/tenant-registry';
import { internalGatewaySecret } from '@/lib/internal-gateway-secret';

const CORE_API_URL = (process.env.CORE_API_URL || 'http://localhost:8000').replace(/\/$/, '');
const CORE_API_KEY = process.env.FG_CORE_API_KEY ?? process.env.CORE_API_KEY;
const CORE_TENANT_ID = (process.env.CORE_TENANT_ID || '').trim();

// Allowable tenant_id character set: matches provision-tenant validation
const TENANT_ID_RE = /^[a-zA-Z0-9_-]{1,128}$/;
const NODE_ENV = process.env.NODE_ENV || 'development';
const ADMIN_GATEWAY_TOKEN = internalGatewaySecret();
const DELEGATION_SECRET_CURRENT = process.env.FG_GATEWAY_DELEGATION_SECRET_CURRENT;

// P-113.6 — Canonical Platform Administrator Credential Authority.
//
// PLATFORM_AUTH_MODE controls which credential is sent as X-API-Key on /admin/**
// paths.
//
//   COMPATIBILITY (default): X-API-Key = ADMIN_GATEWAY_TOKEN (same as before).
//     Path E in resolution.py recognises FG_INTERNAL_GATEWAY_SECRET as
//     admin_internal_token → platform.admin.  Use this mode until
//     FG_PLATFORM_ADMIN_KEY is provisioned and tested.
//
//   CANONICAL: X-API-Key = FG_PLATFORM_ADMIN_KEY (the canonical credential
//     issued by POST /admin/system/platform-admin/bootstrap).
//     X-FG-Internal-Token continues to carry FG_INTERNAL_GATEWAY_SECRET for the
//     require_internal_admin_gateway() dependency.
//     The two values MUST be distinct; startup validation below enforces this.
//
// Migration checklist before switching to CANONICAL:
//   1. Run POST /admin/system/platform-admin/bootstrap to issue the credential.
//   2. Set FG_PLATFORM_ADMIN_KEY in the Railway console BFF service.
//   3. Set PLATFORM_AUTH_MODE=CANONICAL in the Railway console BFF service.
//   4. Verify that FG_PLATFORM_ADMIN_KEY !== FG_INTERNAL_GATEWAY_SECRET.
//   5. Run test_client_production_e2e_002.py with FG_LIVE_PROOF=1.
const PLATFORM_AUTH_MODE = (process.env.PLATFORM_AUTH_MODE || 'COMPATIBILITY').trim().toUpperCase();
const FG_PLATFORM_ADMIN_KEY = (process.env.FG_PLATFORM_ADMIN_KEY || '').trim();

// Startup validation for CANONICAL mode.
if (PLATFORM_AUTH_MODE === 'CANONICAL') {
  if (!FG_PLATFORM_ADMIN_KEY) {
    console.error(
      '[STARTUP_FATAL] PLATFORM_AUTH_MODE=CANONICAL but FG_PLATFORM_ADMIN_KEY is not set. ' +
      'Admin operations will fail. Bootstrap the credential and set FG_PLATFORM_ADMIN_KEY.',
    );
  } else if (FG_PLATFORM_ADMIN_KEY === ADMIN_GATEWAY_TOKEN) {
    console.error(
      '[STARTUP_FATAL] FG_PLATFORM_ADMIN_KEY and FG_INTERNAL_GATEWAY_SECRET must be distinct values. ' +
      'Using the same secret for both is a security violation (Defect 3 / P-113.6).',
    );
  }
}
const PROD_LIKE_FG_ENVS = new Set(['prod', 'production', 'staging']);

const PROXY_RULES: Array<{ prefix: string; methods: ReadonlySet<string> }> = [
  { prefix: 'identity/invitations', methods: new Set(['GET', 'POST']) },
  { prefix: 'health/live', methods: new Set(['GET', 'HEAD']) },
  { prefix: 'health/ready', methods: new Set(['GET', 'HEAD']) },
  { prefix: 'stats/summary', methods: new Set(['GET', 'HEAD']) },
  { prefix: 'feed/live', methods: new Set(['GET', 'HEAD']) },
  { prefix: 'decisions', methods: new Set(['GET', 'HEAD']) },
  { prefix: 'forensics/chain/verify', methods: new Set(['GET', 'HEAD']) },
  { prefix: 'forensics/snapshot', methods: new Set(['GET', 'HEAD']) },
  { prefix: 'forensics/audit_trail', methods: new Set(['GET', 'HEAD']) },
  { prefix: 'keys', methods: new Set(['GET', 'POST', 'DELETE', 'HEAD']) },
  { prefix: 'control-tower/snapshot', methods: new Set(['GET', 'HEAD']) },
  { prefix: 'admin/connectors/status', methods: new Set(['GET', 'HEAD']) },
  { prefix: 'admin/connectors', methods: new Set(['POST', 'GET', 'HEAD']) },
  { prefix: 'admin/agent/devices', methods: new Set(['GET', 'HEAD']) },
  { prefix: 'admin/agent/quarantine', methods: new Set(['POST']) },
  { prefix: 'admin/agent/unquarantine', methods: new Set(['POST']) },
  { prefix: 'control-plane/lockers', methods: new Set(['GET', 'POST', 'HEAD']) },
  { prefix: 'audit/export', methods: new Set(['GET', 'HEAD']) },
  // Assessment + report flow: scoped-key-gated pre-tenant endpoints
  { prefix: 'ingest/assessment', methods: new Set(['GET', 'POST', 'PATCH', 'HEAD']) },
  // AI assistant chat — governed end-user surface
  { prefix: 'ui/ai/chat', methods: new Set(['POST']) },
  // Retrieval policy governance — tenant-scoped, governance:write gated
  { prefix: 'rag/retrieval-policy', methods: new Set(['GET', 'PUT', 'HEAD']) },
  // Corpus list (policy UI + corpus console) and corpus/document detail + ingestion routes
  { prefix: 'rag/corpora', methods: new Set(['GET', 'HEAD']) },
  // POST needed for retry-ingestion placeholder; GET/HEAD for document detail
  { prefix: 'rag/documents', methods: new Set(['GET', 'POST', 'HEAD']) },
  // Document ingestion UX — upload and upload list (PR 51)
  { prefix: 'rag/upload', methods: new Set(['POST']) },
  { prefix: 'rag/uploads', methods: new Set(['GET', 'HEAD']) },
  { prefix: 'ui/forensics/events', methods: new Set(['GET', 'HEAD']) },
  { prefix: 'ui/forensics/trace', methods: new Set(['GET', 'HEAD']) },
  // Provider governance console — tenant-scoped, ui:read gated (PR 53)
  { prefix: 'ui/provider/governance', methods: new Set(['GET', 'HEAD']) },
  { prefix: 'ui/provider/routing', methods: new Set(['GET', 'HEAD']) },
  { prefix: 'ui/provider/failover', methods: new Set(['GET', 'HEAD']) },
  // Retrieval evaluation foundation — tenant-scoped, ui:read gated (PR 53)
  { prefix: 'ui/evaluation/runs', methods: new Set(['GET', 'HEAD']) },
  { prefix: 'ui/evaluation/quality', methods: new Set(['GET', 'HEAD']) },
  // Readiness control-plane — tenant-scoped, control-plane:read gated (PR 91)
  // Read-only surface: no write paths exposed through the dashboard BFF.
  { prefix: 'control-plane/readiness/frameworks', methods: new Set(['GET', 'HEAD']) },
  { prefix: 'control-plane/readiness/assessments', methods: new Set(['GET', 'HEAD']) },
  { prefix: 'control-plane/readiness/domains', methods: new Set(['GET', 'HEAD']) },
  { prefix: 'control-plane/readiness/controls', methods: new Set(['GET', 'HEAD']) },
  { prefix: 'control-plane/readiness/maturity-tiers', methods: new Set(['GET', 'HEAD']) },
  // UI audit dashboard — tenant-scoped, ui:read gated (PR 92)
  // Read-only: exposes audit ledger summary, chain integrity, and status counts.
  { prefix: 'ui/audit/overview', methods: new Set(['GET', 'HEAD']) },
  { prefix: 'ui/audit/status', methods: new Set(['GET', 'HEAD']) },
  { prefix: 'ui/audit/chain-integrity', methods: new Set(['GET', 'HEAD']) },
  // Field Assessment Engagement Substrate — operator console (PR 2)
  // governance:write required for mutations; governance:read for queries.
  { prefix: 'field-assessment/engagements', methods: new Set(['GET', 'POST', 'PATCH', 'DELETE', 'HEAD']) },
  // Governance topology graph — tenant-scoped, governance:read/write gated (PR 20)
  { prefix: 'governance/graph', methods: new Set(['GET', 'POST', 'HEAD']) },
  // Governance assets — read-only blast-radius surface (PR 20)
  { prefix: 'governance/assets', methods: new Set(['GET', 'HEAD']) },
  // Workforce user management — admin:write gated; console admin panel
  { prefix: 'workforce/users', methods: new Set(['GET', 'POST', 'PATCH', 'HEAD']) },
  // Portal grant management — governance:write gated; console admin panel
  { prefix: 'portal/grants', methods: new Set(['GET', 'POST', 'DELETE', 'HEAD']) },
  // Identity Governance Control Plane — identity:read/write gated; console admin panel (PR4)
  { prefix: 'admin/identity/tenants', methods: new Set(['GET', 'POST', 'PUT', 'HEAD']) },
  { prefix: 'admin/identity/invitations', methods: new Set(['GET', 'POST', 'HEAD']) },
  // TENANT-ADMIN-001 delegated administration — admin gateway token, own-tenant scoped
  { prefix: 'admin/tenants', methods: new Set(['GET', 'POST', 'PATCH', 'DELETE', 'HEAD']) },
  // Executive Intelligence — governance:read gated; read-only surface (PR 18.6.7)
  { prefix: 'api/executive', methods: new Set(['GET', 'HEAD']) },
  // MSP-002 — MSP portfolio + customer approval console. GET/POST only: the
  // platform designation route (PUT admin/msp/organizations) is never proxied.
  { prefix: 'admin/msp/relationships', methods: new Set(['GET', 'POST']) },
  { prefix: 'admin/msp/customers', methods: new Set(['GET', 'POST']) },
  { prefix: 'admin/msp/portfolio', methods: new Set(['GET']) },
  // MSP-003 — assessment requests and onboarding referrals. GET/POST only.
  // Platform review routes (admin/msp/platform/...) are never proxied.
  { prefix: 'admin/msp/assessments', methods: new Set(['GET', 'POST']) },
  { prefix: 'admin/msp/onboarding', methods: new Set(['GET', 'POST']) },
  // MSP-007 — customer-controlled report sharing. GET/POST only.
  { prefix: 'admin/msp/report-shares', methods: new Set(['GET', 'POST']) },
  { prefix: 'admin/msp/reports', methods: new Set(['GET']) },
];

function getRequestId(request: NextRequest): string {
  return request.headers.get('x-request-id') || crypto.randomUUID();
}

function jsonError(message: string, status: number, requestId: string) {
  return NextResponse.json(
    { detail: message, code: `HTTP_${status}`, request_id: requestId },
    {
      status,
      headers: {
        'Cache-Control': 'no-store',
        'x-request-id': requestId,
      },
    },
  );
}

// Exhaustive public invitation error contract.
// Only these Core detail.code values are safe to surface to the browser on
// invitation/identity-recovery paths. Any other code normalizes to
// INVITATION_NOT_FOUND. SESSION_EXPIRED is not derived from Core — it is a
// BFF-level signal from absent session state (no Core call is made).
const INVITATION_SAFE_CODES = new Set([
  'INVITATION_EMAIL_MISMATCH',
  'IDENTITY_UNVERIFIED',
  'TENANT_NOT_AVAILABLE',
] as const);
type InvitationSafeCode = typeof INVITATION_SAFE_CODES extends Set<infer T> ? T : never;

/**
 * Canonical BFF credential error responses.
 * Returns structured JSON with a stable error code and request_id — never raw
 * Core error bodies, never key material, never stack traces.
 */
function credentialError(
  code:
    | 'CORE_AUTH_MISSING'
    | 'CORE_AUTH_REJECTED'
    | 'CORE_ACCESS_DENIED'
    | 'CREDENTIAL_NOT_FOUND'
    | 'CREDENTIAL_PERSISTENCE_UNAVAILABLE'
    | 'TENANT_NOT_FOUND'
    | 'OPERATOR_TENANT_NOT_ALLOWED'
    | 'OPERATOR_TENANT_VALIDATION_UNAVAILABLE'
    | 'CORE_UNAVAILABLE',
  status: number,
  requestId: string,
  tenantId?: string,
) {
  const body: Record<string, string> = { error: code, request_id: requestId };
  if (tenantId) body.tenant_id = tenantId;
  return NextResponse.json(body, {
    status,
    headers: { 'Cache-Control': 'no-store', 'x-request-id': requestId },
  });
}

function isProdLikeEnv(): boolean {
  const nodeEnv = (process.env.NODE_ENV || '').trim().toLowerCase();
  const fgEnv = (process.env.FG_ENV || '').trim().toLowerCase();
  return nodeEnv === 'production' || PROD_LIKE_FG_ENVS.has(fgEnv);
}

function tenantContextError(
  code: 'TENANT_CONTEXT_MISSING' | 'TENANT_CONTEXT_INVALID',
  requestId: string,
  tenantId?: string,
) {
  const body: Record<string, string> = {
    error: code,
    request_id: requestId,
  };
  if (tenantId) body.tenant_id = tenantId;
  return NextResponse.json(body, {
    status: 500,
    headers: { 'Cache-Control': 'no-store', 'x-request-id': requestId },
  });
}

function resolveConfiguredOperatorTenant(requestId: string): { tenantId: string } | NextResponse {
  const tenantId = CORE_TENANT_ID;
  if (!isProdLikeEnv()) return { tenantId };

  if (!tenantId) {
    console.warn(`[core-proxy] TENANT_CONTEXT_MISSING CORE_TENANT_ID absent request_id=${requestId}`);
    return tenantContextError('TENANT_CONTEXT_MISSING', requestId);
  }
  if (tenantId.toLowerCase() === 'default') {
    console.warn(`[core-proxy] TENANT_CONTEXT_INVALID CORE_TENANT_ID=default request_id=${requestId}`);
    return tenantContextError('TENANT_CONTEXT_INVALID', requestId, tenantId);
  }
  if (!TENANT_ID_RE.test(tenantId)) {
    console.warn(`[core-proxy] TENANT_CONTEXT_INVALID malformed CORE_TENANT_ID request_id=${requestId}`);
    return tenantContextError('TENANT_CONTEXT_INVALID', requestId);
  }
  return { tenantId };
}

type ClassifiedRoute = Extract<BffRouteClassification, { ok: true }>;

type RateLimitOutcome = 'denied_quota' | 'denied_unavailable';
/**
 * Which budget denied the request. 'invitation_global' is the alert signal
 * for deployment-wide preflight exhaustion (see docs/INFRASTRUCTURE_SETUP.md).
 */
type RateLimitBudget = 'principal' | 'invitation_token' | 'invitation_global';

// Audit events are emitted for deny decisions only, and at most once per
// AUDIT_THROTTLE_MS per (outcome, reason, family) with a suppressed count, so a
// prolonged outage cannot amplify logs. The map is bounded by the finite
// family × outcome × reason space.
const AUDIT_THROTTLE_MS = 10_000;
const auditThrottle = new Map<string, { last: number; suppressed: number }>();

function emitRateLimitEvent(fields: {
  requestId: string;
  route: ClassifiedRoute;
  outcome: RateLimitOutcome;
  backendHealth: string;
  partitionRef?: string;
  budget?: RateLimitBudget;
}): void {
  const throttleKey = `${fields.outcome}:${fields.backendHealth}:${fields.route.familyId}:${fields.budget ?? '-'}`;
  const now = Date.now();
  const entry = auditThrottle.get(throttleKey);
  if (entry && now - entry.last < AUDIT_THROTTLE_MS) {
    entry.suppressed += 1;
    return;
  }
  const suppressed = entry?.suppressed ?? 0;
  auditThrottle.set(throttleKey, { last: now, suppressed: 0 });
  // Never includes tenant ids, subjects, tokens, client IPs, URLs or headers.
  const event = {
    event: fields.outcome === 'denied_unavailable'
      ? 'bff_rate_limit_enforcement_unavailable'
      : 'bff_rate_limit_quota_exceeded',
    policy_version: BFF_RATE_LIMIT_POLICY_VERSION,
    request_id: fields.requestId,
    route_family: fields.route.familyId,
    method: fields.route.method,
    risk_tier: fields.route.tier,
    outcome: fields.outcome,
    backend_health: fields.backendHealth,
    budget: fields.budget ?? null,
    partition_ref: fields.partitionRef ?? null,
    suppressed_since_last: suppressed,
    ts: new Date(now).toISOString(),
  };
  console.warn(`[core-proxy] ${JSON.stringify(event)}`);
}

function rateLimitUnavailable(
  requestId: string,
  route: ClassifiedRoute,
  backendHealth: string,
  partitionRef?: string,
): NextResponse {
  emitRateLimitEvent({ requestId, route, outcome: 'denied_unavailable', backendHealth, partitionRef });
  // FG-849-REPAIR-001: every tier fails closed. Stable, minimal body — no
  // backend name, URL, credential or stack trace.
  return NextResponse.json(
    { detail: 'Rate-limit enforcement unavailable', code: 'BFF_RATE_LIMIT_UNAVAILABLE', request_id: requestId },
    {
      status: 503,
      headers: { 'Cache-Control': 'no-store', 'x-request-id': requestId, 'Retry-After': '5' },
    },
  );
}

/**
 * Build the rate-limit key in the format:
 *   fg:bff:rl:v1:{route_group}:{opaque partition}
 *
 * - route_group: first path segment of a classified route (e.g. "decisions")
 * - tenantId: tenant resolved by resolveAuthorizedTenant (or a fixed
 *   tenant-independent scope label) — never a browser-supplied value
 * - principal: authenticated session subject (session.user.id)
 *
 * The partition is an HMAC under a server-only key (lib/bffRateLimitPolicy.ts).
 * No request header — x-frostgate-user, x-real-ip, x-forwarded-for,
 * x-tenant-id — contributes to the key, so rotating them cannot mint quota.
 */
function buildRateLimitKey(
  limiterKey: Buffer,
  routeGroup: string,
  scope: RateLimitScope,
  tenantId: string,
  principal: string,
): { key: string; partitionRef: string } {
  return deriveAuthenticatedRateLimitKey(limiterKey, routeGroup, scope, tenantId, principal);
}

async function applyRateLimits(
  requestId: string,
  route: ClassifiedRoute,
  checks: ReadonlyArray<{ key: string; maxRequests: number; budget: RateLimitBudget }>,
  partitionRef: string,
): Promise<NextResponse | null> {
  const { windowSec } = getBffRateLimitConfig();
  const storeResult = await getRateLimitStore();
  if (storeResult.unavailable) {
    return rateLimitUnavailable(requestId, route, storeResult.errorCode, partitionRef);
  }
  let exceeded: RateLimitBudget | null = null;
  try {
    for (const check of checks) {
      const result = await storeResult.store.increment(check.key, windowSec, check.maxRequests);
      if (!result.allowed && !exceeded) exceeded = check.budget;
    }
  } catch (err) {
    // Any store failure is an enforcement failure: deny, never allow.
    return rateLimitUnavailable(requestId, route, classifyRateLimitFailure(err), partitionRef);
  }
  if (exceeded) {
    emitRateLimitEvent({ requestId, route, outcome: 'denied_quota', backendHealth: 'healthy', partitionRef, budget: exceeded });
    return jsonError('Too many requests', 429, requestId);
  }
  return null;
}

async function enforceRateLimit(
  requestId: string,
  routeGroup: string,
  tenantId: string,
  principal: string,
  route: ClassifiedRoute,
  scope: RateLimitScope = 'tenant',
): Promise<NextResponse | null> {
  const keyMaterial = resolveLimiterKeyMaterial();
  if (!keyMaterial.ok) return rateLimitUnavailable(requestId, route, keyMaterial.reason);
  const { maxRequests } = getBffRateLimitConfig();
  const { key, partitionRef } = buildRateLimitKey(keyMaterial.key, routeGroup, scope, tenantId, principal);
  return applyRateLimits(requestId, route, [{ key, maxRequests, budget: 'principal' }], partitionRef);
}

/**
 * Public invitation preflight: no session exists, and no client-IP header is
 * trusted. Bounded by a deployment-wide budget plus a per-token budget, both
 * in the shared store. Store failure denies (no unlimited token guessing).
 */
async function enforcePublicInvitationRateLimit(
  requestId: string,
  token: string,
  route: ClassifiedRoute,
): Promise<NextResponse | null> {
  const keyMaterial = resolveLimiterKeyMaterial();
  if (!keyMaterial.ok) return rateLimitUnavailable(requestId, route, keyMaterial.reason);
  const { globalMaxRequests, perTokenMaxRequests } = getPublicInvitationRateLimitConfig();
  const { globalKey, tokenKey, partitionRef } = derivePublicInvitationRateLimitKeys(keyMaterial.key, token);
  return applyRateLimits(
    requestId,
    route,
    [
      { key: tokenKey, maxRequests: perTokenMaxRequests, budget: 'invitation_token' },
      { key: globalKey, maxRequests: globalMaxRequests, budget: 'invitation_global' },
    ],
    partitionRef,
  );
}

function invitationNotFound(requestId: string): NextResponse {
  return NextResponse.json(
    { detail: { code: 'INVITATION_NOT_FOUND' }, request_id: requestId },
    { status: 404, headers: { 'Cache-Control': 'no-store', 'x-request-id': requestId } },
  );
}

function resolveSessionPrincipal(session: Session): string | null {
  const id = (session.user as { id?: unknown } | undefined)?.id;
  if (typeof id !== 'string') return null;
  const trimmed = id.trim();
  return trimmed.length > 0 && trimmed.length <= 512 ? trimmed : null;
}

/**
 * Validates and authorizes a tenant_id from the request URL against the session.
 *
 * Returns { tenantId } when the operator is authorized to act on the requested
 * tenant, or a NextResponse error when authorization fails.
 *
 * Authorization rules:
 *   - No ?tenant_id param -> operator default (CORE_TENANT_ID) for non-tenant-admin paths
 *   - Workforce dashboard user routes retain operator default for internal sessions
 *   - internal_console → may act on any tenant
 *   - console_enabled_client → may only act on their own session tenant
 *   - All others → 403
 */
function tenantIdFromCorePath(path: string[]): string | null {
  if (path.length >= 4 && path[0] === 'admin' && path[1] === 'identity' && path[2] === 'tenants') {
    return path[3] || null;
  }
  // TENANT-ADMIN-001: /admin/tenants/{tenant_id}/...
  if (path.length >= 3 && path[0] === 'admin' && path[1] === 'tenants') {
    return path[2] || null;
  }
  return null;
}

function isInvitationAcceptancePath(path: string[]): boolean {
  const joined = path.join('/');
  return joined === 'identity/invitations' ||
    joined.startsWith('identity/invitations/');
}

function isInvitationAcceptSubpath(path: string[]): boolean {
  // Matches identity/invitations/{token}/accept only — not request-resend or preflight
  return path.length === 4 &&
    path[0] === 'identity' &&
    path[1] === 'invitations' &&
    path[3] === 'accept';
}

function isInvitationPreflightGet(path: string[], method: string): boolean {
  // Matches GET identity/invitations/{token} only — the public preflight endpoint.
  // P-113.10: unauthenticated GET allowed so the acceptance page can fetch
  // login_hint before triggering Auth0, enabling identity-type-aware sign-in.
  return method === 'GET' &&
    path.length === 3 &&
    path[0] === 'identity' &&
    path[1] === 'invitations';
}

function isTenantAdminCorePath(path: string[]): boolean {
  const joined = path.join('/');
  // admin/tenants is narrowed to the 3 delegated subroute families only;
  // platform lifecycle paths (suspend/activate/delete) must not receive
  // ADMIN_GATEWAY_TOKEN substitution for tenant_admin callers.
  const isTenantAdminSubroute =
    path.length >= 4 &&
    path[0] === 'admin' &&
    path[1] === 'tenants' &&
    (path[3] === 'invite-initial-admin' || path[3] === 'bootstrap-admin' || path[3] === 'users' || path[3] === 'portal-access' || path[3] === 'lifecycle' || path[3] === 'credential-administration');
  // MSP-002: every proxied MSP route is a delegated named-actor call. The
  // X-Tenant-ID is always the session's own tenant (an MSP or a customer);
  // a customer id in the path (customers/{id}/context) never selects it.
  const isMspConsolePath =
    joined.startsWith('admin/msp/relationships') ||
    joined.startsWith('admin/msp/customers') ||
    joined === 'admin/msp/portfolio' ||
    joined.startsWith('admin/msp/assessments/') ||
    joined.startsWith('admin/msp/onboarding/') ||
    joined === 'admin/msp/report-shares' ||
    joined.startsWith('admin/msp/report-shares/') ||
    joined.startsWith('admin/msp/reports/');
  return (
    isMspConsolePath ||
    joined.startsWith('workforce/users') ||
    joined === 'portal/grants' ||
    joined.startsWith('portal/grants/') ||
    joined.startsWith('admin/identity/tenants/') ||
    joined === 'admin/identity/invitations' ||
    joined.startsWith('admin/identity/invitations/') ||
    isTenantAdminSubroute
  );
}

function isFieldAssessmentMutationPath(path: string[], method: string): boolean {
  return (
    method !== 'GET' &&
    method !== 'HEAD' &&
    path.length >= 2 &&
    path[0] === 'field-assessment' &&
    path[1] === 'engagements'
  );
}

// FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001: a customer remediation attachment
// is readable only by the verifier of that remediation, so the read carries
// the named human (delegated actor), never the tenant service credential.
function isRemediationAttachmentReadPath(path: string[], method: string): boolean {
  return (
    (method === 'GET' || method === 'HEAD') &&
    path.length === 7 &&
    path[0] === 'field-assessment' &&
    path[1] === 'engagements' &&
    path[3] === 'remediation-queue' &&
    path[5] === 'attachments'
  );
}

function isPlatformAdminOnlyTenantPath(path: string[]): boolean {
  return (
    path.length >= 4 &&
    path[0] === 'admin' &&
    path[1] === 'tenants' &&
    (path[3] === 'invite-initial-admin' || path[3] === 'bootstrap-admin')
  );
}

function resolveAuthorizedTenant(
  request: NextRequest,
  path: string[],
  session: Session,
  requestId: string,
): { tenantId: string } | NextResponse {
  const url = new URL(request.url);
  const pathTenantId = tenantIdFromCorePath(path);
  const resolution = resolveTenantRequestAuthority(session, {
    queryTenantIds: url.searchParams.getAll('tenant_id'),
    pathTenantId,
    // Only the explicitly classified internal_console authority may select the
    // configured operator tenant. Human client sessions derive their canonical
    // session tenant when context is absent and can never enter this fallback.
    allowOperatorFallback: true,
  });

  if (!resolution.ok) {
    return NextResponse.json(
      {
        error: resolution.code,
        detail: resolution.message,
        request_id: requestId,
      },
      {
        status: resolution.status,
        headers: { 'Cache-Control': 'no-store', 'x-request-id': requestId },
      },
    );
  }

  if (resolution.operatorFallback) {
    return resolveConfiguredOperatorTenant(requestId);
  }

  return { tenantId: resolution.tenantId as string };
}

type CoreAuthResolution =
  | { tenantId: string; apiKey: string }
  | {
      tenantId: string;
      apiKey: null;
      errorCode:
        | 'CORE_AUTH_MISSING'
        | 'CREDENTIAL_PERSISTENCE_UNAVAILABLE'
        | 'TENANT_CONTEXT_MISSING'
        | 'TENANT_CONTEXT_INVALID'
        | 'TENANT_NOT_FOUND'
        | 'OPERATOR_TENANT_NOT_ALLOWED'
        | 'OPERATOR_TENANT_VALIDATION_UNAVAILABLE'
        | 'CORE_UNAVAILABLE';
    };

function configuredOperatorTenantContextError(): 'TENANT_CONTEXT_MISSING' | 'TENANT_CONTEXT_INVALID' | null {
  if (!isProdLikeEnv()) return null;
  if (!CORE_TENANT_ID) return 'TENANT_CONTEXT_MISSING';
  if (CORE_TENANT_ID.toLowerCase() === 'default') return 'TENANT_CONTEXT_INVALID';
  if (!TENANT_ID_RE.test(CORE_TENANT_ID)) return 'TENANT_CONTEXT_INVALID';
  return null;
}

type OperatorAuthorityValidation =
  | { ok: true }
  | {
      ok: false;
      errorCode:
        | 'TENANT_NOT_FOUND'
        | 'OPERATOR_TENANT_NOT_ALLOWED'
        | 'OPERATOR_TENANT_VALIDATION_UNAVAILABLE'
        | 'CORE_UNAVAILABLE';
    };

let operatorAuthorityCache: { tenantId: string; result: OperatorAuthorityValidation; expiresAt: number } | null = null;
const OPERATOR_AUTHORITY_CACHE_MS = 30_000;

async function validateConfiguredOperatorAuthority(requestId: string): Promise<OperatorAuthorityValidation> {
  if (!isProdLikeEnv()) return { ok: true };

  const now = Date.now();
  if (operatorAuthorityCache && operatorAuthorityCache.tenantId === CORE_TENANT_ID && operatorAuthorityCache.expiresAt > now) {
    return operatorAuthorityCache.result;
  }

  if (!ADMIN_GATEWAY_TOKEN) {
    console.warn(`[core-proxy] OPERATOR_TENANT_VALIDATION_UNAVAILABLE admin token absent request_id=${requestId}`);
    return { ok: false, errorCode: 'OPERATOR_TENANT_VALIDATION_UNAVAILABLE' };
  }

  const validationUrl = `${CORE_API_URL}/admin/tenants/${encodeURIComponent(CORE_TENANT_ID)}/operator-authority`;
  let result: OperatorAuthorityValidation;
  try {
    const response = await fetch(validationUrl, {
      method: 'GET',
      cache: 'no-store',
      headers: {
        'X-API-Key': ADMIN_GATEWAY_TOKEN,
        'X-FG-Internal-Token': ADMIN_GATEWAY_TOKEN,
        'X-Admin-Gateway-Internal': 'true',
        'X-Request-ID': requestId,
      },
    });

    if (response.ok) {
      const payload = await response.json().catch(() => null) as {
        tenant_kind?: string;
        lifecycle_state?: string;
        operator_authority_allowed?: boolean;
      } | null;
      const allowed =
        payload?.tenant_kind === 'internal_platform' &&
        payload?.lifecycle_state === 'active' &&
        payload?.operator_authority_allowed === true;
      result = allowed ? { ok: true } : { ok: false, errorCode: 'OPERATOR_TENANT_NOT_ALLOWED' };
    } else if (response.status === 404) {
      result = { ok: false, errorCode: 'TENANT_NOT_FOUND' };
    } else if (response.status === 401 || response.status === 403) {
      result = { ok: false, errorCode: 'OPERATOR_TENANT_NOT_ALLOWED' };
    } else if (response.status === 502 || response.status === 503 || response.status === 504) {
      result = { ok: false, errorCode: 'CORE_UNAVAILABLE' };
    } else {
      result = { ok: false, errorCode: 'OPERATOR_TENANT_VALIDATION_UNAVAILABLE' };
    }
  } catch {
    result = { ok: false, errorCode: 'CORE_UNAVAILABLE' };
  }

  operatorAuthorityCache = { tenantId: CORE_TENANT_ID, result, expiresAt: now + OPERATOR_AUTHORITY_CACHE_MS };
  if (!result.ok) {
    console.warn(`[core-proxy] ${result.errorCode} configured operator tenant rejected tenant_id=${CORE_TENANT_ID} request_id=${requestId}`);
  }
  return result;
}

async function resolveCoreAuth(tenantId: string, requestId: string): Promise<CoreAuthResolution> {
  if (!tenantId || tenantId === CORE_TENANT_ID) {
    const tenantContextCode = configuredOperatorTenantContextError();
    if (tenantContextCode) {
      console.warn(`[core-proxy] ${tenantContextCode} before CORE_API_KEY use request_id=${requestId}`);
      return { tenantId, apiKey: null, errorCode: tenantContextCode };
    }
    const authority = await validateConfiguredOperatorAuthority(requestId);
    if (!authority.ok) return { tenantId, apiKey: null, errorCode: authority.errorCode };
    if (CORE_API_KEY) return { tenantId, apiKey: CORE_API_KEY };
    console.warn(`[core-proxy] CORE_AUTH_MISSING env key absent request_id=${requestId}`);
    return { tenantId, apiKey: null, errorCode: 'CORE_AUTH_MISSING' };
  }
  const result = await getTenantApiKey(tenantId);
  if (result.key) return { tenantId, apiKey: result.key };
  if (result.unavailable) {
    console.warn(
      `[core-proxy] CREDENTIAL_PERSISTENCE_UNAVAILABLE tenant_id=${tenantId} request_id=${requestId}`,
    );
    return { tenantId, apiKey: null, errorCode: 'CREDENTIAL_PERSISTENCE_UNAVAILABLE' };
  }
  console.warn(
    `[core-proxy] CORE_AUTH_MISSING tenant_id=${tenantId} request_id=${requestId}`,
  );
  return { tenantId, apiKey: null, errorCode: 'CORE_AUTH_MISSING' };
}

function buildCoreUrl(path: string[], request: NextRequest, tenantId: string): string {
  const incoming = new URL(request.url);
  const query = new URLSearchParams(incoming.search);
  query.delete('tenant_id');
  if (tenantId) query.set('tenant_id', tenantId);
  return `${CORE_API_URL}/${path.join('/')}?${query.toString()}`.replace(/\?$/, '');
}

function isAlignmentArtifact(path: string[]) {
  return path.length === 1 && path[0] === 'alignment-artifact';
}

function buildAdminUrl(path: string[], request: NextRequest, tenantId: string): string {
  const incoming = new URL(request.url);
  const query = new URLSearchParams(incoming.search);
  query.delete('tenant_id');
  if (tenantId) query.set('tenant_id', tenantId);
  const qs = query.toString();
  return `${CORE_API_URL}/${path.join('/')}${qs ? `?${qs}` : ''}`;
}

function tenantIndependentRateLimitTenant(path: string[]): string {
  if (isAlignmentArtifact(path)) return 'alignment-artifact';
  return 'tenant-independent';
}

function isProxyPathAllowed(path: string[], method: string): boolean {
  const joined = path.join('/');
  const rule = PROXY_RULES.find((item) => joined === item.prefix || joined.startsWith(`${item.prefix}/`));
  if (!rule) return false;
  return rule.methods.has(method);
}

function isPrivateHost(hostname: string): boolean {
  if (hostname === 'localhost' || hostname.endsWith('.localhost')) return true;
  if (/^127\./.test(hostname)) return true;
  if (hostname === '::1') return true;
  if (/^10\./.test(hostname)) return true;
  if (/^192\.168\./.test(hostname)) return true;
  if (/^169\.254\./.test(hostname)) return true;
  if (/^100\.(6[4-9]|[789]\d|1[01]\d|12[0-7])\./.test(hostname)) return true;
  const m = hostname.match(/^172\.(\d{1,3})\./);
  if (m) {
    const second = Number(m[1]);
    if (second >= 16 && second <= 31) return true;
  }
  if (/^fe[89ab][0-9a-f]:/i.test(hostname)) return true;
  if (/^f[cd][0-9a-f]{2}:/i.test(hostname)) return true;
  return false;
}

type DelegationProof = {
  version: 'v1' | 'v2' | 'v3';
  issuedAt: number;
  expiresAt: number;
  proof: string;
};

function createDelegationProof(
  secret: string,
  requestId: string,
  tenantId: string,
  method: string,
  canonicalPath: string,
  actorSubject?: string,
  actorAuthority?: 'tenant_human' | 'internal_console',
): DelegationProof {
  const issuedAt = Math.floor(Date.now() / 1000);
  const expiresAt = issuedAt + 60;
  const version = actorSubject && actorAuthority ? 'v3' : actorSubject ? 'v2' : 'v1';
  const canonical = version === 'v3'
    ? `v3\n${requestId}\n${tenantId}\n${method.toUpperCase()}\n${canonicalPath}\n${issuedAt}\n${expiresAt}\n${actorSubject}\n${actorAuthority}`
    : actorSubject
    ? `v2\n${requestId}\n${tenantId}\n${method.toUpperCase()}\n${canonicalPath}\n${issuedAt}\n${expiresAt}\n${actorSubject}`
    : `v1\n${requestId}\n${tenantId}\n${method.toUpperCase()}\n${canonicalPath}\n${issuedAt}\n${expiresAt}`;
  const proof = createHmac('sha256', secret).update(canonical, 'utf8').digest('hex');
  return { version, issuedAt, expiresAt, proof };
}

async function proxyToCore(
  request: NextRequest,
  path: string[],
  requestId: string,
  tenantId: string,
  namedUserSub?: string,
  actorAuthority?: 'tenant_human' | 'internal_console',
): Promise<NextResponse> {
  const isTenantAdminPath = isTenantAdminCorePath(path);
  const isFieldAssessmentMutation = isFieldAssessmentMutationPath(path, request.method);
  const isRemediationAttachmentRead = isRemediationAttachmentReadPath(path, request.method);
  const requiresDelegatedActor = isTenantAdminPath || isFieldAssessmentMutation || isRemediationAttachmentRead;
  const isInvitationPath = isInvitationAcceptancePath(path);

  if (!isProxyPathAllowed(path, request.method)) {
    return jsonError('Route/method is not allowed by proxy policy', 403, requestId);
  }

  const headers = new Headers();
  headers.set('X-Request-ID', requestId);

  if (requiresDelegatedActor) {
    if (!ADMIN_GATEWAY_TOKEN) return jsonError('Admin gateway token is not configured', 503, requestId);
    if (!namedUserSub || !actorAuthority) {
      return jsonError('Delegated named actor authority required', 403, requestId);
    }
    // P-113.6: In CANONICAL mode, X-API-Key carries the platform_admin credential
    // (FG_PLATFORM_ADMIN_KEY) and X-FG-Internal-Token carries the gateway secret
    // (FG_INTERNAL_GATEWAY_SECRET).  In COMPATIBILITY mode both headers carry the
    // gateway secret — Path E in resolution.py recognises this combination.
    const platformAdminKey = PLATFORM_AUTH_MODE === 'CANONICAL' && FG_PLATFORM_ADMIN_KEY
      ? FG_PLATFORM_ADMIN_KEY
      : ADMIN_GATEWAY_TOKEN;
    headers.set('X-API-Key', platformAdminKey);
    headers.set('X-FG-Internal-Token', ADMIN_GATEWAY_TOKEN);
    headers.set('X-Admin-Gateway-Internal', 'true');
    if (tenantId) headers.set('X-Tenant-ID', tenantId);
    // Forward the named user's Auth0 subject so Core can satisfy require_tenant_admin().
    // The ADMIN_GATEWAY_TOKEN + delegation proof establish machine-level authority;
    // this header resolves which named user is acting for DB-canonical checks.
    headers.set('X-FG-Named-User-Sub', namedUserSub);
    headers.set('X-FG-Actor-Authority', actorAuthority);
    if (DELEGATION_SECRET_CURRENT) {
      const canonicalPath = '/' + path.join('/');
      const delegation = createDelegationProof(
        DELEGATION_SECRET_CURRENT,
        requestId,
        tenantId,
        request.method,
        canonicalPath,
        namedUserSub,
        actorAuthority,
      );
      headers.set('X-FG-Delegation-Version', delegation.version);
      headers.set('X-FG-Delegation-Issued-At', String(delegation.issuedAt));
      headers.set('X-FG-Delegation-Expires-At', String(delegation.expiresAt));
      headers.set('X-FG-Delegation-Proof', delegation.proof);
    } else if (isProdLikeEnv()) {
      console.error(
        `[STARTUP_FATAL] FG_GATEWAY_DELEGATION_SECRET_CURRENT is not configured — ` +
        `admin-gateway delegation proof cannot be created request_id=${requestId}`,
      );
      return jsonError('Admin gateway delegation secret not configured', 503, requestId);
    }
  } else if (isInvitationPath) {
    // Invitation acceptance: platform-admin machine credential (gateway auth) +
    // trusted named-user identity headers. The named-user headers are an identity
    // transport only — Core's invitation lock + email match provide authority.
    //
    // GET preflight + POST request-resend: no auth headers (public, token-authed).
    // POST accept: gateway auth + named-user session headers (injected below).
    if (request.method === 'POST' && isInvitationAcceptSubpath(path)) {
      if (!ADMIN_GATEWAY_TOKEN) return jsonError('Admin gateway token is not configured', 503, requestId);
      const platformAdminKey = PLATFORM_AUTH_MODE === 'CANONICAL' && FG_PLATFORM_ADMIN_KEY
        ? FG_PLATFORM_ADMIN_KEY
        : ADMIN_GATEWAY_TOKEN;
      headers.set('X-API-Key', platformAdminKey);
      headers.set('X-FG-Internal-Token', ADMIN_GATEWAY_TOKEN);
      headers.set('X-Admin-Gateway-Internal', 'true');
      // No tenant ID on this path — invitation determines tenant

      // Inject verified named-user identity from NextAuth session.
      // The session is already resolved in handle() — re-fetch here for the
      // invitation-path branch which needs emailVerified from the session.
      const session = await auth();
      if (!session) {
        // Session absent (expired or never established): signal the console to
        // re-auth rather than letting Core return 403 IDENTITY_UNVERIFIED, which
        // the console cannot distinguish from an email mismatch.
        return NextResponse.json(
          { error: 'SESSION_EXPIRED', request_id: requestId },
          { status: 401, headers: { 'Cache-Control': 'no-store', 'x-request-id': requestId } },
        );
      }
      if (session.user?.email) {
        headers.set('X-FG-Named-User-Email', session.user.email);
        headers.set('X-FG-Named-User-Sub', (session.user as { id?: string })?.id ?? '');
        // Only assert verified=true when the session confirms it — fail-closed otherwise
        headers.set(
          'X-FG-Named-User-Email-Verified',
          (session as { emailVerified?: boolean }).emailVerified === true ? 'true' : 'false',
        );
      }
    }
    // GET preflight + POST request-resend: no auth headers — Core endpoints are token-authed
  } else {
    const coreAuth = await resolveCoreAuth(tenantId, requestId);
    if (coreAuth.apiKey === null) {
      const errRes = coreAuth as Extract<CoreAuthResolution, { apiKey: null }>;
      if (errRes.errorCode === 'TENANT_CONTEXT_MISSING' || errRes.errorCode === 'TENANT_CONTEXT_INVALID') {
        return tenantContextError(errRes.errorCode, requestId, tenantId);
      }
      return credentialError(
        errRes.errorCode,
        errRes.errorCode === 'CREDENTIAL_PERSISTENCE_UNAVAILABLE' || errRes.errorCode === 'CORE_UNAVAILABLE' || errRes.errorCode === 'OPERATOR_TENANT_VALIDATION_UNAVAILABLE' ? 503 : errRes.errorCode === 'TENANT_NOT_FOUND' ? 404 : errRes.errorCode === 'OPERATOR_TENANT_NOT_ALLOWED' ? 403 : 401,
        requestId,
        tenantId,
      );
    }
    headers.set('X-API-Key', coreAuth.apiKey);
    if (coreAuth.tenantId) headers.set('X-Tenant-ID', coreAuth.tenantId);
  }

  const contentType = request.headers.get('content-type');
  if (contentType && (request.method === 'POST' || request.method === 'DELETE' || request.method === 'PATCH' || request.method === 'PUT')) {
    headers.set('Content-Type', contentType);
  }

  // FG-C1-CUSTOMER-REMEDIATION-LOOP-001: governed remediation decisions carry
  // an idempotency key; only a well-formed key is forwarded (core re-validates).
  const idempotencyKey = request.headers.get('idempotency-key');
  if (request.method === 'POST' && idempotencyKey && /^[A-Za-z0-9._:-]{8,128}$/.test(idempotencyKey)) {
    headers.set('Idempotency-Key', idempotencyKey);
  }

  const init: RequestInit = { method: request.method, headers, cache: 'no-store' };
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    // Invitation accept POST carries no body — the API endpoint explicitly rejects
    // any content-length > 0 and the middleware rejects text/plain.  Skip body
    // handling so Node.js fetch sends no body and no implicit Content-Type header.
    if (isInvitationPath && request.method === 'POST') {
      // intentionally no body
    } else {
      // For multipart uploads, stream the raw body and forward the content-type boundary.
      // For all other mutation methods, read as text (JSON payloads).
      const isMultipart = contentType?.toLowerCase().startsWith('multipart/form-data');
      if (isMultipart && request.body) {
        init.body = request.body;
        // duplex is required for streaming request bodies in some Node.js environments
        (init as Record<string, unknown>)['duplex'] = 'half';
      } else if (contentType?.toLowerCase().includes('application/json')) {
        const payload = await request.json();
        if (payload && typeof payload === 'object' && !Array.isArray(payload)) {
          const {
            tenant_id: _ignoredTenantId,
            tenantId: _ignoredCamelTenantId,
            ...safePayload
          } = payload as Record<string, unknown>;
          init.body = JSON.stringify(safePayload);
        } else {
          init.body = JSON.stringify(payload);
        }
      } else {
        init.body = await request.text();
      }
    }
  }

  const target = isTenantAdminPath
    ? buildAdminUrl(path, request, tenantId)
    : buildCoreUrl(path, request, tenantId);
  // Invitation paths carry the one-time acceptance token: never log it.
  const logSurface = isInvitationPath ? `identity/invitations/[redacted]${path.length > 3 ? `/${path.slice(3).join('/')}` : ''}` : path.join('/');
  const logTarget = isInvitationPath ? '[redacted]' : target;
  console.info(
    `[core-proxy] request_id=${requestId} method=${request.method} tenant_id=${tenantId || 'none'} surface=${logSurface} core_target=${logTarget} authority=${isTenantAdminPath ? 'admin_gateway' : 'tenant_credential'}`,
  );

  const response = await fetch(target, init);

  // Translate Core auth rejections and upstream outages into structured BFF errors.
  // Never pass raw 401/403 or 5xx bodies back to the browser — they may contain
  // key hints or internal detail. Always include request_id for traceability.
  if (response.status === 401) {
    console.warn(
      `[core-proxy] CORE_AUTH_REJECTED request_id=${requestId} tenant_id=${tenantId || 'none'} surface=${logSurface} core_target=${logTarget} authority=${isTenantAdminPath ? 'admin_gateway' : 'tenant_credential'} core_status=401 normalized_error=CORE_AUTH_REJECTED`,
    );
    return credentialError('CORE_AUTH_REJECTED', 401, requestId, tenantId);
  }
  if (response.status === 403 && isInvitationPath) {
    // Invitation/identity-recovery path: surface a safe subset of Core error codes
    // so the console can offer specific recovery actions (switch account, re-auth, etc.).
    // Only INVITATION_SAFE_CODES pass through; anything else collapses to a generic
    // safe code. Core message/detail body is never forwarded.
    let detailCode: string = 'INVITATION_NOT_FOUND';
    try {
      const body403 = await response.json() as { detail?: { code?: string } };
      const raw = body403?.detail?.code ?? '';
      if (INVITATION_SAFE_CODES.has(raw as InvitationSafeCode)) detailCode = raw;
    } catch { /* parse failure: retain safe default */ }
    console.warn(
      `[core-proxy] INVITATION_DENIED request_id=${requestId} surface=${logSurface} detail_code=${detailCode}`,
    );
    return NextResponse.json(
      { error: 'INVITATION_DENIED', detail_code: detailCode, request_id: requestId },
      { status: 403, headers: { 'Cache-Control': 'no-store', 'x-request-id': requestId } },
    );
  }
  if (response.status === 403) {
    console.warn(
      `[core-proxy] CORE_ACCESS_DENIED request_id=${requestId} tenant_id=${tenantId || 'none'} surface=${logSurface} core_target=${logTarget} authority=${isTenantAdminPath ? 'admin_gateway' : 'tenant_credential'} core_status=403 normalized_error=CORE_ACCESS_DENIED`,
    );
    return credentialError('CORE_ACCESS_DENIED', 403, requestId, tenantId);
  }
  if (response.status === 502 || response.status === 503 || response.status === 504) {
    console.warn(
      `[core-proxy] CORE_UNAVAILABLE request_id=${requestId} tenant_id=${tenantId || 'none'} surface=${logSurface} core_target=${logTarget} authority=${isTenantAdminPath ? 'admin_gateway' : 'tenant_credential'} core_status=${response.status} normalized_error=CORE_UNAVAILABLE`,
    );
    return credentialError('CORE_UNAVAILABLE', response.status, requestId, tenantId);
  }

  // Relay bytes, never text: a binary attachment must not be re-encoded.
  const body = await response.arrayBuffer();
  const out = new NextResponse(body, {
    status: response.status,
    headers: {
      'Cache-Control': 'no-store',
      'x-request-id': response.headers.get('x-request-id') || requestId,
    },
  });
  const responseContentType = response.headers.get('content-type');
  if (responseContentType) out.headers.set('content-type', responseContentType);
  const replayHeader = response.headers.get('idempotent-replay');
  if (replayHeader) out.headers.set('idempotent-replay', replayHeader);
  const hashHeader = response.headers.get('x-response-hash');
  if (hashHeader) out.headers.set('x-response-hash', hashHeader);
  if (isRemediationAttachmentRead) {
    for (const name of ['content-disposition', 'x-fg-artifact-sha256', 'x-content-type-options', 'content-security-policy']) {
      const value = response.headers.get(name);
      if (value) out.headers.set(name, value);
    }
  }
  return out;
}

async function getAlignmentArtifact(requestId: string): Promise<NextResponse> {
  const artifactUrl = process.env.ALIGNMENT_ARTIFACT_URL;
  if (!artifactUrl) {
    return NextResponse.json({ artifact: null }, { headers: { 'Cache-Control': 'no-store', 'x-request-id': requestId } });
  }

  const parsed = new URL(artifactUrl);
  if (NODE_ENV !== 'development' && parsed.protocol !== 'https:') {
    return jsonError('Alignment artifact URL must use https outside development', 400, requestId);
  }

  if (isPrivateHost(parsed.hostname)) {
    return jsonError('Alignment artifact host is not allowed', 403, requestId);
  }

  const allowlist = (process.env.ALIGNMENT_ARTIFACT_HOST_ALLOWLIST || '').split(',').map((v) => v.trim()).filter(Boolean);
  if (allowlist.length === 0 && NODE_ENV !== 'development') {
    return jsonError('ALIGNMENT_ARTIFACT_HOST_ALLOWLIST must be set outside development', 500, requestId);
  }

  if (allowlist.length > 0 && !allowlist.includes(parsed.host)) {
    return jsonError('Alignment artifact host is not allowed', 403, requestId);
  }

  const response = await fetch(artifactUrl, { cache: 'no-store' });
  if (!response.ok) {
    return NextResponse.json({ artifact: null }, { headers: { 'Cache-Control': 'no-store', 'x-request-id': requestId } });
  }

  try {
    const payload = await response.json();
    return NextResponse.json({ artifact: payload }, { headers: { 'Cache-Control': 'no-store', 'x-request-id': requestId } });
  } catch {
    return jsonError('Alignment artifact payload is not valid JSON', 502, requestId);
  }
}

function isLegacyAcceptInvite(path: string[], method: string): boolean {
  return (
    method === 'POST' &&
    path.length === 3 &&
    path[0] === 'workforce' &&
    path[1] === 'users' &&
    path[2] === 'accept-invite'
  );
}

type RouteCtx = { params: Promise<{ path: string[] }> };

async function handle(request: NextRequest, { params }: RouteCtx) {
  const requestId = getRequestId(request);
  const path = (await params).path || [];
  const routeGroup = path[0] || 'unknown';
  // FG-849-REPAIR-001: deterministic risk classification; unknown routes,
  // unknown methods and malformed segments are denied below, never defaulted.
  const route = classifyBffRoute(path, request.method);

  // P-113.10: invitation preflight GET is public — proxy unauthenticated so the
  // acceptance page can fetch login_hint before triggering Auth0.  The Core
  // endpoint carries no auth requirement and returns no sensitive internal IDs.
  if (isInvitationPreflightGet(path, request.method)) {
    if (!route.ok) return invitationNotFound(requestId);
    // Same response Core gives for an unknown token, without a Core call or a
    // quota increment: malformed tokens and any query parameters are rejected.
    if (!isWellFormedInvitationToken(path[2]) || new URL(request.url).search !== '') {
      return invitationNotFound(requestId);
    }
    const rate = await enforcePublicInvitationRateLimit(requestId, path[2], route);
    if (rate) return rate;
    return proxyToCore(request, path, requestId, '', undefined);
  }

  const session = await auth();
  if (!session?.user) {
    // Invitation accept POST needs SESSION_EXPIRED so the acceptance page can
    // trigger re-auth with the invitation URL preserved, rather than landing on
    // the generic 401 path which discards the acceptance intent.
    if (isInvitationAcceptSubpath(path) && request.method === 'POST') {
      return NextResponse.json(
        { error: 'SESSION_EXPIRED', request_id: requestId },
        { status: 401, headers: { 'Cache-Control': 'no-store', 'x-request-id': requestId } },
      );
    }
    return jsonError('Unauthorized', 401, requestId);
  }
  // Invitation acceptance uses machine credential + fgwi1.* token authority —
  // the user's session role is irrelevant. Bypass role check so roleless invitees
  // (not yet bound) can reach the preflight and accept endpoints.
  if (!isInvitationAcceptancePath(path) && !canAccessCoreApiPath(path, request.method, session)) {
    return jsonError('Forbidden for this console role', 403, requestId);
  }

  // Internal is not synonymous with Platform Admin. Gateway-backed human
  // administration is limited to an own-tenant Tenant Admin or the canonical
  // Support/Administrator allowlist. Developer, Operator, FieldAssessor, and
  // future internal roles must not inherit the gateway credential's authority.
  if (
    isTenantAdminCorePath(path) &&
    !isTenantAdminSession(session) &&
    !isPlatformAdminSession(session)
  ) {
    return jsonError('Tenant Admin or Platform Admin authority required', 403, requestId);
  }

  // Platform bootstrap/initial-admin operations are never tenant-admin
  // capabilities. The broad admin/tenants policy admits the own-tenant
  // administration families, so these two hidden subroutes need an explicit
  // positive Platform Admin check before gateway authority is attached.
  if (isPlatformAdminOnlyTenantPath(path) && !isPlatformAdminSession(session)) {
    return jsonError('Platform Admin authority required', 403, requestId);
  }

  if (!path.length) return jsonError('Missing path', 400, requestId);
  if (!route.ok) {
    return NextResponse.json(
      { detail: 'Route/method is not classified by rate-limit policy', code: 'BFF_ROUTE_UNCLASSIFIED', request_id: requestId },
      { status: 403, headers: { 'Cache-Control': 'no-store', 'x-request-id': requestId } },
    );
  }
  // The limiter principal is the authenticated session subject only.
  const principal = resolveSessionPrincipal(session);
  if (!principal) return jsonError('Authenticated principal could not be resolved', 401, requestId);

  if (isAlignmentArtifact(path) && request.method === 'GET') {
    const rate = await enforceRateLimit(
      requestId,
      routeGroup,
      tenantIndependentRateLimitTenant(path),
      principal,
      route,
      'tenant-independent',
    );
    if (rate) return rate;
    return getAlignmentArtifact(requestId);
  }

  // Invitation authority is the signed one-time token plus the authenticated
  // named user. It is tenant-independent at the BFF and must never borrow the
  // configured operator tenant merely because no tenant_id is present.
  if (isInvitationAcceptancePath(path)) {
    const rate = await enforceRateLimit(requestId, routeGroup, 'invitation', principal, route, 'tenant-independent');
    if (rate) return rate;
    const namedUserSub = (session.user as { id?: string })?.id ?? undefined;
    return proxyToCore(request, path, requestId, '', namedUserSub);
  }
  const tenantResolution = resolveAuthorizedTenant(request, path, session, requestId);
  if (tenantResolution instanceof NextResponse) return tenantResolution;
  const { tenantId } = tenantResolution;

  const rate = await enforceRateLimit(requestId, routeGroup, tenantId, principal, route);
  if (rate) return rate;

  // Explicit 410 tombstone: legacy raw-token accept-invite endpoint removed in PR5
  if (isLegacyAcceptInvite(path, request.method)) {
    return NextResponse.json(
      {
        detail: 'This endpoint has been removed. Use the governed identity invitation flow.',
        code: 'LEGACY_INVITE_ENDPOINT_REMOVED',
        request_id: requestId,
      },
      { status: 410, headers: { 'Cache-Control': 'no-store', 'x-request-id': requestId } },
    );
  }

  const namedUserSub = (session.user as { id?: string })?.id ?? undefined;
  const experienceClass = resolveConsolePrincipal(session).experienceClass;
  const actorAuthority = experienceClass === 'console_enabled_client'
    ? 'tenant_human'
    : experienceClass === 'internal_console'
      ? 'internal_console'
      : undefined;
  return proxyToCore(request, path, requestId, tenantId, namedUserSub, actorAuthority);
}

export async function GET(request: NextRequest, context: RouteCtx) {
  return handle(request, context);
}

export async function POST(request: NextRequest, context: RouteCtx) {
  return handle(request, context);
}

export async function PATCH(request: NextRequest, context: RouteCtx) {
  return handle(request, context);
}


export async function PUT(request: NextRequest, context: RouteCtx) {
  return handle(request, context);
}

export async function DELETE(request: NextRequest, context: RouteCtx) {
  return handle(request, context);
}

export async function HEAD(request: NextRequest, context: RouteCtx) {
  return handle(request, context);
}
