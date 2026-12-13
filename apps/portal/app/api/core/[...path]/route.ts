import { NextRequest, NextResponse } from 'next/server';
import {
  COOKIE_NAME,
  getSessionUser,
  getGrantSession,
  getPnuSessionToken,
  isProdLikeEnv,
} from '@/lib/session';
import { getRedisClient } from '@/lib/redis';
import { getPortalTenantApiKey } from '@/lib/tenant-registry';
import { isEngagementPath, isEngagementRouteAllowed } from '@/lib/coreDisclosureAllowlist';
import {
  readBoundedMultipartBody,
  isAttachmentUploadPath,
  multipartLengthAllowed,
} from '@/lib/remediationAttachments';

const CORE_API_URL = (process.env.CORE_API_URL || 'http://localhost:8000').replace(/\/$/, '');
const CORE_API_KEY = process.env.CORE_API_KEY;
const CORE_TENANT_ID = process.env.CORE_TENANT_ID;
const NODE_ENV = process.env.NODE_ENV || 'development';
const DEMO_TENANT_ALLOWLIST = (process.env.FG_PORTAL_DEMO_TENANTS || process.env.PORTAL_DEMO_TENANTS || '')
  .split(',')
  .map((value) => value.trim())
  .filter((value) => /^[a-zA-Z0-9_-]{1,128}$/.test(value));

function parseDemoTenantKeys(raw: string | undefined): Record<string, string> {
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    return Object.fromEntries(
      Object.entries(parsed)
        .map(([tenant, key]) => [tenant.trim(), typeof key === 'string' ? key.trim() : ''])
        .filter(([tenant, key]) => DEMO_TENANT_ALLOWLIST.includes(tenant) && key.length > 0),
    );
  } catch {
    return {};
  }
}

const DEMO_TENANT_API_KEYS = parseDemoTenantKeys(
  process.env.FG_PORTAL_DEMO_TENANT_KEYS || process.env.FG_DEMO_TENANT_API_KEYS,
);

async function resolveAuth(
  grantSession: { sessionId: string; tenantId: string | null } | null,
): Promise<{ tenantId: string | null; apiKey: string | null }> {
  // Prod cutover (PR B): grant sessions may only steer tenant selection in
  // dev/test. In prod-like environments the only trusted tenant context is
  // the one bound to the pnu1. session server-side (validated by the core
  // portal_scope middleware). This function is called for BOTH pnu1 and grant
  // paths, but in prod the pnu1 path is the only supported live surface.
  const allowDemoTenantSteering = !isProdLikeEnv();
  const sessionTenantId = grantSession?.tenantId ?? null;

  if (sessionTenantId && allowDemoTenantSteering) {
    // 1. Env var allowlist (no I/O, fast path)
    if (DEMO_TENANT_ALLOWLIST.includes(sessionTenantId)) {
      return { tenantId: sessionTenantId, apiKey: DEMO_TENANT_API_KEYS[sessionTenantId] || null };
    }
    // 2. Edge Config registry (dynamic — no redeploy needed when a new client is provisioned)
    const ecKey = await getPortalTenantApiKey(sessionTenantId);
    if (ecKey) {
      return { tenantId: sessionTenantId, apiKey: ecKey };
    }
  }

  // 3. Static fallback — the BFF service-account key against the console-
  // provisioned default tenant. Core still enforces tenant/engagement scoping
  // via the pnu1. session's membership record.
  return { tenantId: CORE_TENANT_ID || null, apiKey: CORE_API_KEY || null };
}

const _rlBuckets = new Map<string, { count: number; resetAt: number }>();
const RL_WINDOW_MS = Math.max(1000, parseInt(process.env.PORTAL_RL_WINDOW_MS || '60000', 10) || 60000);
const RL_MAX_REQUESTS = Math.max(1, parseInt(process.env.PORTAL_RL_MAX_REQUESTS || '60', 10) || 60);

async function checkRateLimit(key: string): Promise<boolean> {
  const redis = getRedisClient();
  if (redis) {
    try {
      const windowSec = Math.ceil(RL_WINDOW_MS / 1000);
      const count = await redis.incr(key);
      if (count === 1) await redis.expire(key, windowSec);
      return count <= RL_MAX_REQUESTS;
    } catch {
      // Redis unavailable — fall through to in-memory
    }
  }
  const now = Date.now();
  const entry = _rlBuckets.get(key);
  if (!entry || now >= entry.resetAt) {
    _rlBuckets.set(key, { count: 1, resetAt: now + RL_WINDOW_MS });
    return true;
  }
  entry.count += 1;
  return entry.count <= RL_MAX_REQUESTS;
}

// Portal proxy rules — read-only by default.
// Write paths are explicitly enumerated in PORTAL_WRITE_PATTERNS below.
// Response headers relayed from core (report download identity and state).
const RELAYED_RESPONSE_HEADERS = [
  'content-disposition',
  'x-report-state',
  'x-manifest-hash',
  'x-report-id',
  'x-report-version',
  'x-fg-disclosure-state',
  // FG-C1-PORTAL-GOVERNED-DELIVERY-001: delivered artifact verification.
  'x-fg-artifact-sha256',
  // FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001: attachment downloads are never sniffed or rendered.
  'x-content-type-options',
  'content-security-policy',
] as const;

const PROXY_RULES: Array<{ prefix: string; methods: ReadonlySet<string> }> = [
  { prefix: 'governance/assets', methods: new Set(['GET', 'HEAD']) },
  // field-assessment/engagements is NOT prefix-forwarded: exact templates
  // only, from lib/coreDisclosureAllowlist.ts (FG-C1-PORTAL-RELEASE-BOUNDARY-001).
  { prefix: 'ui/ai/chat', methods: new Set(['POST']) },
  { prefix: 'portal', methods: new Set(['GET', 'HEAD']) },
];

// Explicit write paths allowed through the portal BFF.
// All POST mutations from clients are soft-gated: attestations go to
// pending_operator_review; report verify is read-only at the backend.
const PORTAL_WRITE_PATTERNS: Array<{ pattern: RegExp; methods: ReadonlySet<string> }> = [
  {
    // POST governance/assets/{assetId}/attestations — submit client attestation
    pattern: /^governance\/assets\/[^/]+\/attestations$/,
    methods: new Set(['GET', 'POST', 'HEAD']),
  },
];

function isPortalPathAllowed(path: string[], method: string): boolean {
  // Engagement routes: exact customer-disclosure allowlist (report verify is
  // listed there; finding PATCH is not — core denies customer finding edits).
  if (isEngagementPath(path)) return isEngagementRouteAllowed(path, method);
  const joined = path.join('/');
  for (const { pattern, methods } of PORTAL_WRITE_PATTERNS) {
    if (pattern.test(joined)) return methods.has(method);
  }
  const rule = PROXY_RULES.find(
    (item) => joined === item.prefix || joined.startsWith(`${item.prefix}/`),
  );
  return !!rule && rule.methods.has(method);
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

function getRequestId(request: NextRequest): string {
  return request.headers.get('x-request-id') || crypto.randomUUID();
}

function jsonError(message: string, status: number, requestId: string): NextResponse {
  return NextResponse.json(
    { detail: message, code: `HTTP_${status}`, request_id: requestId },
    { status, headers: { 'Cache-Control': 'no-store', 'x-request-id': requestId } },
  );
}

function buildCoreUrl(path: string[], request: NextRequest): string {
  const incoming = new URL(request.url);
  const query = new URLSearchParams(incoming.search);
  // Never forward client-supplied tenant_id — resolved server-side from CORE_TENANT_ID
  query.delete('tenant_id');
  const qs = query.toString();
  return `${CORE_API_URL}/${path.join('/')}${qs ? `?${qs}` : ''}`;
}

async function proxyToCore(
  request: NextRequest,
  path: string[],
  requestId: string,
): Promise<NextResponse> {
  if (!isPortalPathAllowed(path, request.method)) {
    if (isEngagementPath(path)) {
      // Same contract as core's disclosure gate so the UI can show a
      // neutral "not shared in the client portal" state.
      return NextResponse.json(
        {
          detail: 'This information is not available in the client portal.',
          code: 'PORTAL_DISCLOSURE_DENIED',
          request_id: requestId,
        },
        { status: 403, headers: { 'Cache-Control': 'no-store', 'x-request-id': requestId } },
      );
    }
    return jsonError('Route/method is not permitted by portal policy', 403, requestId);
  }

  // FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001: multipart is accepted only on the
  // remediation evidence-attachments route, with a declared length within the
  // bound (core re-checks every file); everything else stays JSON/text.
  const isMultipart = (request.headers.get('content-type') || '').toLowerCase().startsWith('multipart/form-data');
  if (isMultipart && !isAttachmentUploadPath(path, request.method)) {
    return jsonError('Multipart bodies are not accepted on this route', 415, requestId);
  }
  if (isMultipart && !multipartLengthAllowed(request.headers.get('content-length'))) {
    return NextResponse.json(
      { detail: 'The attached files are too large.', code: 'PORTAL_ATTACHMENT_TOO_LARGE', request_id: requestId },
      { status: 413, headers: { 'Cache-Control': 'no-store', 'x-request-id': requestId } },
    );
  }

  const sessionToken = request.cookies.get(COOKIE_NAME)?.value;
  // Named-user path (PR B): the pnu1. cookie value IS the raw session token
  // that core validates against portal_user_sessions.token_fingerprint. If
  // present, prefer it over the legacy grant session; there is NO silent
  // fallback between the two — deterministic, token-prefix-discriminated.
  const pnuToken = getPnuSessionToken(sessionToken);
  const sessionUser = pnuToken ? null : await getSessionUser(sessionToken);
  const grantSession = pnuToken ? null : await getGrantSession(sessionToken);
  const sessionId = grantSession?.sessionId ?? null;
  const { tenantId, apiKey: coreApiKey } = await resolveAuth(grantSession);
  if (!tenantId) return jsonError('CORE_TENANT_ID is not configured', 500, requestId);
  if (!coreApiKey) return jsonError('Tenant API key is not configured', 500, requestId);

  const target = buildCoreUrl(path, request);
  try {
    const { hostname } = new URL(target);
    if (NODE_ENV !== 'development' && isPrivateHost(hostname)) {
      return jsonError('Target host is not allowed', 403, requestId);
    }
  } catch {
    return jsonError('Invalid upstream URL', 500, requestId);
  }

  const headers = new Headers();
  headers.set('X-API-Key', coreApiKey);
  headers.set('X-Tenant-ID', tenantId);
  headers.set('X-Request-ID', requestId);
  headers.set('X-Portal-Source', 'client-portal');

  if (pnuToken) {
    // Named-user session — forward the raw pnu1. token; core middleware
    // (portal_scope.PortalClientScopeMiddleware) dispatches on the pnu1.
    // prefix and validates membership + auth_version + engagement binding.
    headers.set('X-FG-Portal-Session', pnuToken);
  } else if (sessionId) {
    // Legacy grant session (dev/test only in prod-like env — see resolveAuth).
    headers.set('X-FG-Portal-Session', sessionId);
  }
  if (sessionUser) {
    headers.set('X-FG-User-ID', sessionUser.userId);
    headers.set('X-FG-User-Email', sessionUser.email);
    if (sessionUser.membershipVersion > 0) {
      headers.set('X-FG-Membership-ID', sessionUser.userId);
      headers.set('X-FG-Membership-Version', String(sessionUser.membershipVersion));
    }
  }

  const contentType = request.headers.get('content-type');
  if (
    contentType &&
    (request.method === 'POST' || request.method === 'PATCH' || request.method === 'PUT')
  ) {
    headers.set('Content-Type', contentType);
  }

  // FG-C1-CUSTOMER-REMEDIATION-LOOP-001: governed remediation writes carry a
  // client idempotency key; only a well-formed key is forwarded (core
  // validates it again and refuses a write without one).
  const idempotencyKey = request.headers.get('idempotency-key');
  if (request.method === 'POST' && idempotencyKey && /^[A-Za-z0-9._:-]{8,128}$/.test(idempotencyKey)) {
    headers.set('Idempotency-Key', idempotencyKey);
  }

  const init: RequestInit = { method: request.method, headers, cache: 'no-store' };
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    if (isMultipart) {
      // Bytes, never text: decoding a binary file as UTF-8 would corrupt it.
      const raw = await readBoundedMultipartBody(request.body);
      if (raw === null) {
        return NextResponse.json(
          { detail: 'The attached files are too large.', code: 'PORTAL_ATTACHMENT_TOO_LARGE', request_id: requestId },
          { status: 413, headers: { 'Cache-Control': 'no-store', 'x-request-id': requestId } },
        );
      }
      init.body = raw;
    } else {
      init.body = await request.text();
    }
  }

  console.info(`[portal-proxy] ${requestId} ${request.method} ${target}`);
  const response = await fetch(target, init);
  // Relay bytes, never text: decoding a binary body (e.g. a report PDF) as
  // UTF-8 replaces bytes with U+FFFD and corrupts the signed artifact.
  const body = await response.arrayBuffer();
  const out = new NextResponse(body, {
    status: response.status,
    headers: {
      'Cache-Control': 'no-store',
      'x-request-id': response.headers.get('x-request-id') || requestId,
    },
  });
  const ct = response.headers.get('content-type');
  if (ct) out.headers.set('content-type', ct);
  // Authoritative report state and artifact identity set by core.
  for (const name of RELAYED_RESPONSE_HEADERS) {
    const value = response.headers.get(name);
    if (value) out.headers.set(name, value);
  }
  return out;
}

type RouteCtx = { params: Promise<{ path: string[] }> };

async function handle(
  request: NextRequest,
  { params }: RouteCtx,
): Promise<NextResponse> {
  const requestId = getRequestId(request);
  const path = (await params).path || [];
  if (!path.length) return jsonError('Missing path', 400, requestId);

  const clientIp =
    request.headers.get('x-real-ip') ||
    request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ||
    'unknown';
  if (!(await checkRateLimit(`portal:${clientIp}`))) {
    return jsonError('Too many requests', 429, requestId);
  }

  return proxyToCore(request, path, requestId);
}

export async function GET(req: NextRequest, ctx: RouteCtx) {
  return handle(req, ctx);
}
export async function POST(req: NextRequest, ctx: RouteCtx) {
  return handle(req, ctx);
}
export async function HEAD(req: NextRequest, ctx: RouteCtx) {
  return handle(req, ctx);
}
export async function PATCH(req: NextRequest, ctx: RouteCtx) {
  return handle(req, ctx);
}
