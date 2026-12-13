/**
 * FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001 (I-4.1) — behavioural tests.
 *
 * This subsystem is NOT standalone. It is a tenant-scoped component of the
 * Field Assessment Engagement Substrate.
 *
 * Executes (not greps) the panel decision logic (lib/remediationPanel.ts), the
 * attachment rules (lib/remediationAttachments.ts) and the REAL portal BFF
 * route (app/api/core/[...path]/route.ts) with only its external boundaries
 * replaced: the outbound fetch to core, the Redis client and the Edge Config
 * tenant registry. Core remains the authority for every rule tested here.
 */

'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const Module = require('node:module');
const path = require('node:path');
const test = require('node:test');
const ts = require('typescript');
const { loadTs } = require('./support/loadTs');

const A = loadTs('lib/remediationAttachments.ts');
const P = loadTs('lib/remediationPanel.ts');

const PNU = `pnu1.${'ab'.repeat(32)}`;

// ── attachment rules ────────────────────────────────────────────────────────

test('selection: accepts allowlisted files within the limits', () => {
  const r = A.validateSelection([
    { name: 'export.pdf', size: 1000, type: 'application/pdf' },
    { name: 'shot.PNG', size: 2000, type: '' },
    { name: 'rules.csv', size: 10, type: '' },
  ]);
  assert.equal(r.ok, true);
  assert.deepEqual(r.contentTypes, ['application/pdf', 'image/png', 'text/csv']);
  assert.equal(r.totalBytes, 3010);
});

test('selection: refuses too many, empty, oversized and unsupported files', () => {
  const one = { name: 'a.pdf', size: 1, type: 'application/pdf' };
  assert.equal(A.validateSelection(Array(A.REMEDIATION_ATTACHMENT_MAX_FILES + 1).fill(one)).code, 'ATTACHMENT_TOO_MANY');
  assert.equal(A.validateSelection([{ ...one, size: 0 }]).code, 'ATTACHMENT_EMPTY');
  const big = A.validateSelection([
    { ...one, size: A.REMEDIATION_ATTACHMENT_MAX_TOTAL_BYTES },
    { ...one, size: 1 },
  ]);
  assert.equal(big.code, 'ATTACHMENT_OVERSIZED');
  assert.equal(A.validateSelection([{ name: 'x.html', size: 5, type: 'text/html' }]).code, 'ATTACHMENT_UNSUPPORTED_TYPE');
  assert.equal(A.validateSelection([{ name: 'x.exe', size: 5, type: '' }]).code, 'ATTACHMENT_UNSUPPORTED_TYPE');
  // Exactly at the limit is accepted.
  assert.equal(A.validateSelection([{ ...one, size: A.REMEDIATION_ATTACHMENT_MAX_TOTAL_BYTES }]).ok, true);
});

test('content type: declared parameters stripped, extension fallback only when undeclared', () => {
  assert.equal(A.effectiveContentType('a.txt', 'text/plain; charset=utf-8'), 'text/plain');
  assert.equal(A.effectiveContentType('a.json', ''), 'application/json');
  assert.equal(A.effectiveContentType('a.pdf', 'application/x-msdownload'), 'application/x-msdownload');
  assert.equal(A.effectiveContentType('noext', ''), '');
});

test('sha256Hex matches the Node digest', async () => {
  const bytes = Buffer.from('%PDF-1.4 synthetic');
  const want = crypto.createHash('sha256').update(bytes).digest('hex');
  assert.equal(await A.sha256Hex(bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.length)), want);
});

test('multipart body carries the evidence JSON, typed files and one digest per file', async () => {
  const form = A.buildEvidenceFormData({ summary: 's', evidence_type: 'DOCUMENT', references: [] }, [
    { blob: new Blob(['%PDF-1']), name: 'a.pdf', contentType: 'application/pdf', sha256: 'a'.repeat(64) },
    { blob: new Blob(['x'], { type: 'text/plain' }), name: 'b.txt', contentType: 'text/plain', sha256: 'b'.repeat(64) },
  ]);
  assert.deepEqual(JSON.parse(form.get('evidence')), { summary: 's', evidence_type: 'DOCUMENT', references: [] });
  const files = form.getAll('files');
  assert.deepEqual(files.map((f) => [f.name, f.type]), [['a.pdf', 'application/pdf'], ['b.txt', 'text/plain']]);
  assert.deepEqual(form.getAll('expected_sha256'), ['a'.repeat(64), 'b'.repeat(64)]);
});

test('BFF bounds: only the attachment route takes multipart, with a declared bounded length', () => {
  const ok = ['field-assessment', 'engagements', 'e1', 'remediation', 'f1', 'evidence-attachments'];
  assert.equal(A.isAttachmentUploadPath(ok, 'POST'), true);
  assert.equal(A.isAttachmentUploadPath(ok, 'GET'), false);
  assert.equal(A.isAttachmentUploadPath([...ok.slice(0, 5), 'evidence'], 'POST'), false);
  assert.equal(A.isAttachmentUploadPath(['field-assessment', 'engagements', 'e1', 'artifacts', 'upload', 'x'], 'POST'), false);
  assert.equal(A.multipartLengthAllowed(String(A.REMEDIATION_ATTACHMENT_MAX_BODY_BYTES)), true);
  assert.equal(A.multipartLengthAllowed(String(A.REMEDIATION_ATTACHMENT_MAX_BODY_BYTES + 1)), false);
  for (const bad of [null, '', '0', '-1', '1e6', '12abc']) assert.equal(A.multipartLengthAllowed(bad), false, bad);
  // Below the 4.5 MB serverless request limit.
  assert.ok(A.REMEDIATION_ATTACHMENT_MAX_BODY_BYTES < 4_500_000);
});

// ── panel decisions ─────────────────────────────────────────────────────────

const base = {
  state: 'OPEN',
  owner_assigned: false,
  owner_is_you: false,
  evidence_count: 0,
  closed: false,
  verification: { independently_verified: false },
};

test('panel: only ownership is offered before an owner exists', () => {
  const c = P.panelControls(base, true);
  assert.equal(c.canTakeOwnership, true);
  assert.equal(c.canRecordWork || c.canAttachFiles || c.canRequestVerification, false);
});

test('panel: the owner with evidence in progress may attach and request verification', () => {
  const r = { ...base, state: 'IN_PROGRESS', owner_assigned: true, owner_is_you: true, evidence_count: 1 };
  const c = P.panelControls(r, true);
  assert.deepEqual([c.canRecordWork, c.canAttachFiles, c.canRequestVerification], [true, true, true]);
  assert.equal(P.panelControls({ ...r, owner_is_you: false }, true).canRequestVerification, false);
  assert.equal(P.panelControls({ ...r, evidence_count: 0 }, true).canRequestVerification, false);
  assert.equal(P.panelControls({ ...r, state: 'ASSIGNED' }, true).canRequestVerification, false);
});

test('panel: viewers, closed and under-verification remediations are read-only', () => {
  const r = { ...base, state: 'IN_PROGRESS', owner_assigned: true, owner_is_you: true, evidence_count: 1 };
  for (const [rem, canAct, reason] of [
    [r, false, 'Your portal role can view remediation but not act on it.'],
    [{ ...r, closed: true, state: 'COMPLETED' }, true, 'This remediation is closed.'],
    [{ ...r, state: 'READY_FOR_REVIEW' }, true, 'Awaiting independent verification.'],
    [{ ...r, state: 'VERIFYING' }, true, 'Awaiting independent verification.'],
  ]) {
    const c = P.panelControls(rem, canAct);
    assert.equal(c.canTakeOwnership || c.canRecordWork || c.canAttachFiles || c.canRequestVerification, false);
    assert.equal(c.readOnlyReason, reason);
  }
  assert.equal(P.panelControls({ ...r, verification: { independently_verified: true } }, true).showVerifiedMeaning, true);
});

test('panel: refusal codes map to customer messages; unknown codes never leak', () => {
  assert.match(P.errorMessage('ATTACHMENT_CONTENT_MISMATCH'), /does not match its type/);
  assert.match(P.errorMessage('ATTACHMENT_INTEGRITY_FAILURE'), /integrity/);
  assert.equal(P.errorMessage('SQL_ERROR_TABLE_FA_ARTIFACTS'), P.GENERIC_ERROR);
  assert.equal(P.errorMessage(undefined), P.GENERIC_ERROR);
  assert.equal(P.keepKeyAfterError('HTTP_502'), true); // retry records once
  assert.equal(P.keepKeyAfterError('IDEMPOTENCY_KEY_REUSED'), false);
  assert.equal(P.keepKeyAfterError('ATTACHMENT_DIGEST_MISMATCH'), false);
});

test('panel: history attachments keep only well-formed records', () => {
  const good = { artifact_id: '0f1e2d3c-aaaa-4bbb-8ccc-0123456789ab', filename: 'a.pdf', content_type: 'application/pdf', size_bytes: 3, sha256: 'a'.repeat(64) };
  const got = P.historyAttachments({
    attachments: [good, { ...good, artifact_id: '../../etc/passwd' }, { ...good, size_bytes: '3' }, null, 'x'],
  });
  assert.deepEqual(got, [good]);
  assert.deepEqual(P.historyAttachments({}), []);
  assert.deepEqual(P.historyAttachments({ attachments: 'nope' }), []);
  assert.equal(P.actorLabel('customer_member', true), 'You');
  assert.equal(P.actorLabel('verifier', false), 'FrostGate verifier');
});

test('panel: framework mappings render as labels whether strings or records', () => {
  assert.equal(P.mappingLabel('GOVERN 1.1'), 'GOVERN 1.1');
  assert.equal(P.mappingLabel({ framework: 'NIST AI RMF', control: 'MAP 2.3' }), 'NIST AI RMF MAP 2.3');
  assert.equal(P.mappingLabel({ control: 'MAP 2.3' }), 'MAP 2.3');
  assert.equal(P.mappingLabel({}), '');
  assert.equal(P.mappingLabel(null), '');
  assert.equal(P.mappingLabel(7), '');
});

test('panel component uses the tested decision modules', () => {
  const src = fs.readFileSync(path.join(__dirname, '..', 'app', 'remediation', 'GovernedRemediationPanel.tsx'), 'utf8');
  for (const name of ['panelControls', 'validateSelection', 'buildEvidenceFormData', 'sha256Hex', 'historyAttachments', 'submitRemediationEvidenceWithFiles']) {
    assert.ok(src.includes(name), name);
  }
});

// ── the real portal BFF route ───────────────────────────────────────────────

const PORTAL_ROOT = path.join(__dirname, '..');
const portalRequire = Module.createRequire(path.join(PORTAL_ROOT, 'package.json'));

function loadRoute() {
  const cache = new Map();
  const stubs = {
    '@/lib/redis': { getRedisClient: () => null },
    '@/lib/tenant-registry': { getPortalTenantApiKey: async () => null },
  };
  function resolve(base) {
    for (const ext of ['', '.ts', '.tsx', '.js']) {
      if (fs.existsSync(base + ext) && fs.statSync(base + ext).isFile()) return base + ext;
    }
    throw new Error(`cannot resolve ${base}`);
  }
  function load(file) {
    if (cache.has(file)) return cache.get(file).exports;
    const src = fs.readFileSync(file, 'utf8');
    const code = file.endsWith('.ts')
      ? ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, esModuleInterop: true }, fileName: file }).outputText
      : src;
    const mod = new Module(file, module);
    mod.filename = file;
    mod.paths = Module._nodeModulePaths(PORTAL_ROOT);
    cache.set(file, mod);
    const req = (spec) => {
      if (Object.prototype.hasOwnProperty.call(stubs, spec)) return stubs[spec];
      if (spec.startsWith('@/')) return load(resolve(path.join(PORTAL_ROOT, spec.slice(2))));
      return portalRequire(spec);
    };
    const fn = require('node:vm').runInThisContext(Module.wrap(code), { filename: file });
    fn.call(mod.exports, mod.exports, req, mod, file, path.dirname(file));
    return mod.exports;
  }
  return load(path.join(PORTAL_ROOT, 'app', 'api', 'core', '[...path]', 'route.ts'));
}

async function bff(method, segments, { headers = {}, body, core } = {}) {
  const saved = { ...process.env };
  Object.assign(process.env, {
    NODE_ENV: 'test',
    CORE_API_URL: 'http://core.test',
    CORE_API_KEY: 'synthetic-bff-key',
    CORE_TENANT_ID: 'syn-tenant',
  });
  const calls = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    const sent = init.body === undefined ? null : Buffer.from(init.body instanceof ArrayBuffer ? new Uint8Array(init.body) : init.body);
    calls.push({ url: String(url), method: init.method, headers: Object.fromEntries(new Headers(init.headers).entries()), body: sent });
    return core ? core(String(url), init) : Response.json({ ok: true });
  };
  try {
    const route = loadRoute();
    const { NextRequest } = portalRequire('next/server');
    const req = new NextRequest(`http://portal.test/api/core/${segments.join('/')}`, {
      method,
      headers: { cookie: `fg_portal_session=${PNU}`, 'x-real-ip': `198.51.100.${Math.floor(Math.random() * 200)}`, ...headers },
      body,
    });
    const res = await route[method](req, { params: Promise.resolve({ path: segments }) });
    const bytes = Buffer.from(await res.arrayBuffer());
    return { status: res.status, headers: res.headers, bytes, calls };
  } finally {
    globalThis.fetch = originalFetch;
    process.env = saved;
  }
}

const UPLOAD = ['field-assessment', 'engagements', 'e1', 'remediation', 'f1', 'evidence-attachments'];

function multipart(fileBytes) {
  const boundary = '----fgsyntheticboundary';
  const head = Buffer.from(
    `--${boundary}\r\nContent-Disposition: form-data; name="evidence"\r\n\r\n{"summary":"s","evidence_type":"DOCUMENT","references":[]}\r\n` +
      `--${boundary}\r\nContent-Disposition: form-data; name="files"; filename="a.png"\r\nContent-Type: image/png\r\n\r\n`,
  );
  const tail = Buffer.from(`\r\n--${boundary}--\r\n`);
  const body = Buffer.concat([head, fileBytes, tail]);
  return { body, type: `multipart/form-data; boundary=${boundary}` };
}

test('BFF forwards the attachment multipart body byte-exact with its boundary, key and named session', async () => {
  const png = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0xff, 0xfe, 0x00, 0x80]);
  const { body, type } = multipart(png);
  const r = await bff('POST', UPLOAD, {
    headers: { 'content-type': type, 'content-length': String(body.length), 'idempotency-key': 'key-00000001' },
    body,
  });
  assert.equal(r.status, 200);
  assert.equal(r.calls.length, 1);
  const call = r.calls[0];
  assert.equal(call.url, `http://core.test/${UPLOAD.join('/')}`);
  assert.equal(call.headers['content-type'], type);
  assert.equal(call.headers['idempotency-key'], 'key-00000001');
  assert.equal(call.headers['x-fg-portal-session'], PNU);
  assert.equal(call.headers['x-portal-source'], 'client-portal');
  assert.ok(call.body.equals(body), 'body must be relayed byte-exact');
});

test('BFF refuses oversized or unbounded multipart without calling core', async () => {
  const { body, type } = multipart(Buffer.from('%PDF-1'));
  const A2 = A.REMEDIATION_ATTACHMENT_MAX_BODY_BYTES;
  for (const len of [String(A2 + 1), undefined]) {
    const headers = { 'content-type': type };
    if (len) headers['content-length'] = len;
    const r = await bff('POST', UPLOAD, { headers, body });
    assert.equal(r.status, 413);
    assert.equal(JSON.parse(r.bytes.toString()).code, 'PORTAL_ATTACHMENT_TOO_LARGE');
    assert.equal(r.calls.length, 0);
  }
});

test('BFF refuses multipart on every other route and operator attachment reads', async () => {
  const { body, type } = multipart(Buffer.from('%PDF-1'));
  const other = ['field-assessment', 'engagements', 'e1', 'remediation', 'f1', 'evidence'];
  const r = await bff('POST', other, { headers: { 'content-type': type, 'content-length': String(body.length) }, body });
  assert.equal(r.status, 415);
  assert.equal(r.calls.length, 0);
  const op = await bff('GET', ['field-assessment', 'engagements', 'e1', 'remediation-queue', 'r1', 'attachments', 'a1']);
  assert.equal(op.status, 403);
  assert.equal(JSON.parse(op.bytes.toString()).code, 'PORTAL_DISCLOSURE_DENIED');
  assert.equal(op.calls.length, 0);
  const upload = await bff('POST', ['field-assessment', 'engagements', 'e1', 'artifacts', 'upload'], { headers: { 'content-type': type, 'content-length': String(body.length) }, body });
  assert.equal(upload.status, 403);
  assert.equal(upload.calls.length, 0);
});

test('BFF relays a customer attachment byte-exact with its integrity and no-sniff headers', async () => {
  const payload = Buffer.from([0x25, 0x50, 0x44, 0x46, 0xff, 0x00, 0xc3, 0x28]);
  const r = await bff('GET', ['field-assessment', 'engagements', 'e1', 'remediation', 'f1', 'attachments', '0f1e2d3c-aaaa-4bbb-8ccc-0123456789ab'], {
    core: async () =>
      new Response(payload, {
        status: 200,
        headers: {
          'content-type': 'application/pdf',
          'content-disposition': 'attachment; filename="a.pdf"',
          'x-fg-artifact-sha256': 'c'.repeat(64),
          'x-content-type-options': 'nosniff',
          'content-security-policy': "sandbox; default-src 'none'",
        },
      }),
  });
  assert.equal(r.status, 200);
  assert.ok(r.bytes.equals(payload));
  assert.equal(r.headers.get('x-fg-artifact-sha256'), 'c'.repeat(64));
  assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(r.headers.get('content-disposition'), 'attachment; filename="a.pdf"');
  assert.match(r.headers.get('content-security-policy'), /sandbox/);
});


test('BFF streaming budget cancels actual oversized bytes despite a small declared length', async () => {
  const r = await bff('POST', UPLOAD, {
    headers: { 'content-type': 'multipart/form-data; boundary=synthetic', 'content-length': '1' },
    body: new Uint8Array(A.REMEDIATION_ATTACHMENT_MAX_BODY_BYTES + 1),
  });
  assert.equal(r.status, 413);
  assert.equal(r.calls.length, 0);
  let cancelled = false;
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(new Uint8Array(A.REMEDIATION_ATTACHMENT_MAX_BODY_BYTES));
      controller.enqueue(new Uint8Array(1));
    },
    cancel() { cancelled = true; },
  });
  assert.equal(await A.readBoundedMultipartBody(stream), null);
  assert.equal(cancelled, true);
});
