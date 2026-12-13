/**
 * FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001 (I-4.1) — behavioural tests.
 *
 * This subsystem is NOT standalone. It is a tenant-scoped component of the
 * Field Assessment Engagement Substrate.
 *
 * Executes the assessor panel decision logic (lib/remediationQueueModel.ts)
 * and the REAL console BFF route (tests/helpers/bffRouteHarness.js): a
 * customer attachment is read as the delegated named human (the verifier),
 * never with the tenant service credential, and relayed byte-exact with its
 * integrity headers. Core remains the authority for every rule.
 */

'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { loadTs } = require('./support/loadTs');
const { createHarness, snapshotEnv, applyEnv, restoreEnv } = require('./helpers/bffRouteHarness');

const M = loadTs('lib/remediationQueueModel.ts');

// ── assessor panel decisions ────────────────────────────────────────────────

const att = (over = {}) => ({
  evidence_event_id: 'ev1',
  artifact_id: 'a1',
  filename: 'export.pdf',
  size_bytes: 10,
  sha256: 'a'.repeat(64),
  integrity: 'BYTES_MATCH',
  ...over,
});

test('steps: each task state offers exactly its own step', () => {
  const s = (st) => M.stepControls(st);
  assert.deepEqual(s('READY_FOR_REVIEW'), { canStart: true, canDecide: false, canClose: false, attachmentsOpenable: false });
  assert.deepEqual(s('VERIFYING'), { canStart: false, canDecide: true, canClose: false, attachmentsOpenable: true });
  assert.deepEqual(s('APPROVED'), { canStart: false, canDecide: false, canClose: true, attachmentsOpenable: true });
  assert.deepEqual(s('COMPLETED'), { canStart: false, canDecide: false, canClose: false, attachmentsOpenable: true });
  for (const st of ['OPEN', 'ASSIGNED', 'IN_PROGRESS', '', 'BOGUS']) {
    const c = s(st);
    assert.equal(c.canStart || c.canDecide || c.canClose || c.attachmentsOpenable, false, st);
  }
});

test('integrity: only BYTES_MATCH reads as verified; unknown values fail safe', () => {
  assert.equal(M.integrityLabel('BYTES_MATCH').ok, true);
  for (const bad of ['BYTES_MISMATCH', 'RECORD_MISSING', 'RECORD_MISMATCH', 'BYTES_UNAVAILABLE', 'NOT_CHECKED', 'WHATEVER']) {
    assert.equal(M.integrityLabel(bad).ok, false, bad);
  }
});

test('attachments are grouped by their evidence submission', () => {
  const list = [att(), att({ artifact_id: 'a2', evidence_event_id: 'ev2' })];
  assert.deepEqual(M.attachmentsFor(list, 'ev2').map((a) => a.artifact_id), ['a2']);
  assert.deepEqual(M.attachmentsFor(undefined, 'ev1'), []);
});

test('decision: VERIFIED needs a rationale, cited evidence and intact cited attachments', () => {
  const ok = { outcome: 'VERIFIED', rationale: 'Checked', cited: ['ev1'], attachments: [att()] };
  assert.deepEqual(M.decisionCheck(ok), { ok: true });
  assert.equal(M.decisionCheck({ ...ok, rationale: '  ' }).ok, false);
  assert.equal(M.decisionCheck({ ...ok, cited: [] }).ok, false);
  const tampered = M.decisionCheck({ ...ok, attachments: [att({ integrity: 'BYTES_MISMATCH' })] });
  assert.equal(tampered.ok, false);
  assert.match(tampered.reason, /export\.pdf/);
  // An uncited tampered attachment does not block; a rejection is always allowed.
  assert.equal(M.decisionCheck({ ...ok, attachments: [att(), att({ evidence_event_id: 'ev9', integrity: 'BYTES_MISMATCH' })] }).ok, true);
  assert.deepEqual(M.decisionCheck({ outcome: 'INSUFFICIENT_EVIDENCE', rationale: 'No', cited: [], attachments: [att({ integrity: 'BYTES_MISMATCH' })] }), { ok: true });
});

test('download errors explain verifier-only access and integrity holds', () => {
  assert.match(M.downloadErrorMessage(403, 'CORE_ACCESS_DENIED'), /verifier who started/);
  assert.match(M.downloadErrorMessage(409, 'ATTACHMENT_INTEGRITY_FAILURE'), /integrity/);
  assert.match(M.downloadErrorMessage(404, 'ATTACHMENT_NOT_FOUND'), /not available/);
});

test('panel component uses the tested decision module', () => {
  const src = fs.readFileSync(path.join(__dirname, '..', 'components', 'field-assessment', 'RemediationQueuePanel.tsx'), 'utf8');
  for (const name of ['stepControls', 'decisionCheck', 'integrityLabel', 'attachmentsFor', 'downloadRemediationAttachment']) {
    assert.ok(src.includes(name), name);
  }
});

// ── the real console BFF route ──────────────────────────────────────────────

const VERIFIER = 'auth0|SYNTHETIC-I41-VERIFIER';
const ENV = {
  NODE_ENV: 'development',
  FG_ENV: 'dev',
  CORE_API_URL: 'http://core.test',
  CORE_TENANT_ID: 'syn-operator-tenant',
  CORE_API_KEY: 'synthetic-tenant-service-key',
  AUTH_SECRET: 'synthetic-auth-secret-0123456789abcdefghijklmnop',
  FG_INTERNAL_GATEWAY_SECRET: 'synthetic-gateway-secret-0123456789abcdef',
  FG_GATEWAY_DELEGATION_SECRET_CURRENT: 'synthetic-delegation-secret-0123456789',
  BFF_REDIS_URL: undefined,
  BFF_UPSTASH_REDIS_REST_URL: undefined,
};

function verifierSession() {
  return {
    user: { id: VERIFIER, email: 'verifier@example.test' },
    roles: ['Administrator'],
    tenantId: null,
    experienceClass: 'internal_console',
    emailVerified: true,
    expires: '2099-01-01T00:00:00.000Z',
  };
}

async function withHarness(fn) {
  const saved = snapshotEnv(Object.keys(ENV));
  applyEnv(ENV);
  try {
    const h = createHarness();
    h.state.session = verifierSession();
    return await fn(h);
  } finally {
    restoreEnv(saved);
  }
}

const ATTACHMENT = ['field-assessment', 'engagements', 'e1', 'remediation-queue', 'r1', 'attachments', '0f1e2d3c-aaaa-4bbb-8ccc-0123456789ab'];

test('attachment reads carry the delegated named verifier, never the service credential', async () => {
  await withHarness(async (h) => {
    const payload = Buffer.from([0x25, 0x50, 0x44, 0x46, 0xff, 0x00, 0xc3, 0x28, 0x80]);
    h.state.coreResponder = async () =>
      new Response(payload, {
        status: 200,
        headers: {
          'content-type': 'application/pdf',
          'content-disposition': 'attachment; filename="export.pdf"',
          'x-fg-artifact-sha256': 'b'.repeat(64),
          'x-content-type-options': 'nosniff',
          'content-security-policy': "sandbox; default-src 'none'",
        },
      });
    const r = await h.call('GET', ATTACHMENT);
    assert.equal(r.status, 200, r.text);
    assert.ok(r.bytes.equals(payload), 'binary relayed byte-exact');
    assert.equal(r.headers.get('x-fg-artifact-sha256'), 'b'.repeat(64));
    assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(r.headers.get('content-disposition'), 'attachment; filename="export.pdf"');
    assert.equal(h.state.coreCalls.length, 1);
    const sent = h.state.coreCalls[0].headers;
    assert.equal(sent['x-fg-named-user-sub'], VERIFIER);
    assert.equal(sent['x-fg-actor-authority'], 'internal_console');
    assert.ok(sent['x-fg-delegation-proof'], 'delegation proof present');
    assert.notEqual(sent['x-api-key'], ENV.CORE_API_KEY);
  });
});

test('the queue listing keeps the tenant credential (unchanged path)', async () => {
  await withHarness(async (h) => {
    const r = await h.call('GET', ['field-assessment', 'engagements', 'e1', 'remediation-queue']);
    assert.equal(r.status, 200, r.text);
    const sent = h.state.coreCalls[0].headers;
    assert.equal(sent['x-api-key'], ENV.CORE_API_KEY);
    assert.equal(sent['x-fg-named-user-sub'], undefined);
    // Integrity/disposition headers are relayed only for attachment reads.
    assert.equal(r.headers.get('content-disposition'), null);
  });
});

test('an unauthenticated attachment read never reaches core', async () => {
  await withHarness(async (h) => {
    h.state.session = null;
    const r = await h.call('GET', ATTACHMENT);
    assert.equal(r.status, 401);
    assert.equal(h.state.coreCalls.length, 0);
  });
});
