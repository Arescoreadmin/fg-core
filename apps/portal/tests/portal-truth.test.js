const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..');
const read = (file) => fs.readFileSync(path.join(root, file), 'utf8');

test('portal summary adapter consumes canonical backend count names', () => {
  const api = read('lib/portalApi.ts');
  assert.match(api, /total_findings\?: number/);
  assert.match(api, /open_findings_count\?: number/);
  assert.match(api, /critical_findings_count\?: number/);
  assert.match(api, /raw\.open_findings_count \?\? raw\.open_findings/);
});

test('finding API normalizes canonical id for stable portal identity', () => {
  const api = read('lib/portalApi.ts');
  assert.match(api, /finding_id: finding\.finding_id \?\? finding\.id/);
});

test('customer report UI never derives author identity from backend compiled_by', () => {
  const page = read('app/reports/page.tsx');
  assert.match(page, /Compiled by:[\s\S]*Not recorded/);
  assert.doesNotMatch(page, /report\.compiled_by\}</);
  assert.match(page, /release_blocked/);
  assert.match(page, /synthetic_draft/);
});

test('dashboard and engagement never infer all findings resolved from zero open', () => {
  const dashboard = read('app/dashboard/page.tsx');
  const engagement = read('app/engagement/[engagementId]/page.tsx');
  assert.match(dashboard, /resolved_findings !== null/);
  assert.doesNotMatch(engagement, /all resolved/i);
  assert.match(dashboard, /critical_findings > 0 \? 'active'/);
  assert.doesNotMatch(engagement, /Error \$\{e\.status\}: \$\{e\.code\}/);
});

test('remediation view marks missing coverage and effort as unavailable', () => {
  const api = read('lib/portalApi.ts');
  const page = read('app/remediation/page.tsx');
  assert.match(api, /current_coverage_pct: number \| null/);
  assert.match(page, /Effort not estimated/);
  assert.match(page, /Coverage|Unavailable/);
});

test('coverage view displays canonical collection gaps and does not infer a percentage', () => {
  const page = read('app/coverage/page.tsx');
  assert.match(page, /Collection completeness and limitations/);
  assert.match(page, /coverage_determinable === true/);
  assert.match(page, /Coverage percentage unavailable/);
  assert.match(page, /coverage\.limitations\) \? coverage\.limitations\.length/);
  assert.match(page, /listReports\(engagementId/);
});

test('I-3.1: delivered reports re-read availability from Core after any refused action', () => {
  const ui = read('app/reports/DeliveredReports.tsx');
  // Download and acknowledgment refusals both route through onDenied, which
  // records the generic notice and refreshes the list from Core.
  assert.equal((ui.match(/onDenied\(delivery\.delivery_id, deliveryError\(e\)\)/g) || []).length, 2);
  assert.match(ui, /setNotices\(\(prev\) => \(\{ \.\.\.prev, \[deliveryId\]: message \}\)\);\s*refresh\(\);/);
  // Actions exist only for AVAILABLE deliveries and are locked during a refresh.
  assert.match(ui, /const locked = busy !== null \|\| refreshing;/);
  assert.doesNotMatch(ui, /disabled=\{busy !== null\}/);
  assert.match(ui, /\{available && \(\s*<button/);
  // A refused acknowledgment is never shown as acknowledged locally.
  assert.doesNotMatch(ui, /acknowledged: true/);
});

test('I-3.1: delivery refusal copy stays generic (no trust detail)', () => {
  const ui = read('app/reports/DeliveredReports.tsx');
  assert.match(ui, /e\.status === 503\) return 'This delivery cannot be verified right now/);
  assert.doesNotMatch(ui, /signature|TRUST_ENFORCEMENT|provenance|e\.code/);
});
