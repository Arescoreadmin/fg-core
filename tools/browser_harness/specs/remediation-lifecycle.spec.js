// Synthetic customer + assessor remediation lifecycle (FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001, I-4.1).
//
// This subsystem is NOT standalone. It is a tenant-scoped component of the
// Field Assessment Engagement Substrate.
//
// Real portal and console (next dev), real BFFs, real core on a restricted
// PostgreSQL role. Identities are synthetic and issued, not signed in: the
// customer holds a pnu1 session issued by core's portal user authority (the
// portal cookie after OIDC sign-in); console humans hold an Auth.js session
// encoded with the local console secret, resolved by core through the
// console's signed delegation and bound tenant_users rows. Run via run.js.
'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { test, expect } = require('@playwright/test');

const m = JSON.parse(fs.readFileSync(process.env.FG_HARNESS_MANIFEST, 'utf8'));
const PORTAL = process.env.FG_HARNESS_PORTAL_URL;
const CONSOLE = process.env.FG_HARNESS_CONSOLE_URL;
const OUT = process.env.FG_HARNESS_OUT;
const [VERIFIER, CLOSER] = m.operators;
const EID = m.engagement_id;

const PDF = Buffer.from('%PDF-1.4\n% synthetic firewall rule export (I-4.1 browser harness)\n%%EOF\n');
const PNG = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.from('synthetic screenshot')]);
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');

const evidence = { steps: [] };
function record(step, data = {}) {
  evidence.steps.push({ step, at: new Date().toISOString(), ...data });
}

async function consoleCookie(subject) {
  const { pathToFileURL } = require('node:url');
  const jwtPath = path.join(process.env.FG_HARNESS_CONSOLE_DIR, 'node_modules', '@auth', 'core', 'jwt.js');
  const { encode } = await import(pathToFileURL(jwtPath).href);
  const value = await encode({
    token: { sub: subject, email: `${subject.split('|')[1]}@example.test`, name: subject, emailVerified: true },
    secret: process.env.FG_HARNESS_AUTH_SECRET,
    salt: 'authjs.session-token',
    maxAge: 3600,
  });
  return { name: 'authjs.session-token', value, url: CONSOLE, httpOnly: true, sameSite: 'Lax' };
}

async function shot(page, name) {
  await page.screenshot({ path: path.join(OUT, 'screens', `${String(evidence.steps.length).padStart(2, '0')}-${name}.png`), fullPage: true });
}

async function openConsoleItem(page, title, state) {
  await page.goto(`${CONSOLE}/field-assessment/${EID}?tab=remediation`);
  const queue = page.getByLabel('remediation-queue');
  await expect(queue).toBeVisible();
  await queue.locator('#rq-state').selectOption(state);
  await queue.getByRole('button', { name: new RegExp(title.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')) }).first().click();
  const detail = page.getByLabel('remediation-detail');
  await expect(detail).toBeVisible();
  return detail;
}

test('customer attaches evidence; independent verifier verifies citing it; a separate closer closes', async ({ browser }) => {
  const finding = m.findings[0];
  expect(finding, 'the synthetic release carries findings').toBeTruthy();
  const titleRe = new RegExp(finding.title.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));

  // ── Customer (named portal member, evidence_submitter) ────────────────────
  const customer = await browser.newContext({ recordVideo: { dir: path.join(OUT, 'video', 'customer') } });
  await customer.addCookies([{ name: 'fg_portal_session', value: m.member.session_token, url: PORTAL, httpOnly: true, sameSite: 'Lax' }]);
  const cp = await customer.newPage();
  await cp.goto(`${PORTAL}/remediation?e=${EID}`);
  await cp.getByRole('button', { name: titleRe }).first().click();
  const panel = cp.getByLabel('governed-remediation').first();
  await expect(panel).toBeVisible();
  await panel.getByRole('button', { name: 'Take ownership' }).click();
  await expect(panel.getByText('Owner: you')).toBeVisible();
  record('customer.owner_assigned');
  await panel.getByLabel('Progress note').fill('Firewall rule removed in change window CHG-2001 (synthetic).');
  await panel.getByRole('button', { name: 'Record progress' }).click();
  await expect(panel.locator('[data-status="IN_PROGRESS"]')).toBeVisible();
  record('customer.progress_recorded');
  await panel.getByLabel('Evidence summary').fill('Exported rule set and console screenshot after the change');
  await panel.getByLabel('Evidence type').selectOption('CONFIGURATION_EXPORT');
  await panel.getByLabel(/Attach files/).setInputFiles([
    { name: 'rule-export.pdf', mimeType: 'application/pdf', buffer: PDF },
    { name: 'console.png', mimeType: 'image/png', buffer: PNG },
  ]);
  await expect(panel.getByLabel('selected-files')).toContainText('rule-export.pdf');
  await shot(cp, 'customer-files-selected');
  await panel.getByRole('button', { name: 'Submit evidence' }).click();
  await panel.locator('summary', { hasText: 'History' }).click();
  const attachments = panel.getByLabel('attachments');
  await expect(attachments.getByRole('button', { name: 'rule-export.pdf' })).toBeVisible();
  await expect(attachments).toContainText(sha(PDF).slice(0, 12));
  await expect(attachments).toContainText(sha(PNG).slice(0, 12));
  record('customer.evidence_with_attachments', { pdf_sha256: sha(PDF), png_sha256: sha(PNG) });
  await shot(cp, 'customer-evidence-attached');
  // The member reads back the exact bytes.
  const [own] = await Promise.all([cp.waitForEvent('download'), attachments.getByRole('button', { name: 'rule-export.pdf' }).click()]);
  const ownBytes = fs.readFileSync(await own.path());
  expect(sha(ownBytes)).toBe(sha(PDF));
  record('customer.attachment_read_back', { sha256: sha(ownBytes) });
  await panel.getByRole('button', { name: 'Request independent verification' }).click();
  await expect(panel.locator('[data-status="VERIFICATION_REQUESTED"]')).toBeVisible();
  record('customer.verification_requested');
  await shot(cp, 'customer-verification-requested');

  // ── Verifier (named human, evidence.review) ───────────────────────────────
  const verifier = await browser.newContext({ recordVideo: { dir: path.join(OUT, 'video', 'verifier') } });
  await verifier.addCookies([await consoleCookie(VERIFIER)]);
  const vp = await verifier.newPage();
  let detail = await openConsoleItem(vp, finding.title, 'READY_FOR_REVIEW');
  const listed = detail.getByLabel('customer-attachments');
  await expect(listed.locator('[data-integrity="BYTES_MATCH"]')).toHaveCount(2);
  record('verifier.attachments_listed', { integrity: 'BYTES_MATCH x2' });
  await shot(vp, 'verifier-queue-detail');
  await detail.getByRole('button', { name: 'Start verification' }).click();
  await expect(detail.getByText('State: VERIFYING')).toBeVisible();
  record('verifier.verification_started');
  const [dl] = await Promise.all([vp.waitForEvent('download'), detail.getByLabel('customer-attachments').getByRole('button', { name: 'Open' }).first().click()]);
  const got = fs.readFileSync(await dl.path());
  expect([sha(PDF), sha(PNG)]).toContain(sha(got));
  record('verifier.attachment_opened', { sha256: sha(got), filename: dl.suggestedFilename() });
  await detail.getByRole('checkbox').first().check();
  await detail.getByLabel('Outcome').selectOption('VERIFIED');
  await detail.getByLabel('Method').selectOption('EVIDENCE_REVIEW');
  await detail.getByLabel('Customer-visible rationale').fill('The attached rule export shows the permissive rule removed.');
  await detail.getByRole('button', { name: 'Record decision' }).click();
  await expect(detail.getByText('State: APPROVED')).toBeVisible();
  record('verifier.verified_citing_attachments');
  await shot(vp, 'verifier-decided');
  // Segregation of duties: the verifier cannot close.
  await detail.getByLabel('Closure decision reason').fill('attempt by the verifier');
  const [refusedClosure] = await Promise.all([
    vp.waitForResponse((response) => response.url().endsWith('/close') && response.request().method() === 'POST'),
    detail.getByRole('button', { name: 'Close remediation' }).click(),
  ]);
  expect(refusedClosure.status()).toBe(403);
  expect(await refusedClosure.json()).toMatchObject({ error: 'CORE_ACCESS_DENIED' });
  await expect(vp.getByRole('alert').filter({ hasText: 'HTTP_403' })).toBeVisible();
  await expect(detail.getByText('State: APPROVED')).toBeVisible();
  record('verifier.close_refused');

  // ── Closer (a different named human, finding.close) ───────────────────────
  const closer = await browser.newContext({ recordVideo: { dir: path.join(OUT, 'video', 'closer') } });
  await closer.addCookies([await consoleCookie(CLOSER)]);
  const xp = await closer.newPage();
  detail = await openConsoleItem(xp, finding.title, 'APPROVED');
  await detail.getByLabel('Closure decision reason').fill('Independently verified remediation (synthetic).');
  await detail.getByRole('button', { name: 'Close remediation' }).click();
  await expect(detail.getByText('State: COMPLETED')).toBeVisible();
  record('closer.closed');
  await shot(xp, 'closer-closed');

  // ── Customer sees the governed outcome ────────────────────────────────────
  await cp.reload();
  await cp.getByRole('button', { name: titleRe }).first().click();
  const after = cp.getByLabel('governed-remediation').first();
  await expect(after.locator('[data-status="VERIFIED_CLOSED"]')).toBeVisible();
  record('customer.sees_verified_closed');
  await shot(cp, 'customer-closed');

  // Traces, videos and screenshots per context are kept by the config (trace/video: on).
  for (const ctx of [customer, verifier, closer]) await ctx.close();
  fs.writeFileSync(path.join(OUT, 'lifecycle-evidence.json'), JSON.stringify({ engagement_id: EID, finding_id: finding.id, ...evidence }, null, 2));
});
