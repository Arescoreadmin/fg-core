#!/usr/bin/env node
/**
 * Local synthetic browser harness runner (FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001).
 *
 * This subsystem is NOT standalone. It is a tenant-scoped component of the
 * Field Assessment Engagement Substrate.
 *
 * Development tooling only; never deployed; never pointed at production.
 * Starts, on loopback only:
 *   core     stack.py on a disposable PostgreSQL (restricted runtime role)
 *   portal   next dev (apps/portal) against that core
 *   console  next dev (apps/console) against that core
 * then runs one Playwright spec and tears everything down.
 *
 * Usage (from the repository root, after `make venv` and `npm ci` in
 * apps/portal, apps/console and tools/browser_harness):
 *
 *   FG_DB_URL=postgresql+psycopg://<owner>@127.0.0.1:<port>/<disposable db> \
 *   FG_HARNESS_OUT=/path/outside/the/repo \
 *   node tools/browser_harness/run.js specs/remediation-lifecycle.spec.js
 *
 * Ports: FG_HARNESS_CORE_PORT (8191), FG_HARNESS_PORTAL_PORT (3191),
 * FG_HARNESS_CONSOLE_PORT (3192). Evidence (video, trace, screenshots,
 * JSON report, server logs) is written under FG_HARNESS_OUT. The spec
 * receives the stack manifest path in FG_HARNESS_MANIFEST.
 */
'use strict';

const { spawn } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const HERE = __dirname;
const REPO = path.resolve(HERE, '..', '..');
const spec = process.argv[2];
const out = process.env.FG_HARNESS_OUT;
const dbUrl = process.env.FG_DB_URL || '';
const ports = {
  core: Number(process.env.FG_HARNESS_CORE_PORT || 8191),
  portal: Number(process.env.FG_HARNESS_PORTAL_PORT || 3191),
  console: Number(process.env.FG_HARNESS_CONSOLE_PORT || 3192),
};

function fail(message) {
  console.error(`browser-harness: ${message}`);
  process.exit(2);
}

if (!spec) fail('usage: run.js <spec>');
if (!out) fail('FG_HARNESS_OUT (an evidence directory outside the repository) is required');
const outDir = path.resolve(out);
if (outDir === REPO || outDir.startsWith(REPO + path.sep)) fail('FG_HARNESS_OUT must be outside the repository');
let dbHost = '';
try {
  dbHost = new URL(dbUrl.replace(/^postgresql\+psycopg:/, 'postgresql:')).hostname;
} catch {
  fail('FG_DB_URL is not a URL');
}
if (!['127.0.0.1', 'localhost', '::1'].includes(dbHost)) fail('FG_DB_URL must be a loopback (disposable) database');
fs.mkdirSync(outDir, { recursive: true });

const children = [];
function start(name, cmd, args, opts) {
  const log = fs.openSync(path.join(outDir, `${name}.log`), 'w');
  const child = spawn(cmd, args, { ...opts, stdio: ['ignore', log, log], detached: true });
  children.push({ name, child });
  return child;
}

function signalAll(sig) {
  for (const { child } of children) {
    try {
      process.kill(-child.pid, sig);
    } catch {
      /* already exited */
    }
  }
}

/** SIGTERM every process group, then SIGKILL whatever is left after a grace period. */
async function stopAll() {
  signalAll('SIGTERM');
  const until = Date.now() + 20_000;
  while (Date.now() < until && children.some(({ child }) => child.exitCode === null && child.signalCode === null)) {
    await new Promise((res) => setTimeout(res, 500));
  }
  signalAll('SIGKILL');
}
process.on('exit', () => signalAll('SIGKILL'));
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => stopAll().then(() => process.exit(130)));

async function waitFor(url, label, ms = 240_000, ok = (r) => r.status < 500) {
  const until = Date.now() + ms;
  while (Date.now() < until) {
    try {
      const r = await fetch(url, { redirect: 'manual' });
      if (ok(r)) return;
    } catch {
      /* not up yet */
    }
    await new Promise((res) => setTimeout(res, 1000));
  }
  throw new Error(`${label} did not become ready at ${url}`);
}

(async () => {
  const manifestPath = path.join(outDir, 'stack.json');
  fs.rmSync(manifestPath, { force: true });
  const secrets = {
    gateway: crypto.randomBytes(32).toString('hex'),
    delegation: crypto.randomBytes(32).toString('hex'),
    auth: crypto.randomBytes(32).toString('base64'),
  };
  const operators = ['auth0|harness-verifier', 'auth0|harness-closer'];
  start('core', path.join(REPO, '.venv', 'bin', 'python'), [
    path.join(HERE, 'stack.py'),
    '--manifest', manifestPath,
    '--port', String(ports.core),
    ...operators.flatMap((o) => ['--operator', o]),
  ], {
    cwd: REPO,
    env: {
      ...process.env,
      PYTHONPATH: REPO,
      PLATFORM_AUTH_MODE: 'CANONICAL',
      FG_INTERNAL_GATEWAY_SECRET: secrets.gateway,
      FG_GATEWAY_DELEGATION_SECRET_CURRENT: secrets.delegation,
    },
  });
  const until = Date.now() + 900_000;
  while (!fs.existsSync(manifestPath)) {
    if (Date.now() > until) throw new Error('core stack did not write its manifest');
    if (children[0].child.exitCode !== null) throw new Error('core stack exited; see core.log');
    await new Promise((res) => setTimeout(res, 1000));
  }
  await waitFor(`http://127.0.0.1:${ports.core}/health/live`, 'core', 120_000, (r) => r.status === 200);
  const m = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));

  const nextBin = (app) => path.join(REPO, 'apps', app, 'node_modules', '.bin', 'next');
  start('portal', nextBin('portal'), ['dev', '-H', '127.0.0.1', '-p', String(ports.portal)], {
    cwd: path.join(REPO, 'apps', 'portal'),
    env: {
      ...process.env,
      NODE_ENV: 'development',
      FG_ENV: 'dev',
      CORE_API_URL: m.core_url,
      CORE_API_KEY: m.bff_key,
      CORE_TENANT_ID: m.tenant_id,
      NEXT_TELEMETRY_DISABLED: '1',
    },
  });
  start('console', nextBin('console'), ['dev', '-H', '127.0.0.1', '-p', String(ports.console)], {
    cwd: path.join(REPO, 'apps', 'console'),
    env: {
      ...process.env,
      NODE_ENV: 'development',
      FG_ENV: 'dev',
      CORE_API_URL: m.core_url,
      CORE_API_KEY: m.operator_key,
      PLATFORM_AUTH_MODE: 'CANONICAL',
      FG_PLATFORM_ADMIN_KEY: m.platform_admin_key,
      CORE_TENANT_ID: m.tenant_id,
      AUTH_SECRET: secrets.auth,
      AUTH_URL: `http://127.0.0.1:${ports.console}`,
      AUTH_TRUST_HOST: 'true',
      // Auth.js validates provider endpoints even when reading an issued JWT.
      // No network sign-in is performed by this synthetic lifecycle harness.
      AUTH0_ISSUER_BASE_URL: 'https://synthetic-idp.example.test/',
      FG_INTERNAL_GATEWAY_SECRET: secrets.gateway,
      FG_GATEWAY_DELEGATION_SECRET_CURRENT: secrets.delegation,
      FG_CONSOLE_BOOTSTRAP_ADMIN_SUBJECTS: operators.join(','),
      // Serve /api/* through the console BFF route handlers, as deployed
      // (next.config.js rewrites /api/* straight to core only outside Vercel).
      VERCEL: '1',
      NEXT_TELEMETRY_DISABLED: '1',
    },
  });
  await waitFor(`http://127.0.0.1:${ports.portal}/login`, 'portal');
  await waitFor(`http://127.0.0.1:${ports.console}/login`, 'console');

  const code = await new Promise((resolve) => {
    const pw = spawn(path.join(HERE, 'node_modules', '.bin', 'playwright'), ['test', spec, '--config', path.join(HERE, 'playwright.config.js')], {
      cwd: HERE,
      stdio: 'inherit',
      env: {
        ...process.env,
        FG_HARNESS_MANIFEST: manifestPath,
        FG_HARNESS_OUT: outDir,
        FG_HARNESS_PORTAL_URL: `http://127.0.0.1:${ports.portal}`,
        FG_HARNESS_CONSOLE_URL: `http://127.0.0.1:${ports.console}`,
        FG_HARNESS_AUTH_SECRET: secrets.auth,
        FG_HARNESS_CONSOLE_DIR: path.join(REPO, 'apps', 'console'),
      },
    });
    pw.on('exit', (c) => resolve(c ?? 1));
  });
  await stopAll();
  process.exit(code);
})().catch(async (err) => {
  console.error(`browser-harness: ${err.message}`);
  await stopAll();
  process.exit(1);
});
