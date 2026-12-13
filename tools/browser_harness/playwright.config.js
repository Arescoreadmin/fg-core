// Browser harness configuration (FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001).
// This subsystem is NOT standalone. It is a tenant-scoped component of the
// Field Assessment Engagement Substrate. Local synthetic use only (run.js).
'use strict';
const path = require('node:path');
const { defineConfig } = require('@playwright/test');

const out = process.env.FG_HARNESS_OUT || path.join(require('node:os').tmpdir(), 'fg-browser-harness');

module.exports = defineConfig({
  testDir: __dirname,
  timeout: 600_000,
  expect: { timeout: 60_000 },
  workers: 1,
  retries: 0,
  outputDir: path.join(out, 'test-results'),
  reporter: [['list'], ['json', { outputFile: path.join(out, 'report.json') }]],
  use: {
    headless: true,
    video: 'on',
    trace: 'on',
    screenshot: 'on',
    acceptDownloads: true,
    viewport: { width: 1400, height: 1000 },
    actionTimeout: 60_000,
    navigationTimeout: 180_000,
  },
});
