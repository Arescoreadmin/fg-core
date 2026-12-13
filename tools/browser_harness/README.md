# Synthetic remediation browser harness

This subsystem is NOT standalone. It is a tenant-scoped component of the Field
Assessment Engagement Substrate. Development tooling only; never deployed.

Install the repository's pinned Python dependencies and run `npm ci` in
`apps/portal`, `apps/console` and `tools/browser_harness`, then install the
Playwright Chromium browser with the harness's Playwright CLI. Run from the
repository root against a disposable local PostgreSQL database:

```sh
FG_DB_URL='<disposable loopback PostgreSQL owner URL>' \
FG_EXPECT_PG_MAJOR=16 \
FG_HARNESS_OUT='<private directory outside the repository>' \
node tools/browser_harness/run.js specs/remediation-lifecycle.spec.js
```

Use the campaign's shared `flock` and resource guard before running the harness.
The default loopback ports are core 8191, portal 3191 and console 3192; override
with `FG_HARNESS_CORE_PORT`, `FG_HARNESS_PORTAL_PORT`, and
`FG_HARNESS_CONSOLE_PORT` when coordinating separate runs.

The harness constructs the canonical schema, runs core under a fresh non-owner,
non-superuser, non-BYPASSRLS role, seeds synthetic engagement/membership/human
identities, and issues a disposable canonical platform gateway credential. It
uses the real portal and console BFFs and records customer attachment submission,
byte-exact readback, independent verifier access and decision, refusal of closure
by the verifier, closure by a different human, and the customer's final view.

Session issuance replaces OIDC sign-in. The existing qualification helper seeds a
synthetic qualified report; this is remediation lifecycle evidence, not production
qualification or completion of V-1/V-2. There is no network identity-provider
sign-in, production access, real customer data, or storage provisioning.

Logs, screenshots, videos, traces and the JSON lifecycle evidence remain under
`FG_HARNESS_OUT`. Its mode-0600 stack manifest holds synthetic session/key material;
never publish that manifest or raw traces. The runner stops only its own process
groups. Dispose of the dedicated synthetic databases through their owning workflow.
