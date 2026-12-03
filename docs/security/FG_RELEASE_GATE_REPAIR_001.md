# FG-RELEASE-GATE-REPAIR-001 — Restore release gate execution and secure failure evidence

**Classification:** P0 REPAIR (`check_customer_one_roadmap.py --work-class REPAIR` → AUTHORIZED).
**Baseline:** `main` `4436b15722c4a671f1b3d0c69f3f81e292b03e7e` (#955 merge, tree `a5b44953faa3ad4b7ffcbc3ddf32be5634a67928`).
**Status:** implemented and validated locally against isolated synthetic infrastructure. Mainline `frostgate-release-images` success remains **pending** until an authorized post-merge run. **MERGE BLOCKED UNTIL PRODUCTION DEPLOYMENT CONTAINMENT IS INDEPENDENTLY VERIFIED AND THE FOUNDER AUTHORIZES MERGE.**

**Post-merge status (2026-12-03):** PR #956 merged as `d85a36888`. The first post-merge `frostgate-release-images` run (47157923054) succeeded (release gate, then build and push), but its PostgreSQL test phase still skipped all 11 tests. The final acceptance addendum (§7) is delivered as FG-RELEASE-GATE-REPAIR-001A in a follow-up PR.

## 1. Failure

`frostgate-release-images` run 46988608025, job 143849085941, step *Run release gate* (`make release-gate`):

```
[FAIL] db-postgres-verify
       db-postgres-verify failed:
       Postgres is ready (via docker compose).
       DO
RELEASE GATE: BLOCKED
```

`make ci` passed in the same job; Core CI, Docker CI, production auth smoke and the other mainline workflows passed. *Build and Push Images* was skipped (it requires the gate).

## 2. Root cause (reproduced on the exact #955 source)

Reproduced in a disposable worktree of `4436b157` with a unique compose project, synthetic sentinel credentials and no inherited `.env` (evidence: `REPRODUCTION_RESULTS.json`):

```
make db-postgres-migrate  (inside make db-postgres-verify)
  docker compose run frostgate-migrate → python -m api.db_migrations --apply
  api/db_migrations.py:105 require_governance_for_change
  api/release_state.py:675
api.release_protocol.ReleaseAuthorityError: production_target_requires_governance
```

1. `make release-gate` → `scripts/release_gate.py` → `make db-postgres-verify` → `db-postgres-up` (fresh compose PostgreSQL) → `db-postgres-migrate` (`frostgate-migrate` service).
2. The `frostgate-migrate` service loads `env/prod.env`, which sets `FG_ENV=prod`. This is **independent of the host environment**: with host `FG_ENV=dev` the container still runs `FG_ENV=prod` (verified). The Makefile's `FG_ENV=prod` for `release-gate` is not the propagation path.
3. Stage B.1 (#955) made every pre-bootstrap legacy schema path refuse a production-capable target unless `FG_ENV` declares non-production or the database's creator declared it disposable. #955 declared the Docker CI compose database disposable but **missed this second construction path**. The refusal is correct behaviour for a production target; the defect is that the release gate's own freshly created verification database was never declared.
4. The failure was hidden by the gate's output handling: combined stdout+stderr cut to 500 characters, then the first three lines — the readiness line, `DO`, and nothing of the error (stderr follows a long build log).

Not the cause: the PostgreSQL image (pgvector/pg16 `sha256:8ed3192326bb…`, 16.13), a timeout (the job's gate ran ~77 s), or a general PostgreSQL regression (Core CI PG16/PG18 passed).

Found while reproducing (pre-existing, local-only):
- `docker compose down -v` without the `core` profile ignored the profiled `postgres` service; a re-run reused a stale container and volume. CI never re-runs in one workspace, so this never showed there.
- The verification lane used the default compose project, so a local `make release-gate` / `make db-postgres-verify` destroyed the developer stack's `fg_pgdata` volume.
- `scripts/wait_for_postgres.sh` falls back to `pg_isready` on `127.0.0.1:5432`, which can report another stack's PostgreSQL as ready (recorded, not changed).

## 3. Repair

| Area | Change |
|---|---|
| Database target authority | `db-postgres-*` run in a dedicated compose project (`FG_DBVERIFY_PROJECT`, default `fg-dbverify`, must match `fg-dbverify(-…)?`; refused before `down -v` otherwise). `down -v` includes the `core` profile. `db-postgres-up` calls `scripts/postgres/declare_verification_database.sh` after readiness and before migration. |
| Ownership before declaration | The script targets the project's `postgres` **service container** (`docker compose exec`), never a URL. It refuses unless: exactly one container, labelled with this project, created at or after this make invocation's start (`DBV_STARTED`, fixed at parse time before any recipe); exactly one data volume, labelled with this project, created at or after the same instant. |
| Pristine database | `declare_verification_database.sql` refuses a database that already carries any comment, holds `fg_release_authority` (governed), holds `schema_migrations` (migrated) or any relation outside the system schemas; only then sets the existing B.1 marker. `COMMENT ON DATABASE` requires the owner or a superuser. |
| Diagnostics | `scripts/release_gate.py` `run_check`: own process group (timeout terminates the whole tree), exit code, duration, classification (`passed`/`failed`/`timeout`/`command_not_found`), sanitized bounded tails; console shows the last 15 sanitized lines; full sanitized record (≤ 200 lines per stream, ≤ 400 chars per line) under `artifacts/release-gate/<check>.json`. |
| Sanitization | Per line: exact values of sensitive-named environment variables, `NAME=value` for sensitive names, URL user-info (linear-time, full line); then the line is bounded and passed to the canonical `services.error_sanitizer.sanitize_error_detail`. The recorded command is sanitized too. The final exception line survives. |
| Timeouts | Default 120 s unchanged; `db-postgres-verify` 300 s (measured: cold no-cache migrate image build 45 s + lane 17 s ≈ 62 s locally; 120 s left < 2× headroom on slower runners). Bounded by the 35-minute job. |
| Generated CI credentials | `release-images.yml` emits `::add-mask::` for every generated value before writing it to `GITHUB_ENV` (same pattern as `docker-ci.yml`); presence check prints names and status only. |
| Verdict truthfulness | Readiness scores are labelled gap-matrix closure; a GATE VERDICT section separates closure, mandatory checks (n/m), gate verdict, image build/publication eligibility, production deployment authorization (*not granted by this gate*) and activation (*not assessed*). "Release is authorized to proceed" is replaced. Score calculation unchanged. |

No migration. No change to `api/release_state.py` or any release-authority control. The top-level gate keeps `FG_ENV=prod`.

## 4. Threat analysis

| Threat | Control |
|---|---|
| Inherited `FG_DB_URL` / `DATABASE_URL` / `FG_DB_MIGRATION_URL` pointing at a real database | Not used: the declaration targets the compose service container; the migrate container's `FG_DB_URL` comes from compose `environment:`; `db-postgres-test` sets its own URL. Demonstrated with foreign inherited URLs: gate passes against its own database. |
| Marking a pre-existing / unrelated database | Container and volume must be this project's and newer than this make invocation; database must be pristine. |
| Marking a governed database | `fg_release_authority` present → refused (and governed databases are refused by B.1 regardless of the marker). |
| Destroying another stack | `down -v` only on a dedicated `fg-dbverify` project; non-dedicated names refused before it. |
| Runtime role self-declaring | Requires database ownership or superuser (PostgreSQL); proven for a non-owner role. |
| Env-only authorization of production mutation | Unchanged B.1 rule; the gate's `FG_ENV` does not reach the container. |
| Secrets in diagnostics / evidence / logs | Exact-value + pattern sanitization, command sanitization, bounded output, masked generated values. |
| Hidden failure | Sanitized tail of both streams; structured evidence. |
| Hung check | Process-group termination; per-check bounded budgets. |

**Trust assumptions (unchanged by this repair):** the disposable marker is mutable database metadata, not cryptographic proof of ownership; anyone who owns a database or is a superuser can set it. Production safety therefore also relies on production databases never being owned by an identity that would declare them, and on Stage C governance. A Docker daemon operator can forge container/volume metadata. In the verification stack the runtime role `fg_app` becomes the database owner after declaration (pre-existing lane behaviour).

## 5. Pre-existing defects recorded, not changed (initial submission; first two items resolved in §7)

- `db-postgres-test` never runs PostgreSQL tests in the release gate: `FG_POSTGRES_TESTS` is unset and its URL host `postgres` is unreachable from the runner, so all 11 tests skip. A failing mandatory database test therefore cannot currently block release through this lane; PostgreSQL proof is carried by Core CI (PG16/PG18 exact JUnit proof).
- `wait_for_postgres.sh` host fallback (§2).
- Railway auto-deploys `main` independently of `frostgate-release-images`; #955 deployed ~2 s after merge while this workflow failed. Fixing this workflow does not contain deployment.

## 6. Results

All local, isolated: disposable compose projects (`fgrelgaterepro001` before, `fg-dbverify-relgate001` after), separate image tag, synthetic sentinel credentials, no inherited `.env`, pgvector images `sha256:8ed3192326bb…` (PG16) and `sha256:a44ed2ef4beb…` (PG18). No remote workflow was rerun; no image was published.

| Run | Source | Result |
|---|---|---|
| `make release-gate` before | `4436b157` (#955) | BLOCKED — `[FAIL] db-postgres-verify` showing only "Postgres is ready (via docker compose)." / "DO" (identical to CI) |
| `make db-postgres-verify` before | `4436b157` | exit 2 at `db-postgres-migrate`: `ReleaseAuthorityError: production_target_requires_governance`; database untouched (no comment, 0 tables) |
| `make db-postgres-verify` after | candidate | exit 0 (17 s warm; cold image build 45 s) |
| `make release-gate` after | candidate | **PASSED** 7/7 (repeat run recreated the database) |
| Inherited foreign `FG_DB_URL`/`DATABASE_URL`/`FG_DB_MIGRATION_URL` | candidate | PASSED against its own database; foreign target never used |
| Non-dedicated project `fg-core` | candidate | refused before `down -v`; `fg-core` containers and volumes unchanged |
| Stale container (re-run before the profile fix) | candidate | refused: `postgres container predates this verification lifecycle` (shown by the new diagnostics) |
| PostgreSQL never ready | candidate | blocked (wait timeout) |
| Migration target missing | candidate | blocked: `database "no_such_database" does not exist` |
| Undeclared fresh database | candidate | blocked: `production_target_requires_governance` |
| Append-only trigger removed | candidate | blocked: `RuntimeError: Append-only triggers missing for audit_ledger` |

**PostgreSQL** (`tests/test_release_trust_continuity_postgres.py`, `tests/test_release_authority_postgres.py`, `tests/test_schema_authority_postgres.py`, including the new `test_release_gate_verification_database_is_declared_only_when_pristine`): PG16 96 passed, PG18 96 passed, 0 failed, 0 skipped.

**Unit / static:** `tests/test_release_gate.py` 54 passed (real subprocesses; real Makefile recipe against a stub `docker`; real declaration script against a stub `docker`); `tests/security/test_release_trust_continuity.py` 19 passed. Affected test files across fg-full shards 0, 1, 2, 3, 5, 6, 9 (12 files): 484 passed, 2 skipped.

**Mutation campaign:** 25 mutations of the changed controls executed in an isolated worktree, every file restored and hash-verified. Round 1: 22 detected, 3 not detected (Makefile project guard before `down -v`, default-project compose scoping, head-instead-of-tail diagnostics). Each was closed by a stronger test (real Makefile recipe with a stub `docker`; traceback after a long stderr build log); round 2: 3/3 detected. Final: 25/25 detected, 0 surviving.

**Gates:** testing-module-workflow-check, audit-coverage-check, security regression gates, invariant coverage, timeout hierarchy, shard validation, soc-review-sync, ruff format/check, mypy (`scripts/release_gate.py`), fg-contract — all pass. `make fg-fast-full` and `make fg-security` run after the offline simulation evidence is regenerated; results in the evidence package.

## 7. Final acceptance addendum (RG-07, RG-08, RG-09)

The initial submission (`77fabd9b6`) recorded the first two items of §5 as out of scope. The final acceptance addendum required them resolved in this PR, plus a concurrency investigation. §1–6 are kept as the historical record.

### 7.1 RG-07 — the release lane never executed its PostgreSQL tests

**Root cause (reproduced):** `db-postgres-test` ran `pytest tests/postgres` with `FG_DB_URL=…@postgres:5432/…` and without `FG_POSTGRES_TESTS`. `tests/postgres/conftest.py` skipped every test unless `FG_POSTGRES_TESTS` was set, and turned an unreachable database into `pytest.skip`. Both modes reproduce with exit 0 and 11/11 skipped. The compose service name `postgres` is unresolvable from the runner, and the `internal: true` compose network cannot publish ports.

**History:** all 169 `Makefile` versions on `main`'s history (GitHub API, 2025-11-19 to 2026-12-02) were inspected: none set `FG_POSTGRES_TESTS` in `db-postgres-test`. A branch commit that enabled it (`8e23aa004`, 2026-02-19) diverged and never reached `main`. Every release gate that "passed" this lane passed on 11 skips. `tests/postgres` runs nowhere else in CI.

**Canonical membership:** `tests/postgres`, all 11 cases: append-only, audit RLS tenant context, governance RLS, bootstrap governance schema, tenant context, tenant isolation. This is the lane's own historical membership and the smallest authoritative set aimed at the migrated application schema under the runtime role. The full mandatory PG16/PG18 proof (3,398 cases, exact JUnit proof, `tools/ci/check_pg_proof_junit.py`) stays in Core CI, unchanged. The release lane does not duplicate it.

**Correction:**
- The lane publishes its own PostgreSQL on an ephemeral loopback port (`docker-compose.dbverify.yml`, which adds a lane-only bridge network because an internal network publishes no ports).
- The test URL is built only from the verified target. Inherited `FG_DB_URL`, `FG_POSTGRES_DSN` and `DATABASE_URL` values are overridden.
- `FG_POSTGRES_TESTS=1`, and the JUnit report is preserved under `artifacts/release-gate/dbverify/`.
- `tools/ci/check_pg_lane_junit.py` derives required membership from an independent unfiltered collection, reusing the canonical checker's `collect` and `executed`. It fails on zero passed, missing, skipped, failed, erroring, unexpected, malformed or empty reports.
- The conftest fails, never skips, when the tests are enabled and the database is unreachable. It also fails when the database is not bound to the expected verification run.
- The developer default (disabled, so skipped) is unchanged.

**Found while correcting:** `docker compose run` reused an existing migrate image, so an injected failing migration was not executed. The migrate and assert runs now use `--build`.

### 7.2 RG-08 — readiness bound to the exact target

`scripts/postgres/verification_target.sh` replaces `wait_for_postgres.sh` in the lane; that script itself is unchanged.

**`ready`** waits, bounded by `FG_DBVERIFY_READY_TIMEOUT` (default 90 s), for exactly one `postgres` service container of the per-run project. It requires:
- the container's project and service labels;
- a creation time at or after the lifecycle start;
- running state;
- `pg_isready` inside that container (never a host port);
- the database name and the cluster `system_identifier`, read inside it;
- one published port, loopback-only, resolved from the container id.

All of this is recorded in a state file.

**`bind`** stamps the database with the run's project name (`ALTER DATABASE … SET fg.dbverify_project`). A TCP client can therefore prove which run's database it reached.

**`check`** runs before and after migration, before and after assertion, and before and after the tests. It refuses a replaced, missing or stopped container, a changed cluster identity, a changed port, a foreign project, or a database bound to another run.

### 7.3 RG-09 — concurrent verification isolation

**Finding:** the fixed `fg-dbverify` project let a second invocation's `down -v` remove the first invocation's database. Its stale-container refusal would also fail the other run.

**Correction:** a unique per-run project (`fg-dbverify-<UTC>-<random>`, fixed at parse time and handed to the lane's single sub-make). The lane:
- refuses a project that already has containers, volumes or networks (no destructive `down` at start);
- writes a per-invocation owner marker;
- runs the whole lifecycle (up, ready, declare, bind, migrate, assert, test) in one sub-make;
- then runs `db-postgres-down`, which removes the project only when this invocation's marker exists. The marker is kept, renamed `.released`.

Cleanup runs after failures too. No wildcard deletion is used. A non-`fg-dbverify-<run>` name is refused.

**Residual:** concurrent runs from *different* source trees still share the `frostgate-core:latest` image tag built by `--build`. A race can make a run use an image built from the other tree's source. This is recorded, not changed: image tagging belongs to the deployment pipeline.

### 7.4 Defect in my own test, found and contained during this addendum

A unit test used `make -n db-postgres-verify` to read the generated project name. Under `.ONESHELL`, GNU make executes a recipe containing `$(MAKE)` even with `-n`, so the test started real lane containers. The mutation campaign then repeated it. The campaign was stopped. The 14 projects it created were removed through the lane's own owner-checked cleanup (0 remaining; unrelated stacks untouched; the shared `frostgate-core:latest` image unchanged). The test now reads the variable through a print-only `--eval` rule. The suite was verified to leave Docker containers, volumes and networks unchanged. The aborted campaign produced no results; it was re-run in full.

### 7.5 Results (addendum)

All results are local and isolated: per-run compose projects, a separate image tag, synthetic sentinel credentials, and disposable PG16 and PG18 (accepted pgvector images). No remote workflow was rerun and no image was published.

| Run | Result |
|---|---|
| Lane before the addendum (as configured) | rc 0, **11 skipped** (tests disabled) |
| Lane before, enabled but unreachable | rc 0, **11 skipped** |
| `make db-postgres-verify` after | rc 0; 6 bound-target checks; `tests/postgres` **11 passed, 0 skipped**; lane proof OK (11 required cases); own project removed |
| `make release-gate` after | **PASSED 7/7** (56 s) |
| Cold image (tag removed) `db-postgres-verify` | 36 s; uncached build earlier 45 s + lane about 21 s ≈ 66 s. The 300 s budget keeps about 4.5× headroom, **unchanged** |
| Injected failing migration | blocked at `db-postgres-migrate` (requires `--build`; without it the stale image hid the injection) |
| Append-only trigger removed before assert | blocked (`Append-only triggers missing for audit_ledger`) |
| Injected failing / skipping PostgreSQL test | blocked by the lane proof (`failed` / `skipped`) |
| Inherited foreign `FG_DB_URL`/`FG_POSTGRES_DSN`/`DATABASE_URL`/`FG_DB_MIGRATION_URL` | not used; 11 passed against the lane's own database |

**Readiness identity (real Docker):**
- Intended container missing while an unrelated PostgreSQL is ready on `127.0.0.1:5432`: not ready (exit 4). The decoy is never used.
- Correct target: verified.
- Stale container: refused.
- Wrong project: refused.
- Wrong cluster identity: refused.
- Database bound to another run: refused, both by `check` and by the TCP test client.
- Stopped container: not ready within the bound.
- Replaced container: refused.

**Concurrency (real Docker):**
- Two simultaneous default runs: both 11/11, distinct projects, 0 left over.
- Forced shared name: the second run refused (`already has resources`), removed nothing, and the first run's container survived. The first run passed 11/11; 0 left over.
- Unrelated `fg-core` and `athena-seed` stacks unchanged.

**Tests:**
- `tests/test_release_gate.py`: 101 passed, using real scripts and real Makefile recipes against stub `docker`, pytest and proof. A Docker snapshot (containers, volumes, networks) is identical before and after.
- `tests/security/test_release_trust_continuity.py`: 19 passed.
- `tests/test_release_trust_continuity_postgres.py`: PG16 49 passed, PG18 49 passed. This includes the new `test_release_lane_postgres_tests_require_the_database_of_their_run`, registered under `INV-RELEASE-TRUST-CONTINUITY-001`.
- Affected files: 554 passed, 2 skipped.

**Mutation campaign (round 3):** 24 mutations of the RG-07/08/09 controls, Docker-neutral, every file restored and hash-verified.
- First pass: 20 detected, 4 not detected: the conftest run-binding check, `FG_POSTGRES_TESTS=1` in the recipe, the lane proof result, and the pytest exit status in the recipe.
- Closed by a PostgreSQL run-binding test and by real-recipe tests with stub pytest and proof. Re-run: 4/4 detected.
- Final: 24/24. An earlier attempt was aborted (§7.4) and produced no results.

**Gates:** testing-module-workflow-check, audit-coverage, security regression, invariant coverage, timeout hierarchy, shard validation, soc-review-sync, ruff, mypy, `bash -n`, fg-contract: all pass. `fg-fast-full` and `fg-security` run after the simulation evidence is regenerated; their results are in the supplemental evidence package.
