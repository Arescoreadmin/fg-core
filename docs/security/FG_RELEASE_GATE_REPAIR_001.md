# FG-RELEASE-GATE-REPAIR-001 — Restore release gate execution and secure failure evidence

**Classification:** P0 REPAIR (`check_customer_one_roadmap.py --work-class REPAIR` → AUTHORIZED).
**Baseline:** `main` `4436b15722c4a671f1b3d0c69f3f81e292b03e7e` (#955 merge, tree `a5b44953faa3ad4b7ffcbc3ddf32be5634a67928`).
**Status:** implemented and validated locally against isolated synthetic infrastructure. Mainline `frostgate-release-images` success remains **pending** until an authorized post-merge run. **MERGE BLOCKED UNTIL PRODUCTION DEPLOYMENT CONTAINMENT IS INDEPENDENTLY VERIFIED AND THE FOUNDER AUTHORIZES MERGE.**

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

## 5. Pre-existing defects recorded, not changed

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
