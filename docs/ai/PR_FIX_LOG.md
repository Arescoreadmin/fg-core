## fix(tests): FG-C1-SHARD-TEST-MYPY-001 — restore the strict mypy gate on main after #1011

- **Authorization:** `check_customer_one_roadmap.py --work-class REPAIR` → AUTHORIZED. Founder decision 2026-12-17: fix main first, before #1012 merges.
- **Defect:** #1011 (1db4a1db1) added an unannotated `groups = {}` at `tests/tools/test_run_security_shards.py:748`. `tools/ci/mypy_gate.sh` failed on main (`var-annotated`, 1 error). mypy is not a CI job, so CI stayed green. Independent review of #1011 had recorded this as a technical veto (finding F1).
- **Fix:** annotate `groups: dict[str, list[str]] = {}`. Test-only; no behaviour change.
- **Verification:** full strict `mypy_gate.sh` rc 0 (no issues in 2457 source files); `tests/tools/test_run_security_shards.py` 50 passed; ruff check and format clean.
- **Not in scope:** the other #1011 review corrections (F3 coordinator tests, F4 records) stay with the assigned corrective implementer.

