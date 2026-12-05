"""FG-C1-PG-RUNTIME-INTEGRITY-001 (H-01) — valid-to-valid signature continuity across processes.

This subsystem is NOT standalone. It is a tenant-scoped component of the Field Assessment Engagement Substrate.

A report signed before migration 0215 must verify after it, in a different
application process, with no re-signing. Every step below runs in its own
operating-system process (``tests/_signature_continuity_phase.py``) on a real
PostgreSQL major (16 and 18 in CI), and all of them share one stable
synthetic trust identity (``tests/stable_trust_identity.py``) used through
the canonical ``TrustBindingAuthority``:

1. process A builds the canonical schema, returns the report columns to the
   pre-0215 ``json`` state and writes reports: application-generated over
   HTTP, synthetic historical bodies (nested objects, unicode, arrays, nulls,
   integers, supported floats) signed through the canonical authority, one
   legacy Ed25519 row and one row altered after signing;
2. process B (no migration) verifies them over HTTP: every genuine row is
   valid, the altered row is not;
3. the test process applies 0215 through the real migration runner and
   proves nothing else in the database changed;
4. process C boots the upgraded application through the canonical
   construct path (which must apply nothing more) and verifies again:
   identical verdicts, manifest hashes and signatures, identical persisted
   columns (no re-signing, no rewritten evidence);
5. the test independently verifies every row from its public contract
   (seed-derived public key, rebuilt domain-separated signing bytes) without
   the application;
6. process D, holding a different synthetic identity and legacy key, finds
   every signature invalid.

Rejections for identity-changing numbers and duplicate keys remain in
tests/test_report_jsonb_migration_postgres.py. Skips without FG_DB_URL
(PostgreSQL); fails when FG_EXPECT_PG_MAJOR is set.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import create_engine, text

from tests.pg_runtime_support import pg_url
from tests.stable_trust_identity import (
    derive_public_key,
    independent_verify_legacy,
    independent_verify_report,
    manifest_hash,
)

REPO = Path(__file__).resolve().parents[1]
SEED = hashlib.sha256(b"synthetic-i12-h01-stable-trust-seed").digest()
OTHER_SEED = hashlib.sha256(b"synthetic-i12-h01-mismatched-seed").digest()
OTHER_LEGACY_KEY = hashlib.sha256(b"synthetic-i12-h01-other-legacy").hexdigest()
# The report trust role (services.cgin.key_management.vault_transit.TrustRole.IDENTITY),
# written out so the independent check does not import the application.
IDENTITY_ROLE = "customer-zero-identity"
_EXCLUDED = {"governance_reports", "schema_migrations", "schema_compatibility"}


def _run(state: Path, *args: str, seed: bytes, **env: str) -> dict[str, Any]:
    proc_env = dict(os.environ, FG_TEST_STABLE_TRUST_SEED_HEX=seed.hex(), **env)
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "tests._signature_continuity_phase",
            args[0],
            str(state),
            *args[1:],
        ],
        cwd=REPO,
        env=proc_env,
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    assert proc.returncode == 0, (proc.stdout[-3000:], proc.stderr[-6000:])
    return json.loads(state.read_text())


def _table_digests(su: Any) -> dict[str, str]:
    """Content digest of every other public table (evidence, links, audit…)."""
    with su.connect() as conn:
        tables = [
            r[0]
            for r in conn.execute(
                text(
                    "SELECT tablename FROM pg_tables WHERE schemaname = 'public'"
                    " ORDER BY 1"
                )
            )
            if r[0] not in _EXCLUDED
        ]
        out = {}
        for t in tables:
            out[t] = conn.execute(
                text(
                    f"SELECT md5(coalesce(string_agg(x::text, '|' ORDER BY x::text), ''))"
                    f' FROM public."{t}" x'
                )
            ).scalar_one()
        return out


def _signature_relevant(row: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in row.items() if k != "_report_json_text"}


def test_valid_signatures_verify_across_processes_through_migration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    su = create_engine(pg_url(), future=True)
    from tests.test_rls_fail_closed_postgres import assert_expected_pg_major

    assert_expected_pg_major(su)
    state = tmp_path / "continuity.json"

    # 1-2. sign in process A, verify in process B, both before migration.
    st = _run(state, "generate", seed=SEED)
    st = _run(state, "verify", "pre", seed=SEED)
    rows = {r["rid"]: r for r in st["rows"]}
    kinds = sorted(r["kind"] for r in st["rows"])
    assert kinds.count("historical_trust") == 3 and "historical_legacy" in kinds
    assert "tampered" in kinds and kinds.count("application") == 2
    pre = st["pre"]
    assert pre["pid"] != st["generate"]["pid"]
    assert pre["column_types"] == {"report_json": "json", "section_hashes": "json"}
    assert "0215" not in pre["migrations_ge_0214"]
    for rid, r in rows.items():
        assert pre["verify"][rid]["status"] == 200, (rid, pre["verify"][rid])
        assert pre["verify"][rid]["valid"] is r["expect_valid"], (
            r["kind"],
            pre["verify"][rid],
        )
        assert pre["verify"][rid] == st["generate"]["verify"][rid]

    # 3. migrate in this process through the real runner; nothing else changes.
    monkeypatch.setenv("FG_ENV", "test")
    monkeypatch.setenv("FG_DB_BACKEND", "postgres")
    from api.db_migrations import apply_migrations

    digests_before = _table_digests(su)
    assert apply_migrations(su) == ["0215"]
    assert _table_digests(su) == digests_before

    # 4. the upgraded application in a new process (canonical boot applies nothing).
    st = _run(state, "verify", "post+boot", seed=SEED)
    post = st["post+boot"]
    assert len({st["generate"]["pid"], pre["pid"], post["pid"], os.getpid()}) == 4
    assert post["column_types"] == {"report_json": "jsonb", "section_hashes": "jsonb"}
    assert "0215" in post["migrations_ge_0214"]
    for rid, r in rows.items():
        assert post["verify"][rid] == pre["verify"][rid], r["kind"]
        assert post["verify"][rid]["valid"] is r["expect_valid"], r["kind"]
        # Every persisted column is unchanged: no re-signing, no rewrite.
        assert _signature_relevant(post["rows"][rid]) == _signature_relevant(
            pre["rows"][rid]
        ), r["kind"]
        assert manifest_hash(post["rows"][rid]["report_json"]) == manifest_hash(
            pre["rows"][rid]["report_json"]
        )

    # 5. independent verification from the public contract alone.
    identity_pub = derive_public_key(SEED, IDENTITY_ROLE)
    from tests.test_report_proof import _synthetic as S
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    legacy_pub = (
        Ed25519PrivateKey.from_private_bytes(bytes.fromhex(S.SIGNING_KEY_HEX))
        .public_key()
        .public_bytes_raw()
    )
    for rid, r in rows.items():
        row = post["rows"][rid]
        if r["kind"] == "historical_legacy":
            assert row["trust_signature"] is None
            assert row["manifest_hash"] == manifest_hash(row["report_json"])
            assert independent_verify_legacy(
                row["report_json"], row["signature"], legacy_pub
            )
            assert not independent_verify_legacy(
                dict(row["report_json"], extra=1), row["signature"], legacy_pub
            )
        else:
            assert independent_verify_report(row, identity_pub) is r["expect_valid"], r[
                "kind"
            ]
            assert not independent_verify_report(
                row, derive_public_key(OTHER_SEED, IDENTITY_ROLE)
            )

    # 6. a different synthetic identity and legacy key reject every signature.
    st = _run(
        state,
        "verify",
        "wrongkey",
        seed=OTHER_SEED,
        FG_TEST_LEGACY_SIGNING_KEY_OVERRIDE=OTHER_LEGACY_KEY,
    )
    for rid, r in rows.items():
        assert st["wrongkey"]["verify"][rid]["valid"] is False, r["kind"]
    su.dispose()
