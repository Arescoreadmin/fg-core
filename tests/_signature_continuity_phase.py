"""One application process of the cross-process signature continuity proof.

This subsystem is NOT standalone. It is a tenant-scoped component of the Field Assessment Engagement Substrate.

Run by ``tests/test_report_signature_continuity_postgres.py`` as
``python -m tests._signature_continuity_phase <phase> <state.json> [label]``;
every phase is a separate operating-system process with its own app, engine,
pool, API-key pepper and trust authority instance. The trust identity is the
stable synthetic identity named by ``FG_TEST_STABLE_TRUST_SEED_HEX``
(``tests.stable_trust_identity``), installed into the canonical test
authority, so a signature made in one process is checkable in another.

Phases:

``generate``  Builds the canonical schema, returns the report columns to the
              pre-0215 ``json`` state (explicitly identified legacy-state
              setup, as in tests/test_report_jsonb_migration_postgres.py),
              then writes reports through that schema: application-generated
              reports over HTTP and synthetic historical bodies signed through
              the canonical ``TrustBindingAuthority`` (plus one legacy Ed25519
              row and one row whose content was altered after signing).
``verify``    Attaches to the database as it stands (``construct`` only when
              the label ends in ``+boot``: the canonical upgraded boot, which
              must apply nothing) and records each row's HTTP ``/verify``
              verdict and its persisted columns under the label.

Synthetic data only. Nothing here reads production keys.
"""

from __future__ import annotations

import json
import os
import sys
import uuid
from typing import Any

from sqlalchemy import text

BASE = "/field-assessment/engagements"
_COLS = ("report_json", "section_hashes")

# Valid historical bodies 0215 converts with identical verified identity:
# nested objects, arrays, unicode (BMP and astral), nulls, booleans, integers
# beyond 2**53, and the floating-point forms Python's json module writes.
HISTORICAL_BODIES = [
    '{"z": 1, "a": {"nested": [1, 2, {"k": null}], "flag": true},'
    ' "text": "caf\\u00e9 \\ud83d\\ude00 \\u4e2d\\u6587", "empty": {}, "list": []}',
    '{"big_int": 9007199254740993, "huge_int": 1000000000000000000000000000000,'
    ' "f1": 0.30000000000000004, "f2": 1e-07, "f3": 123456789.12345679,'
    ' "neg": -1.5, "zero": 0, "fzero": 0.0, "tiny": 1e-300, "nothing": null}',
    '{"report_proof": {"findings": [{"id": "f1", "severity": "high",'
    ' "evidence_ref_ids": ["e1", "e2"], "score": 7.5, "notes": null}],'
    ' "release_blockers": []}, "normalized_findings":'
    ' [{"title": "T\\u00fcrkiye \\u2014 \\u00c5land", "confidence": 0.85,'
    ' "tags": ["a", "b", ["deep", {"x": [null, true, false]}]]}]}',
]


def _seed() -> bytes:
    return bytes.fromhex(os.environ["FG_TEST_STABLE_TRUST_SEED_HEX"])


def _types(pg: Any) -> dict[str, str]:
    return dict(
        pg.owner_sql(
            "SELECT column_name, data_type FROM information_schema.columns"
            " WHERE table_schema = 'public' AND table_name = 'governance_reports'"
            " AND column_name IN ('report_json', 'section_hashes')"
        )
    )


def _row(pg: Any, rid: str) -> dict[str, Any]:
    """Every persisted column; JSON columns as stored text and parsed value."""
    (cols, rj_text, sh_text) = pg.owner_sql(
        "SELECT (to_jsonb(g) - 'report_json' - 'section_hashes')::text,"
        " report_json::text, section_hashes::text"
        " FROM governance_reports g WHERE id = :r",
        r=rid,
    )[0]
    out = json.loads(cols)
    out["report_json"] = json.loads(rj_text)
    out["section_hashes"] = json.loads(sh_text) if sh_text is not None else None
    out["_report_json_text"] = rj_text
    return out


def _verify(pg: Any, eid: str, version: int) -> dict[str, Any]:
    r = pg.client(**{"X-API-Key": pg.author["A"]}).post(
        f"{BASE}/{eid}/reports/{version}/verify"
    )
    body = (
        r.json()
        if r.headers.get("content-type", "").startswith("application/json")
        else {}
    )
    return {
        "status": r.status_code,
        "valid": body.get("valid"),
        "manifest_hash": body.get("manifest_hash"),
        "signature": body.get("signature"),
    }


def _insert_historical(
    pg: Any,
    *,
    eid: str,
    version: int,
    raw_json: str,
    mode: str,
) -> str:
    """A historical row whose stored json text is exactly *raw_json*.

    mode ``trust``: signed through the canonical TrustBindingAuthority.
    mode ``legacy``: legacy Ed25519 signature only.
    mode ``tampered``: trust-signed over *raw_json*, stored content altered.
    """
    import api.field_assessment as fa
    from services.governance.report.signing import sign_report
    from services.governance.trust_binding import build_report_signing_payload
    from tests.stable_trust_identity import manifest_hash

    rid = uuid.uuid4().hex
    body = json.loads(raw_json)
    mh = manifest_hash(body)
    stored = raw_json
    if mode == "tampered":
        stored = json.dumps(dict(body, tampered_after_signing=True))
    params: dict[str, Any] = {
        "i": rid,
        "a": eid,
        "t": pg.tenants["A"],
        "e": eid,
        "v": version,
        "m": mh,
        "j": stored,
        "s": json.dumps({"summary": mh}),
        "sig": None,
        "ts": None,
        "alg": None,
        "role": None,
        "kid": None,
        "kv": None,
        "fp": None,
        "sha": None,
        "sv": None,
    }
    if mode == "legacy":
        canonical = json.dumps(
            body, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        )
        params["sig"] = sign_report(canonical)
    else:
        env = fa._get_trust_binding_authority().sign_report(
            build_report_signing_payload(
                tenant_id=pg.tenants["A"],
                engagement_id=eid,
                report_id=rid,
                report_version_id=rid,
                report_fingerprint=mh,
                report_schema_version="1.0",
            )
        )
        params.update(
            ts=env.signature,
            alg=env.algorithm,
            role=env.trust_role,
            kid=env.key_id,
            kv=env.key_version,
            fp=env.public_key_fingerprint,
            sha=env.signed_payload_sha256,
            sv=env.schema_version,
        )
    with pg.su.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO governance_reports (id, assessment_id, tenant_id,"
                " engagement_id, version, schema_version, manifest_hash, report_json,"
                " section_hashes, signature, generated_at, is_finalized,"
                " trust_signature, trust_signing_algorithm, trust_signing_role,"
                " trust_signing_key_id, trust_signing_key_version,"
                " trust_public_key_fingerprint, trust_signed_payload_sha256,"
                " trust_signature_schema_version)"
                " VALUES (:i, :a, :t, :e, :v, '1.0', :m, CAST(:j AS json),"
                " CAST(:s AS json), :sig, '2026-01-01T00:00:00Z', true,"
                " :ts, :alg, :role, :kid, :kv, :fp, :sha, :sv)"
            ),
            params,
        )
    return rid


def generate(state_path: str) -> None:
    from tests.pg_runtime_support import released_engagement, restricted_runtime
    from tests.stable_trust_identity import install

    with restricted_runtime("sigc") as pg:
        install(_seed())
        with pg.su.begin() as conn:
            for col in _COLS:
                conn.execute(
                    text(
                        f"ALTER TABLE governance_reports ALTER COLUMN {col}"
                        f" TYPE json USING {col}::json"
                    )
                )
            conn.execute(text("DELETE FROM schema_migrations WHERE version = '0215'"))
            conn.execute(
                text("DELETE FROM schema_compatibility WHERE version = '0215'")
            )
        assert _types(pg) == {"report_json": "json", "section_hashes": "json"}
        rows: list[dict[str, Any]] = []
        apps = [released_engagement(pg) for _ in range(2)]
        for a in apps:
            rows.append(
                {
                    "rid": a["rep"]["report_id"],
                    "eid": a["eid"],
                    "version": a["rep"]["version"],
                    "kind": "application",
                    "expect_valid": True,
                }
            )
        eid = apps[0]["eid"]
        version = 1000
        for raw in HISTORICAL_BODIES:
            version += 1
            rid = _insert_historical(
                pg, eid=eid, version=version, raw_json=raw, mode="trust"
            )
            rows.append(
                {
                    "rid": rid,
                    "eid": eid,
                    "version": version,
                    "kind": "historical_trust",
                    "expect_valid": True,
                }
            )
        version += 1
        rid = _insert_historical(
            pg, eid=eid, version=version, raw_json=HISTORICAL_BODIES[1], mode="legacy"
        )
        rows.append(
            {
                "rid": rid,
                "eid": eid,
                "version": version,
                "kind": "historical_legacy",
                "expect_valid": True,
            }
        )
        version += 1
        rid = _insert_historical(
            pg, eid=eid, version=version, raw_json=HISTORICAL_BODIES[0], mode="tampered"
        )
        rows.append(
            {
                "rid": rid,
                "eid": eid,
                "version": version,
                "kind": "tampered",
                "expect_valid": False,
            }
        )
        state = {
            "tenants": pg.tenants,
            "rows": rows,
            "generate": {
                "pid": os.getpid(),
                "column_types": _types(pg),
                "verify": {r["rid"]: _verify(pg, r["eid"], r["version"]) for r in rows},
            },
        }
    with open(state_path, "w") as fh:
        json.dump(state, fh, indent=1, sort_keys=True)


def verify(state_path: str, label: str) -> None:
    from tests.pg_runtime_support import restricted_runtime
    from tests.stable_trust_identity import install

    with open(state_path) as fh:
        state = json.load(fh)
    boot = label.endswith("+boot")
    override = os.environ.get("FG_TEST_LEGACY_SIGNING_KEY_OVERRIDE")
    extra = {"FG_REPORT_SIGNING_KEY": override} if override else None
    with restricted_runtime(
        "sigv", construct=boot, tenants=state["tenants"], extra_env=extra
    ) as pg:
        install(_seed())
        applied = [
            r[0]
            for r in pg.owner_sql(
                "SELECT version FROM schema_migrations WHERE version >= '0214' ORDER BY 1"
            )
        ]
        state[label] = {
            "pid": os.getpid(),
            "column_types": _types(pg),
            "migrations_ge_0214": applied,
            "verify": {
                r["rid"]: _verify(pg, r["eid"], r["version"]) for r in state["rows"]
            },
            "rows": {r["rid"]: _row(pg, r["rid"]) for r in state["rows"]},
        }
    with open(state_path, "w") as fh:
        json.dump(state, fh, indent=1, sort_keys=True)


if __name__ == "__main__":
    phase, path = sys.argv[1], sys.argv[2]
    if phase == "generate":
        generate(path)
    elif phase == "verify":
        verify(path, sys.argv[3])
    else:
        raise SystemExit(f"unknown phase {phase}")
