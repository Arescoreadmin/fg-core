"""One process of the historical report continuity proof (H-08).

FG-C1-FINDING-DOMAIN-MAPPING-AUTHORITY-001.

This subsystem is NOT standalone. It is a tenant-scoped component of the Field
Assessment Engagement Substrate.

Run as ``python -m tests._assessment_continuity_phase <phase> <state.json>
[label]`` against a disposable PostgreSQL database, with
``FG_TEST_STABLE_TRUST_SEED_HEX`` naming the stable synthetic trust identity so
a signature made by one process (and one codebase) is checkable by another.

Phases:

``generate``  Builds the canonical schema and produces a FINAL, released
              report over HTTP on the restricted role (QA approval, version
              approval, qualification), then records the signed body, manifest,
              operator and customer verification, the customer's released view
              and the PDF. Intended to run on the code *before* the change.
``verify``    Attaches to the same database and records the same observations
              (intended to run on the code *after* the change), then generates
              a new revision for the same engagement and records the released
              report and customer view again.

Valid-to-valid only: the report verified in ``generate`` must verify in
``verify``. Synthetic data only; nothing reads production keys.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import sys
from typing import Any

BASE = "/field-assessment/engagements"


def _seed() -> bytes:
    return bytes.fromhex(os.environ["FG_TEST_STABLE_TRUST_SEED_HEX"])


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _observe(pg: Any, rec: dict[str, Any]) -> dict[str, Any]:
    import pypdf

    from tests.test_customer_disclosure_runtime_postgres import _customer

    author = pg.client(**{"X-API-Key": pg.author[rec["w"]]})
    eid, version = rec["eid"], rec["version"]
    js = author.get(f"{BASE}/{eid}/reports/{version}/export", params={"format": "json"})
    body = js.json() if js.status_code == 200 else {}
    report = body.get("report") or {}
    ver = author.post(f"{BASE}/{eid}/reports/{version}/verify")
    cust = _customer(pg, rec)
    cust_ver = cust.post(f"{BASE}/{eid}/reports/{version}/verify")
    released = cust.get(f"{BASE}/{eid}/findings", params={"limit": 100})
    rel_body = released.json() if released.status_code == 200 else {}
    pdf = author.get(f"{BASE}/{eid}/reports/{version}/export", params={"format": "pdf"})
    text = ""
    if pdf.status_code == 200:
        text = " ".join(
            (p.extract_text() or "")
            for p in pypdf.PdfReader(io.BytesIO(pdf.content)).pages
        )
    return {
        "pid": os.getpid(),
        "export_status": js.status_code,
        "manifest_hash": body.get("manifest_hash"),
        "signature": body.get("signature"),
        "report_state": (body.get("report_state") or {}).get("state"),
        "report_json_sha256": hashlib.sha256(_canonical(report).encode()).hexdigest(),
        "has_assessment_intelligence": "assessment_intelligence" in report,
        "confidence_keys": sorted((report.get("confidence") or {}).keys()),
        "framework_summary": report.get("framework_summary"),
        "operator_verify": {
            "status": ver.status_code,
            "valid": ver.json().get("valid"),
        },
        "customer_verify": {
            "status": cust_ver.status_code,
            "valid": (cust_ver.json() or {}).get("valid")
            if cust_ver.status_code == 200
            else None,
        },
        "customer_findings_status": released.status_code,
        "customer_findings_error": None
        if released.status_code == 200
        else released.text[:300],
        "customer_release_state": (rel_body.get("disclosure") or {}).get("state"),
        "customer_finding_ids": sorted(i["id"] for i in rel_body.get("items") or []),
        "pdf_status": pdf.status_code,
        "pdf_sha256": hashlib.sha256(pdf.content).hexdigest()
        if pdf.status_code == 200
        else None,
        "pdf_has_domain_section_absent_note": (
            "Domain assessment results were not recorded in this report revision."
            in " ".join(text.split())
        ),
        "pdf_pages": text.count("Page "),
    }


def generate(state_path: str) -> None:
    from tests._assurance_actors import reviewer
    from tests.pg_runtime_support import released_engagement, restricted_runtime
    from tests.stable_trust_identity import install
    from tests.test_governed_delivery import _inject_qualification

    with restricted_runtime("aic") as pg:
        install(_seed())
        e = released_engagement(pg)
        eid, rid = e["eid"], e["rep"]["report_id"]
        qa = pg.client(
            **{"X-API-Key": pg.author["A"], **reviewer("auth0|aic-independent-qa")}
        )
        vid = e["author"].post(f"{BASE}/{eid}/reports/{rid}/versions").json()["id"]
        assert (
            e["author"]
            .post(f"{BASE}/{eid}/reports/{rid}/versions/{vid}/submit-for-review")
            .status_code
            == 200
        )
        assert (
            qa.post(
                f"{BASE}/{eid}/reports/{rid}/qa-approve",
                json={"reviewer_name": "display only"},
            ).status_code
            == 200
        )
        assert (
            qa.post(
                f"{BASE}/{eid}/reports/{rid}/versions/{vid}/approve",
                json={"reviewer_name": "QA", "reviewer_role": "QA Lead"},
            ).status_code
            == 200
        )
        pg.as_owner(_inject_qualification, pg.tenants["A"], eid, rid, vid)
        rec = {"eid": eid, "rid": rid, "version": e["rep"]["version"], "w": "A"}
        state = {"tenants": pg.tenants, "report": rec, "generate": _observe(pg, rec)}
    with open(state_path, "w") as fh:
        json.dump(state, fh, indent=1, sort_keys=True)


def verify(state_path: str, label: str) -> None:
    from tests.pg_runtime_support import restricted_runtime
    from tests.stable_trust_identity import install
    from tests.test_report_proof import _synthetic as S

    with open(state_path) as fh:
        state = json.load(fh)
    rec = state["report"]
    with restricted_runtime("aicv", construct=False, tenants=state["tenants"]) as pg:
        install(_seed())
        before = _observe(pg, rec)
        author = pg.client(**{"X-API-Key": pg.author["A"]})
        new = S.generate_report(author, rec["eid"])
        new_report = author.get(
            f"{BASE}/{rec['eid']}/reports/{new['version']}/export",
            params={"format": "json"},
        ).json()["report"]
        state[label] = {
            "historical": before,
            "new_revision": {
                "version": new["version"],
                "has_assessment_intelligence": "assessment_intelligence" in new_report,
                "mapping_authority": (
                    (new_report.get("assessment_intelligence") or {}).get("versions")
                    or {}
                ).get("mapping_authority"),
            },
            "historical_after_new_revision": _observe(pg, rec),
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
