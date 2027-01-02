"""FG-CUSTOMER-ONE-ROADMAP-001: program integrity validator and next-work selection.

Extended by FG-C1-AUDIT-ACCEPTANCE-AUTHORITY-001 (C1-03 reconciliation).
"""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from tools.ci import check_customer_one_program as cp  # noqa: E402

# FG-C1-POST-I4-MERGE-RECONCILIATION-001 (FDR-C1-POST-I4-RECON D-8): the program
# authority tests are contract tests, so the required fg-fast PR gate
# (-m "smoke or contract or security") runs them. Before this they ran only in the
# full suite, which pull requests trigger only for tools/testing/policy/**, and the
# authority changes of #991 and #993 merged with these tests failing.
pytestmark = pytest.mark.contract


def _load() -> tuple[dict, dict, dict]:
    return cp._load(REPO)


def _gap(n: int, **over: Any) -> dict:
    g = {
        "id": f"C1-GAP-{n:04d}",
        "program_id": "FG-CUSTOMER-ONE-001",
        "audit_stream": "A01",
        "milestone": "C1-04",
        "title": f"gap {n}",
        "description": "synthetic test gap",
        "source_evidence": ["tests/tools/test_customer_one_program.py"],
        "capability_state": "IMPLEMENTED",
        "priority": "P1",
        "severity": "HIGH",
        "security_impact": "NONE",
        "security_blocker": False,
        "customer_impact": "HIGH",
        "commercial_blocker": True,
        "applicable_scope": "all engagements",
        "dependencies": [],
        "recommended_disposition": "implement",
        "estimated_effort": "M",
        "acceptance_criteria": ["criterion"],
        "required_tests": ["test"],
        "required_evidence": ["evidence"],
        "assigned_directive": f"FG-TEST-{n:04d}",
        "assigned_pr": "",
        "status": "TRIAGED",
        "independent_acceptance_status": "NOT_STARTED",
        "independent_acceptance_evidence": [],
        "production_acceptance_status": "NOT_APPLICABLE",
        "production_evidence": [],
        "owner": "engineering",
        "remaining_limitations": [],
        "scope_disposition": "IN_SCOPE",
        "founder_decision_ref": "",
    }
    g.update(over)
    return g


def _audited(*gaps: dict) -> tuple[dict, dict, dict]:
    program, register, authority = _load()
    register = copy.deepcopy(register)
    register["audit_status"] = "AUDITED"
    register["gaps"] = list(gaps)
    # The canonical roadmap places the canonical gaps; synthetic registers have none.
    program = copy.deepcopy(program)
    program.pop("implementation_roadmap", None)
    return program, register, authority


def _errs(
    program: dict, register: dict, authority: dict, base: dict | None = None
) -> list[str]:
    return cp.validate(program, register, authority, base)


def _has(errs: list[str], needle: str) -> bool:
    return any(needle in e for e in errs)


# --------------------------------------------------------------- canonical files


def test_canonical_program_register_and_authority_validate() -> None:
    assert _errs(*_load()) == []


def test_canonical_register_is_audited_reconciled_and_no_go() -> None:
    """The C1-02 audit populated the register and C1-03
    (FG-C1-AUDIT-ACCEPTANCE-AUTHORITY-001) reconciled it: nothing is accepted,
    every contract item stays dispositioned, and the gate stays NO_GO.

    FG-C1-PORTAL-RELEASE-BOUNDARY-001 (PR #961) moves its gap C1-GAP-0002
    from AUTHORIZED to PR_OPEN with independent acceptance PENDING (never
    ACCEPTED by an author), and registers four evidence-backed DISCOVERED gaps
    (C1-GAP-0028..0031) under proposed, unauthorized directives.

    FG-C1-PG-RUNTIME-INTEGRITY-001 reconciles the merged #961: C1-GAP-0002 is
    INDEPENDENT_VALIDATION_PENDING (independent review CONDITIONAL, never
    ACCEPTED); it repairs C1-GAP-0028 and C1-GAP-0029 as REPAIR-class work,
    triages C1-GAP-0030 (founder decision D-9) and C1-GAP-0031 (I-13), and
    registers C1-GAP-0032 from its inventory."""
    program, register, authority = _load()
    assert register["audit_status"] == "AUDITED"
    assert register["gaps"] and register["capability_matrix"]
    by_status: dict[str, set[str]] = {}
    for g in register["gaps"]:
        by_status.setdefault(g["status"], set()).add(g["id"])
    # ACCEPTED only by recorded founder/independent decision (#993, C1-GAP-0002).
    assert set(by_status) <= {
        "ACCEPTED",
        "TRIAGED",
        "AUTHORIZED",
        "PR_OPEN",
        "INDEPENDENT_VALIDATION_PENDING",
        "DISCOVERED",
    }
    # FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001 (D-4, 2026-12-08): the production
    # operations gaps C1-GAP-0013/0014 and the incident gaps C1-GAP-0035..0039.
    # I-3 (C1-GAP-0003) merged and #991 reconciled it to independent validation;
    # I-4 (C1-GAP-0005) merged as #992 (35aba28ef) and moved to independent validation
    # (acceptance NOT_STARTED); its engineering acceptance is NOT MET (9.640 < 9.700).
    assert by_status.get("AUTHORIZED", set()) == {
        "C1-GAP-0013",
        "C1-GAP-0014",
        "C1-GAP-0035",
        "C1-GAP-0036",
        "C1-GAP-0037",
        "C1-GAP-0038",
        "C1-GAP-0039",
    }
    # FG-C1-FINDING-DOMAIN-MAPPING-AUTHORITY-001: #965 merged (b0d39bea8) and
    # its independent technical campaign ran without a closeout record, so
    # C1-GAP-0028/0029 are INDEPENDENT_VALIDATION_PENDING (never ACCEPTED);
    # C1-GAP-0001/0010 (#966) and C1-GAP-0003 (#970, #974) merged and were
    # reconciled by #991 to independent validation (never ACCEPTED);
    # C1-GAP-0034 is DISCOVERED (I-9).
    # #993 recorded scoped C1-GAP-0002 acceptance. The post-#996 independent
    # review now supports C1-GAP-0005 in local synthetic scope only; no other
    # independent or production acceptance is inferred.
    assert by_status.get("ACCEPTED") == {"C1-GAP-0002", "C1-GAP-0005"}
    assert by_status.get("INDEPENDENT_VALIDATION_PENDING") == {
        "C1-GAP-0001",
        "C1-GAP-0003",
        "C1-GAP-0010",
        "C1-GAP-0028",
        "C1-GAP-0029",
    }
    assert by_status.get("PR_OPEN", set()) == {"C1-GAP-0023"}
    assert by_status.get("DISCOVERED", set()) == {
        "C1-GAP-0032",
        "C1-GAP-0033",
        "C1-GAP-0034",
    }
    by_id = {g["id"]: g for g in register["gaps"]}
    assert by_id["C1-GAP-0028"]["assigned_pr"] == "#965"
    assert by_id["C1-GAP-0029"]["assigned_pr"] == "#965"
    assert by_id["C1-GAP-0001"]["assigned_pr"] == "#966"
    assert by_id["C1-GAP-0010"]["assigned_pr"] == "#966"
    assert by_id["C1-GAP-0002"]["independent_acceptance_status"] == "ACCEPTED"
    assert by_id["C1-GAP-0002"]["assigned_pr"] == "#961"
    # #991 reconciled I-2 (C1-GAP-0001/0010) to independent acceptance PENDING.
    pending = {
        "C1-GAP-0001",
        "C1-GAP-0010",
        "C1-GAP-0028",
        "C1-GAP-0029",
    }
    assert all(by_id[i]["independent_acceptance_status"] == "PENDING" for i in pending)
    assert all(
        g["independent_acceptance_status"] == "NOT_STARTED"
        for g in register["gaps"]
        if g["id"] not in pending | {"C1-GAP-0002", "C1-GAP-0005"}
    )
    # Only the two evidence-backed scoped acceptances pass; no gap stays MERGED.
    assert all(
        g["status"] not in ("ACCEPTED", "MERGED")
        for g in register["gaps"]
        if g["id"] not in {"C1-GAP-0002", "C1-GAP-0005"}
    )
    cov = register["coverage"]
    assert [len(cov[k]) for k in sorted(cov)] == [25, 20, 7]
    assert program["readiness_reporting"]["status"] != "NOT_ASSESSED"
    assert program["readiness_reporting"]["commercial_gate"]["verdict"] == "NO_GO"


def test_audit_baseline_is_preserved_by_reconciliation() -> None:
    """No audit gap disappears or is reprioritized.  C1-03 added C1-GAP-0027;
    FG-C1-PORTAL-RELEASE-BOUNDARY-001 hardening (PR #961) added four
    evidence-backed DISCOVERED gaps, each placed under a PROPOSED directive."""
    program, register, _ = _load()
    gaps = {g["id"]: g for g in register["gaps"]}
    assert {f"C1-GAP-{n:04d}" for n in range(1, 27)} <= set(gaps)
    added = set(gaps) - {f"C1-GAP-{n:04d}" for n in range(1, 27)}
    assert added == {
        "C1-GAP-0027",
        "C1-GAP-0028",
        "C1-GAP-0029",
        "C1-GAP-0030",
        "C1-GAP-0031",
        "C1-GAP-0032",
        "C1-GAP-0033",
        "C1-GAP-0034",
        # FG-PRODUCTION-DEPLOYMENT-INCIDENT-001 (D-4)
        "C1-GAP-0035",
        "C1-GAP-0036",
        "C1-GAP-0037",
        "C1-GAP-0038",
        "C1-GAP-0039",
        # Customer One outcome gaps (FDR-C1-OUTCOME-GAPS-001)
        "C1-GAP-0040",
        "C1-GAP-0041",
        "C1-GAP-0042",
    }
    found_by_961 = {
        "C1-GAP-0028": ("P1", "FG-C1-PG-RUNTIME-INTEGRITY-001"),
        "C1-GAP-0029": ("P1", "FG-C1-PG-RUNTIME-INTEGRITY-001"),
        "C1-GAP-0030": ("P2", "FG-C1-PG-RUNTIME-INTEGRITY-001"),
        "C1-GAP-0031": ("P1", "FG-C1-RELEASE-WITHDRAWAL-001"),
    }
    proposed = {
        d["id"]: d for d in program["implementation_roadmap"]["proposed_directives"]
    }
    for gid, (prio, directive) in found_by_961.items():
        g = gaps[gid]
        assert (g["priority"], g["assigned_directive"]) == (prio, directive)
        assert g["source_evidence"] and "PR #961" in g["description"]
        assert gid in proposed[directive]["source_gaps"]
        assert proposed[directive]["status"] != "AUTHORIZED"  # never next_sequence
    assert gaps["C1-GAP-0030"]["status"] == "TRIAGED"
    assert gaps["C1-GAP-0030"]["founder_decision_ref"] == "D-9"
    assert gaps["C1-GAP-0031"]["status"] == "TRIAGED"
    assert proposed["FG-C1-RELEASE-WITHDRAWAL-001"]["status"] == "PROPOSED"
    assert "REPAIR" in proposed["FG-C1-PG-RUNTIME-INTEGRITY-001"]["status"]
    g32 = gaps["C1-GAP-0032"]
    assert (g32["priority"], g32["status"], g32["assigned_directive"]) == (
        "P2",
        "DISCOVERED",
        None,
    )
    assert "FG-C1-PG-RUNTIME-INTEGRITY-001" in g32["description"]
    g33 = gaps["C1-GAP-0033"]
    assert (g33["priority"], g33["status"]) == ("P2", "DISCOVERED")
    assert "api/workforce.py" in g33["description"]
    assert register["retired_gaps"] == []
    audit_priorities = [gaps[f"C1-GAP-{n:04d}"]["priority"] for n in range(1, 27)]
    assert {p: audit_priorities.count(p) for p in set(audit_priorities)} == {
        "P0": 5,
        "P1": 15,
        "P2": 4,
        "P3": 2,
    }
    assert gaps["C1-GAP-0027"]["priority"] == "P1"
    assert gaps["C1-GAP-0027"]["dependencies"] == ["C1-GAP-0011"]
    assert register["audit_baseline"]["commit"].startswith("803771b3d")


def test_executed_audit_is_completed_with_receipt_separate_from_acceptance() -> None:
    program, _, authority = _load()
    audit_id = "FG-FIRST-CLIENT-COMMERCIAL-ACCEPTANCE-AUDIT-001"
    assert audit_id not in {e["id"] for e in authority["next_sequence"]}
    entry = next(e for e in authority["completed"] if e["id"] == audit_id)
    assert entry["prs"] == ["#959"]
    assert entry["merged_sha"] == "53f9b93b99e67692b06930d739ecd1bbe65642f1"
    assert entry["final_pr_head"] == "016ce61dae7f30e9d44d43a17acd29ac78b703a5"
    assert entry["source_tree"] == "7913de9b255a9e0859663cd286ab073298782805"
    assert entry["founder_receipt"] == "RECEIVED"
    assert entry["independent_acceptance"] == "NOT_STARTED"
    assert "Effective only on" in entry["authorized_by"]
    assert "Does NOT authorize implementation" in entry["scope"]
    phases = {p["id"]: p for p in program["phases"]}
    assert phases["C1-02"]["state"] == "COMPLETE"  # completion rule: founder receipt
    assert phases["C1-02"]["founder_receipt"] == "RECEIVED"
    assert phases["C1-02"]["independent_acceptance"] == "NOT_STARTED"
    assert phases["C1-03"]["state"] == "IN_PROGRESS"


def test_merged_next_items_are_reconciled_without_claiming_acceptance() -> None:
    _, _, authority = _load()
    assert [e["id"] for e in authority["next_sequence"]] == [
        "CUSTOMER-ZERO-RUN3-HUMAN-COST-REVIEW-001",
        "L14",
        "FG-C1-PORTAL-GOVERNED-DELIVERY-001",
        "FG-C1-AC03-CORRECTIVE-IMPLEMENTATION-001",
        "FG-AC03-REFERENCE-DISCLOSURE-AUTHORITY-001",
        "FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001",
    ]
    completed = {e["id"]: e for e in authority["completed"]}
    for item, prs, sha in (
        ("MSP-003", ["#877", "#878"], "f0e1533f0"),
        ("MSP-007", ["#892"], "0cf8955e8"),
        ("FG-ASSESSMENT-CONNECTOR-RLS-001", ["#927", "#929"], "bfbb74ad7"),
    ):
        entry = completed[item]
        assert entry["prs"] == prs and entry["merged_sha"].startswith(sha)
        assert entry["independent_acceptance"] == "NOT_EVIDENCED"
        assert entry["production_acceptance"] == "NOT_EVIDENCED"
        assert "authorized_by" in entry and "scope" in entry  # history kept


def test_ac03_corrective_authorization_is_bounded() -> None:
    _, _, authority = _load()
    entry = next(
        e
        for e in authority["next_sequence"]
        if e["id"] == "FG-C1-AC03-CORRECTIVE-IMPLEMENTATION-001"
    )
    assert entry["status"] == "NEXT"
    assert entry["source_gaps"] == ["C1-GAP-0003"]
    assert entry["priority"].startswith("P0")
    assert "Effective only on" in entry["authorized_by"]
    assert "No migration" in entry["scope"]
    assert "production release authorization" in entry["does_not_grant"]
    assert [c.split(":")[0].split(" ")[0] for c in entry["acceptance_contract"]] == [
        f"T-{n:02d}" for n in range(1, 14)
    ]
    completed_ids = {e["id"] for e in authority["completed"]}
    assert entry["id"] not in completed_ids


def test_first_engineering_authorization_is_bounded() -> None:
    program, _, authority = _load()
    # Merged as #961 and reconciled into completed by
    # FG-C1-PG-RUNTIME-INTEGRITY-001; its bounded authorization is preserved.
    entry = next(
        e
        for e in authority["completed"]
        if e["id"] == "FG-C1-PORTAL-RELEASE-BOUNDARY-001"
    )
    assert entry["prs"] == ["#961"]
    assert entry["merged_sha"].startswith("c90ffe0db")
    # Scoped founder acceptance recorded by #993 (FDR-C1-GAP-0002-I1).
    assert entry["independent_acceptance"].startswith("ACCEPTED")
    assert entry["production_acceptance"] == "NOT_VERIFIED"
    assert entry["source_gaps"] == ["C1-GAP-0002"] and entry["milestone"] == "C1-05"
    assert entry["priority"].startswith("P0")
    assert "Effective only on" in entry["authorized_by"]
    assert "This subsystem is NOT standalone." in entry["architecture_declaration"]
    for kept in (
        "draft review policy",
        "tenant and engagement isolation",
        "independent report QA",
        "provenance",
        "governed delivery",
        "customer identity",
    ):
        assert kept in entry["scope"]
    assert "Does NOT authorize portal" in entry["scope"]
    # Only uncompleted directives remain executable through next_sequence:
    # I-3 (FG-C1-PORTAL-GOVERNED-DELIVERY-001), I-4 by #991
    # (FG-C1-CUSTOMER-REMEDIATION-LOOP-001) and I-14 by #993
    # (FG-C1-GOVERNANCE-ASSET-CUSTOMER-PROJECTION-001). I-12 runs as
    # REPAIR-class defect repair; I-1 is completed.
    proposed = {
        d["id"] for d in program["implementation_roadmap"]["proposed_directives"]
    }
    assert proposed & {e["id"] for e in authority["next_sequence"]} == {
        "FG-C1-PORTAL-GOVERNED-DELIVERY-001",
    }
    assert proposed & {e["id"] for e in authority["completed"]} == {
        "FG-C1-PORTAL-RELEASE-BOUNDARY-001",
        "FG-C1-CUSTOMER-REMEDIATION-LOOP-001",
        "FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001",
        "FG-C1-GOVERNANCE-ASSET-CUSTOMER-PROJECTION-001",
    }


def test_portal_governed_delivery_authorization_is_bounded() -> None:
    """FG-C1-PORTAL-GOVERNED-DELIVERY-001: the founder authorized I-3 only,
    effective on merge, for named-membership delivery; it authorizes nothing
    else and does not merge before its predecessors are reconciled."""
    program, register, authority = _load()
    entry = next(
        e
        for e in authority["next_sequence"]
        if e["id"] == "FG-C1-PORTAL-GOVERNED-DELIVERY-001"
    )
    assert entry["work_class"] == "FOUNDER_AUTHORIZED" and entry["status"] == "NEXT"
    assert entry["source_gaps"] == ["C1-GAP-0003"] and entry["milestone"] == "C1-06"
    assert entry["depends_on"] == ["FG-C1-PORTAL-RELEASE-BOUNDARY-001"]
    assert "Effective only on" in entry["authorized_by"]
    assert "Criterion (2) is NOT claimed" in entry["freeze_law_basis"]
    assert "This subsystem is NOT standalone." in entry["architecture_declaration"]
    scope = " ".join(entry["scope"].split())
    for required in (
        "portal_membership",
        "choose_disclosure_snapshot",
        "RELEASED",
        "no second qualification, release or delivery authority",
        "legacy portal_grant transport (stays fail-closed",
        "D-9",
        "Does NOT authorize any other proposed C1 directive",
    ):
        assert required in scope, required
    assert any("#961, #965, #966 and #967" in p for p in entry["merge_preconditions"])
    roadmap = {
        d["ref"]: d for d in program["implementation_roadmap"]["proposed_directives"]
    }
    assert roadmap["I-3"]["status"] == "AUTHORIZED"
    # I-4 is authorized separately (#991); everything else stays proposed.
    assert roadmap["I-4"]["status"] == "AUTHORIZED"
    for ref in ("I-5", "I-6", "I-7", "I-10", "V-1", "V-2"):
        assert roadmap[ref]["status"] == "PROPOSED", ref
    # Merged and reconciled by #991: awaiting independent validation, not accepted.
    gap = next(g for g in register["gaps"] if g["id"] == "C1-GAP-0003")
    assert gap["status"] == "INDEPENDENT_VALIDATION_PENDING"
    assert gap["independent_acceptance_status"] == "NOT_STARTED"
    assert program["readiness_reporting"]["commercial_gate"]["verdict"] == "NO_GO"


def test_production_blockers_are_preserved() -> None:
    """D-4 (2026-12-08) authorizes engineering for the production operations item;
    its gaps stay P0 security blockers, C1-01 stays BLOCKED and Vault Transit stays
    blocked."""
    program, register, authority = _load()
    gaps = {g["id"]: g for g in register["gaps"]}
    for gid, op, status in (
        ("C1-GAP-0013", "FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001", "AUTHORIZED"),
        ("C1-GAP-0014", "FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001", "AUTHORIZED"),
        ("C1-GAP-0015", "FG-C1-PRODUCTION-VAULT-TRANSIT-001", "TRIAGED"),
    ):
        g = gaps[gid]
        assert g["priority"] == "P0" and g["status"] == status
        assert g["dependencies"] == [op]
        assert g["production_acceptance_status"] == "NOT_STARTED"
    assert gaps["C1-GAP-0013"]["security_blocker"] is True
    assert gaps["C1-GAP-0014"]["security_blocker"] is True
    blocked = {e["id"] for e in authority["blocked"]}
    assert {
        "FG-C1-PRODUCTION-VAULT-TRANSIT-001",
        "CUSTOMER-ZERO-TRUST-003",
        "CUSTOMER-ZERO-ACCEPT-001",
    } <= blocked
    assert "FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001" not in blocked
    objective = authority["active_objective"]
    assert objective["immediate_prerequisite"] == "CUSTOMER-ZERO-ACCEPT-001"
    assert len(objective["required_gates"]) == 4
    phases = {p["id"]: p for p in program["phases"]}
    assert phases["C1-01"]["state"] == "BLOCKED"


def test_production_operations_authorization_is_bounded() -> None:
    """FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001 (D-4): engineering and synthetic
    verification only; every production activation needs its own founder
    authorization; incident gaps are registered, none accepted."""
    program, register, authority = _load()
    entry = next(
        e
        for e in authority["next_sequence"]
        if e["id"] == "FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001"
    )
    assert entry["work_class"] == "FOUNDER_AUTHORIZED" and entry["status"] == "NEXT"
    assert entry["founder_decision"] == "D-4" and entry["milestone"] == "C1-01"
    assert "Effective only on" in entry["authorized_by"]
    assert "Criterion (2) is NOT claimed" in entry["freeze_law_basis"]
    scope = " ".join(entry["scope"].split())
    for required in (
        "Engineering, documentation and synthetic verification only",
        "Does NOT authorize any production activation",
        "never merged automatically",
        "Does NOT authorize any other proposed C1 directive or I-4",
    ):
        assert required in scope, required
    # Stage C2.3C TEST-scope amendment (2026-12-23): one disposable c23c-test
    # environment, phased, founder present for every AWS change, bounded spend;
    # no production activation. The whole amendment is pinned by hash so that no
    # sentence can be added, removed or widened without failing this test.
    start = scope.index("Stage C2.3C TEST-scope amendment")
    tail = "Successful C2.3C is not production release authorization."
    end = scope.index(tail) + len(tail)
    # The Engineering account amendment (2026-12-23) follows the C2.3C one and
    # must be the final text of the scope, so nothing can be appended after the
    # pinned spans.
    eng_start = scope.index("Engineering account amendment")
    eng_tail = (
        "The engineering account is never acceptance evidence and never production."
    )
    assert scope[end:eng_start] == " "
    assert scope.endswith(eng_tail)
    # The whole D-4 scope is pinned as well, so no text can be inserted into the
    # earlier amendments to widen these ones either.
    assert (
        hashlib.sha256(scope.encode()).hexdigest()
        == "612586c090d51a91628cbdd6bc20250752ce3220cc0c439628dfb5782092ac43"
    )
    # The C2.3C amendment text is unchanged by the engineering amendment.
    amendment = scope[start:end]
    assert (
        hashlib.sha256(amendment.encode()).hexdigest()
        == "4144577ae1f6fd2551513c50d73664db9bebc371bcbe72da1587dcbca61192db"
    )
    for required in (
        "FG-PRODUCTION-RELEASE-AUTHORITY-001C2.3C/TEST-20261223",
        "edd000ec70a3d2e147412b3b4b7002d9476d2082b9bbcfafece32a0e522670f0",
        "not a founder signature",
        "for this TEST scope only",
        "ONE disposable test environment named c23c-test, never production",
        "any failure stops the phase with no retry unless the founder authorizes one",
        "Every step that changes AWS",
        "including agent test writes in C-4) runs only while the founder is present",
        "MFA on the management login",
        "the founder reviews the plan",
        "no agent runs terraform apply",
        "GOVERNANCE retention of 1 day",
        "no -target",
        "founder-issued temporary credentials only",
        "hashicorp/aws 5.100.0",
        "over a short measured window",
        "publisher signature",
        "writing synthetic records only",
        "with no permanent keys",
        "any teardown needs its own founder authorization",
        "notification budgets of 10 USD per month per account",
        "any budget notification stops C2.3C",
        "NOT authorized by this amendment: COMPLIANCE retention, any production environment",
        "API restoration, Stage C3 to C5",
        "CloudTrail data events and remote state backends",
    ):
        assert required in amendment, required
    # Engineering account amendment (2026-12-23): ONE engineering account where
    # an agent may apply development changes without the founder present; the
    # c23c-test rules are unchanged; never acceptance evidence or production.
    eng = scope[eng_start:]
    assert (
        hashlib.sha256(eng.encode()).hexdigest()
        == "cd650aab78962c1135af79f770c9ac1961151d0e729ec5ae93e00fe796bdb543"
    )
    for required in (
        "FG-C1-ENGINEERING-ACCOUNT-20261223",
        "4de42e1feec0d5359b640181e5e88a00b7589106b52ac72bc86215d73c37d1f7",
        "3960d7f2d6aa5c21fad78e9566e8d1d38fcc05b36df41ef956f246ce21f9c9ed",
        "7902cb31d2064e1680254d92c09f892879f763f42d5e9504854fae9c4deb64b4",
        "5bca38e286f127af97abad87991726a99fbaafac89615ca506d170c00f42ae62",
        "agent transcriptions bound by hash, not founder signatures",
        "an agent-stated basis not in the request",
        "effective only on the founder-approved merge of this amendment",
        "ONE additional member account named engineering",
        "created by the founder in the founder-present C-0 session",
        "in its own organizational unit",
        "Inside the engineering account only, an agent may plan and apply",
        "never acceptance evidence for C-4 or any later stage",
        "changes nothing in the C2.3C rules for the register and anchor accounts",
        "only as reviewed Terraform under the C2.3C phases, with the founder present",
        "a dedicated IAM Identity Center user for the agent, never the founder's user",
        "one permission set on the engineering account only",
        "AdministratorAccess bounded by the guardrails below",
        "each sign-in is approved by the founder",
        "the permission-set session are each at most 4 hours",
        "no IAM users, access keys or other permanent credentials",
        "never holds management account, root or c23c-test credentials",
        "Before the first agent sign-in, the founder completes in the management account",
        "reviewed by a non-implementing reviewer",
        "enabling IAM Identity Center and the service control and resource control policy",
        "deny regions other than us-east-1",
        "IAM user and access key creation",
        "changes to roles managed by IAM Identity Center",
        "changes to the organization CloudTrail trail, to budgets",
        "role assumption into or data access to resources outside the engineering account",
        "a resource control policy that limits role assumption",
        "recording management events only",
        "not writable from the engineering account",
        "S3 account-level Block Public Access enabled in the engineering account",
        "notification budgets held in the management account",
        "10 USD per month filtered to the engineering account",
        "10 USD per month on the management account for the trail log storage",
        "any budget notification stops agent work in the engineering account",
        "the founder then suspends agent access as below (D-E6a, D-E8a)",
        "No production or customer data, production credentials or production secrets",
        "are founder actions only",
        "attaches a deny-all service control policy to the engineering organizational unit",
        "Residual risk: resources an agent creates can keep acting after a session ends",
        "not independent human custody",
        "any agent AWS change outside the engineering account",
        "cross-account access from the engineering account",
        "API restoration, Stage C3 to C5 and any other spending",
    ):
        assert required in eng, required

    lane_a = next(
        lane for lane in authority["execution_lanes"]["lanes"] if lane["id"] == "A"
    )
    assert "c23c-test" in " ".join(lane_a["boundary"].split())
    assert "limited to the engineering account" in " ".join(lane_a["boundary"].split())
    op_note = next(
        o
        for o in program["implementation_roadmap"]["operational_items"]
        if o["id"] == "FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001"
    )["note"]
    assert "Stage C2.3C TEST-scope amendment (2026-12-23)" in op_note
    assert "no production activation" in op_note
    assert "Engineering account amendment (2026-12-23)" in op_note
    assert "never acceptance evidence" in op_note
    # Stage C2.3B closeout amendment (2026-12-10): D8/D9/D10 engineering only;
    # no production migration, deployment, Railway change or provisioning.
    for required in (
        "Stage C2.3B closeout amendment",
        "effective only on the founder-approved merge of this amendment",
        "ONE additive migration",
        "allocated 0219",
        "PR #987 merged 2026-12-11",
        "ONE follow-up bounded draft pull",
        "section 12 corrections",
        "historical migrations unchanged",
        "a dedicated migrator image",
        "not published, not deployed and not activated",
        "Railway configuration",
        "is unchanged",
        "non-mutating Terraform static validation only",
        "NOT authorized by this amendment",
        "executing migration 0219",
        "C2.3C stays NOT authorized",
    ):
        assert required in scope, required
    # Stage C2.3 amendment (2026-12-10): engineering for C2.3A/C2.3B only;
    # C2.3C provisioning and real-service testing stay unauthorized.
    for required in (
        "Stage C2.3 amendment",
        "effective only on the founder-approved merge of this amendment",
        "C2.3A AWS provider adapters",
        "C2.3B integration of the existing release authorities",
        "C2.3C is NOT authorized",
        "Terraform apply",
        "real-service testing",
        "never merged automatically",
    ):
        assert required in scope, required
    incident = {f"C1-GAP-{n:04d}" for n in range(35, 40)}
    assert set(entry["source_gaps"]) == {"C1-GAP-0013", "C1-GAP-0014"} | incident
    gaps = {g["id"]: g for g in register["gaps"]}
    for gid in incident:
        g = gaps[gid]
        assert g["assigned_directive"] == "FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001"
        assert g["founder_decision_ref"] == "D-4"
        assert g["independent_acceptance_status"] == "NOT_STARTED"
        assert g["production_acceptance_status"] == "NOT_STARTED"
    assert gaps["C1-GAP-0035"]["priority"] == "P0"
    assert gaps["C1-GAP-0036"]["priority"] == "P0"
    assert gaps["C1-GAP-0038"]["classification"] == "DEFENSE_IN_DEPTH"
    assert gaps["C1-GAP-0039"]["classification"] == "PERFORMANCE"
    ops = {o["id"]: o for o in program["implementation_roadmap"]["operational_items"]}
    assert ops["FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001"]["status"] == "AUTHORIZED"
    assert ops["FG-C1-PRODUCTION-VAULT-TRANSIT-001"]["status"] == "NOT_AUTHORIZED"
    roadmap = {
        d["ref"]: d for d in program["implementation_roadmap"]["proposed_directives"]
    }
    # I-4 was authorized by #991 (Lane B), not by D-4 or this amendment.
    assert roadmap["I-4"]["status"] == "AUTHORIZED"
    assert program["readiness_reporting"]["commercial_gate"]["verdict"] == "NO_GO"


def _norm(v: Any) -> Any:
    if isinstance(v, str):
        return " ".join(v.split())
    if isinstance(v, list):
        return [_norm(x) for x in v]
    if isinstance(v, dict):
        return {k: _norm(x) for k, x in v.items()}
    return v


def _digest(v: Any) -> str:
    return hashlib.sha256(
        json.dumps(_norm(v), sort_keys=True, ensure_ascii=False).encode()
    ).hexdigest()


_REPIN = (
    "deliberate authority change? re-pin only with a founder-approved amendment"
    " and an independent review"
)


def test_production_operations_authority_structure_is_pinned() -> None:
    """Engineering account amendment (2026-12-23), review hardening: every field
    of the D-4 entry (not only the scope), the execution lanes, the program
    note, every top-level comment line of the authority file, its top-level
    keys and the governance plan reconciliation paragraph are pinned, so no
    sibling key, priority, lane, note, header or plan text can be widened
    without failing. These pins change with every authority amendment; the
    messages say what moved."""
    program, _register, authority = _load()
    entry = next(
        e
        for e in authority["next_sequence"]
        if e["id"] == "FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001"
    )
    assert (
        _digest(entry)
        == "d3e159ef1e71fdabfaba8540f4503a84103ac9aaf6e33ed7079d154c6820b13b"
    ), f"D-4 entry changed; {_REPIN}"
    assert (
        _digest(authority["execution_lanes"])
        == "37240502da4e3101d2508a77cfd443eabed1c41758caced9cbf4e60764060221"
    ), f"execution_lanes changed; {_REPIN}"
    header = [
        line
        for line in (REPO / "customer_one/roadmap_authority.yaml")
        .read_text()
        .splitlines()
        if line.startswith("#")
    ]
    assert (
        _digest("\n".join(header))
        == "150bf7fae545f582e85b66cd27c66aa1b6c2e485df09f626c0a9aa93bd1ef5b6"
    ), f"roadmap_authority.yaml comment lines changed ({len(header)}); {_REPIN}"
    assert sorted(authority) == [
        "active_objective",
        "authority_date",
        "authority_file",
        "blocked",
        "completed",
        "customer_one_gap_register",
        "customer_one_program",
        "deferred",
        "execution_lanes",
        "freeze_law",
        "goal",
        "next_sequence",
        "phase",
        "precedence",
        "schema_version",
        "work_classes",
    ], f"top-level keys changed; {_REPIN}"
    op_note = next(
        o
        for o in program["implementation_roadmap"]["operational_items"]
        if o["id"] == "FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001"
    )["note"]
    assert (
        _digest(op_note)
        == "bb0b214158bcc24160f8fbe8a4d3c98cf83c55ffeddf8a99540e37e81c8e6e0d"
    ), f"program note changed; {_REPIN}"
    plan = (
        REPO / "docs/plans/customer_one_verified_governance_roadmap_20260910.md"
    ).read_text()
    start = plan.index(
        "**Reconciled 2026-12-23 (HEAD 832452c99 — "
        "FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001 Engineering account amendment).**"
    )
    tail = (
        "Production NOT_VERIFIED; Customer One NO_GO. The engineering account is "
        "never acceptance evidence and never production."
    )
    end = plan.index(tail, start) + len(tail)
    assert (
        _digest(plan[start:end])
        == "4c3a28585516e7c1f10d8b5c2fad3f9e3177e099ee94f3a101a48da6022fd84c"
    ), f"plan reconciliation paragraph changed; {_REPIN}"


def test_existing_authority_items_are_preserved() -> None:
    _, _, authority = _load()
    ids = {
        e["id"]
        for s in ("next_sequence", "blocked", "deferred", "completed")
        for e in authority[s]
    }
    for kept in (
        "L14",
        "CUSTOMER-ZERO-TRUST-003",
        "CUSTOMER-ZERO-ACCEPT-001",
        "FG-ASSESSMENT-CONNECTOR-RLS-001",
        "SAML",
    ):
        assert kept in ids
    assert authority["active_objective"]["id"] == "FG_RESULT_TRUTH_GATE"
    assert authority["active_objective"]["operational_acceptance"] == "OPEN"


def test_phases_track_open_security_blockers() -> None:
    program, _, _ = _load()
    phases = {p["id"]: p for p in program["phases"]}
    assert phases["C1-01"]["state"] == "BLOCKED"
    assert any("containment" in b for b in phases["C1-01"]["blockers"])
    assert (
        phases["C1-02"]["depends_on"] == []
    )  # read-only audit never blocked by production
    assert set(phases["C1-09"]["depends_on"]) == {"C1-08", "C1-01"}


# ----------------------------------------------------------- integrity rules


def test_unaudited_register_cannot_hold_findings() -> None:
    program, register, authority = _load()
    register = copy.deepcopy(register)
    register["audit_status"] = "UNAUDITED"
    register["gaps"] = [_gap(1)]
    assert _has(_errs(program, register, authority), "no invented findings")


def test_gap_without_source_evidence_is_refused() -> None:
    assert _has(_errs(*_audited(_gap(1, source_evidence=[]))), "source evidence")


def test_duplicate_gap_ids_are_refused() -> None:
    assert _has(_errs(*_audited(_gap(1), _gap(1))), "duplicate gap id C1-GAP-0001")


def test_unknown_dependency_is_refused() -> None:
    assert _has(
        _errs(*_audited(_gap(1, dependencies=["C1-GAP-9999"]))), "unknown dependency"
    )


def test_dependencies_may_reference_phases_and_authority_items() -> None:
    assert (
        _errs(
            *_audited(
                _gap(1, dependencies=["C1-03", "FG-ASSESSMENT-CONNECTOR-RLS-001"])
            )
        )
        == []
    )


def test_gap_dependency_cycle_is_refused() -> None:
    errs = _errs(
        *_audited(
            _gap(1, dependencies=["C1-GAP-0002"]), _gap(2, dependencies=["C1-GAP-0001"])
        )
    )
    assert _has(errs, "gap dependency cycle")


def test_phase_dependency_cycle_is_refused() -> None:
    program, register, authority = _load()
    program = copy.deepcopy(program)
    next(p for p in program["phases"] if p["id"] == "C1-00")["depends_on"] = ["C1-11"]
    assert _has(_errs(program, register, authority), "phase dependency cycle")


def test_phase_completion_needs_evidence_and_completed_dependencies() -> None:
    program, register, authority = _load()
    program = copy.deepcopy(program)
    p = next(p for p in program["phases"] if p["id"] == "C1-04")
    p["state"] = "COMPLETE"
    p.pop("evidence", None)
    errs = _errs(program, register, authority)
    assert _has(errs, "C1-04 is COMPLETE without evidence") and _has(
        errs, "dependency C1-03 is not complete"
    )


@pytest.mark.parametrize("status", ["MERGED", "INDEPENDENT_VALIDATION_PENDING"])
def test_completion_requires_pr_and_evidence(status: str) -> None:
    errs = _errs(
        *_audited(_gap(1, status=status, assigned_pr="", required_evidence=[]))
    )
    assert _has(errs, "without assigned_pr") and _has(errs, "without required evidence")


def test_merging_never_closes_a_gap() -> None:
    errs = _errs(*_audited(_gap(1, status="ACCEPTED", assigned_pr="#1")))
    assert _has(errs, "requires independent acceptance with evidence")


def test_independent_acceptance_with_evidence_is_accepted() -> None:
    g = _gap(
        1,
        status="ACCEPTED",
        assigned_pr="#1",
        independent_acceptance_status="ACCEPTED",
        independent_acceptance_evidence=["independent run"],
    )
    assert _errs(*_audited(g)) == []


def test_production_acceptance_requires_production_evidence() -> None:
    g = _gap(
        1,
        status="PRODUCTION_ACCEPTED",
        assigned_pr="#1",
        independent_acceptance_status="ACCEPTED",
        independent_acceptance_evidence=["x"],
        production_acceptance_status="ACCEPTED",
        production_evidence=[],
    )
    assert _has(_errs(*_audited(g)), "production-specific evidence")
    g2 = _gap(2, capability_state="PRODUCTION_ACCEPTED")
    assert _has(
        _errs(*_audited(g2)),
        "capability PRODUCTION_ACCEPTED without production acceptance",
    )


def test_commercial_acceptance_only_through_c1_09() -> None:
    g = _gap(
        1,
        status="COMMERCIAL_ACCEPTED",
        assigned_pr="#1",
        independent_acceptance_status="ACCEPTED",
        independent_acceptance_evidence=["x"],
    )
    assert _has(_errs(*_audited(g)), "only through phase C1-09")


def test_security_blocker_cannot_be_waived_by_priority() -> None:
    assert _has(
        _errs(*_audited(_gap(1, security_blocker=True, priority="P2"))), "must be P0"
    )


@pytest.mark.parametrize("priority", ["P0", "P1"])
def test_mandatory_exclusion_requires_founder_decision(priority: str) -> None:
    g = _gap(1, priority=priority, scope_disposition="DEFERRED_WITH_FOUNDER_DECISION")
    errs = _errs(*_audited(g))
    assert _has(errs, "founder_decision_ref")


def test_not_applicable_requires_applicability_rule() -> None:
    g = _gap(
        1,
        priority="P2",
        scope_disposition="JUSTIFIED_NOT_APPLICABLE",
        applicable_scope="",
    )
    assert _has(_errs(*_audited(g)), "applicability rule")


def test_missing_evidence_never_passes_a_control() -> None:
    program, register, authority = _audited()
    register["coverage"]["field_assessment_domains"] = [
        {"id": "D01", "outcome": "EFFECTIVE", "evidence": []},
        {"id": "D02", "outcome": "JUSTIFIED_NOT_APPLICABLE"},
        {"id": "D03", "outcome": "PASS"},
    ]
    errs = _errs(program, register, authority)
    assert _has(errs, "missing evidence never passes")
    assert _has(errs, "exclusion without a documented applicability rule")
    assert _has(errs, "invalid outcome 'PASS'")


def test_capability_levels_require_execution_evidence() -> None:
    program, register, authority = _audited()
    register["capability_matrix"] = [
        {"id": "CAP-1", "maturity": "TESTED", "evidence": []}
    ]
    assert _has(_errs(program, register, authority), "requires execution evidence")


def test_silent_gap_removal_is_refused() -> None:
    program, register, authority = _audited(_gap(1))
    base = copy.deepcopy(register)
    base["gaps"].append(_gap(2))
    assert _has(
        _errs(program, register, authority, base), "C1-GAP-0002 removed silently"
    )
    register["retired_gaps"] = [
        {"id": "C1-GAP-0002", "reason": "merged into C1-GAP-0001"}
    ]
    assert _errs(program, register, authority, base) == []
    register["retired_gaps"] = [{"id": "C1-GAP-0002"}]
    assert _has(_errs(program, register, authority, base), "needs a reason")


def test_commercial_go_requires_resolved_mandatory_requirements() -> None:
    program, register, authority = _audited(_gap(1, priority="P0"))
    program = copy.deepcopy(program)
    program["readiness_reporting"]["commercial_gate"]["verdict"] = "GO"
    errs = _errs(program, register, authority)
    assert _has(errs, "unresolved mandatory gap C1-GAP-0001")
    assert _has(errs, "requires C1-01") and _has(errs, "requires C1-09")
    register["audit_status"] = "UNAUDITED"
    register["gaps"] = []
    assert _has(
        _errs(program, register, authority), "requires a completed master audit"
    )


def test_no_competing_execution_state_and_authority_binding_required() -> None:
    program, register, authority = _load()
    program = copy.deepcopy(program)
    program["current_phase"] = "C1-04"
    assert _has(_errs(program, register, authority), "competing execution state")
    program, register, authority = _load()
    authority = copy.deepcopy(authority)
    authority.pop("customer_one_program")
    for section in ("next_sequence", "completed"):
        authority[section] = [
            e for e in authority[section] if e["id"] != program["audit"]["directive"]
        ]
    errs = _errs(program, register, authority)
    assert _has(errs, "must reference the program") and _has(errs, "master audit")


def test_vocabularies_are_fixed() -> None:
    program, register, authority = _load()
    for key, field in (
        ("maturity_levels", "id"),
        ("priorities", "id"),
        ("lifecycle", "state"),
    ):
        bad = copy.deepcopy(program)
        bad[key] = bad[key][:-1]
        assert _errs(bad, register, authority), key


# -------------------------------------------------------- next-work selection


def test_selection_on_canonical_state_proposes_the_portal_release_boundary() -> None:
    """With FG-C1-PORTAL-RELEASE-BOUNDARY-001 merged (#961) and
    FG-C1-FINDING-DOMAIN-MAPPING-AUTHORITY-001 in review (C1-GAP-0001 and
    C1-GAP-0010 PR_OPEN, #966), selection re-proposes neither."""
    proposals = cp.select_next(*_load())
    assert all(p["kind"] != "AUDIT" for p in proposals)  # executed audit not reselected
    picked = {g for p in proposals for g in p["source_gaps"]}
    assert not picked & {"C1-GAP-0001", "C1-GAP-0010"}  # I-2 PR open
    assert "C1-GAP-0002" not in picked  # implementation PR open
    # production operations wait for founder authorization, not engineering
    assert not picked & {"C1-GAP-0013", "C1-GAP-0014", "C1-GAP-0015"}
    assert "C1-GAP-0023" not in picked  # reconciliation PR open


def test_roadmap_status_must_match_the_authority() -> None:
    program, register, authority = _load()
    bad = copy.deepcopy(program)
    i2 = next(
        d
        for d in bad["implementation_roadmap"]["proposed_directives"]
        if d["ref"] == "I-2"
    )
    i2["status"] = "AUTHORIZED"
    assert _has(_errs(bad, register, authority), "I-2")
    bad = copy.deepcopy(program)
    bad["implementation_roadmap"]["proposed_directives"][0]["status"] = "PROPOSED"
    assert _has(_errs(bad, register, authority), "disagrees with roadmap_authority")
    reg = copy.deepcopy(register)
    next(g for g in reg["gaps"] if g["id"] == "C1-GAP-0001")["status"] = "AUTHORIZED"
    assert _has(_errs(program, reg, authority), "C1-GAP-0001: AUTHORIZED")


def test_roadmap_rejects_cycles_unknown_references_and_unplaced_gaps() -> None:
    program, register, authority = _load()
    bad = copy.deepcopy(program)
    ds = {d["ref"]: d for d in bad["implementation_roadmap"]["proposed_directives"]}
    ds["I-1"]["depends_on"] = ["I-3"]
    assert _has(_errs(bad, register, authority), "directive dependency cycle")
    bad = copy.deepcopy(program)
    rm = bad["implementation_roadmap"]
    rm["proposed_directives"] = [
        d for d in rm["proposed_directives"] if d["ref"] != "I-9"
    ]
    errs = _errs(bad, register, authority)
    assert _has(errs, "gap C1-GAP-0011 is not placed") and _has(
        errs, "unknown directive I-9"
    )
    bad = copy.deepcopy(program)
    bad["implementation_roadmap"]["unscheduled_gaps"].append({"gap": "C1-GAP-0004"})
    assert _has(_errs(bad, register, authority), "left unscheduled")
    bad = copy.deepcopy(program)
    bad["implementation_roadmap"]["operational_items"][0]["id"] = "FG-UNREGISTERED"
    assert _has(_errs(bad, register, authority), "must be registered")


def test_selection_puts_in_flight_emergency_repairs_first() -> None:
    program, register, authority = _audited(
        _gap(1, priority="P0", security_blocker=True)
    )
    program = copy.deepcopy(program)
    program["selection"]["active_emergency_repairs"] = [
        {"id": "FG-TEST-REPAIR", "pr": "#1"}
    ]
    kinds = [p["kind"] for p in cp.select_next(program, register, authority)]
    assert kinds == ["EMERGENCY_REPAIR", "GAP"]  # canonical audit is completed
    # Ordering while an audit is still open (pre-completion state).
    authority = copy.deepcopy(authority)
    audit = next(
        e for e in authority["completed"] if e["id"] == program["audit"]["directive"]
    )
    authority["completed"].remove(audit)
    authority["next_sequence"].append(audit)
    kinds = [p["kind"] for p in cp.select_next(program, register, authority)]
    assert kinds == ["EMERGENCY_REPAIR", "AUDIT", "GAP"]
    authority = copy.deepcopy(authority)
    authority["completed"].append({"id": "FG-TEST-REPAIR", "prs": ["#1"]})
    assert cp.select_next(program, register, authority)[0]["kind"] == "AUDIT"


def test_selection_is_deterministic_and_ordered_by_policy() -> None:
    gaps = [
        _gap(5, priority="P2", estimated_effort="XS"),
        _gap(4, priority="P1", commercial_blocker=False),
        _gap(3, priority="P1", estimated_effort="L"),
        _gap(2, priority="P1", estimated_effort="S"),
        _gap(1, priority="P0", security_blocker=True, security_impact="CRITICAL"),
    ]
    program, register, authority = _audited(*gaps)
    picks = [
        p["source_gaps"][0]
        for p in cp.select_next(program, register, authority)
        if p["kind"] == "GAP"
    ]
    assert picks == [
        "C1-GAP-0001",
        "C1-GAP-0002",
        "C1-GAP-0003",
        "C1-GAP-0004",
        "C1-GAP-0005",
    ]
    assert picks == [
        p["source_gaps"][0]
        for p in cp.select_next(program, register, authority)
        if p["kind"] == "GAP"
    ]


def test_selection_never_picks_blocked_or_completed_work() -> None:
    gaps = [
        _gap(1, dependencies=["C1-GAP-0002"]),  # blocked: dependency not accepted
        _gap(2, status="MERGED", assigned_pr="#1"),  # completed implementation
        _gap(3, dependencies=["C1-01"]),  # blocked on production containment
        _gap(4, scope_disposition="JUSTIFIED_NOT_APPLICABLE", priority="P2"),
        _gap(5),
    ]
    program, register, authority = _audited(*gaps)
    picks = [
        p["source_gaps"][0]
        for p in cp.select_next(program, register, authority)
        if p["kind"] == "GAP"
    ]
    assert picks == ["C1-GAP-0005"]
    proposal = next(
        p for p in cp.select_next(program, register, authority) if p["kind"] == "GAP"
    )
    assert proposal["milestone"] == "C1-04" and proposal["id"] == "FG-TEST-0005"


def test_selection_drops_the_audit_once_completed() -> None:
    program, register, authority = _load()
    assert all(
        p["kind"] != "AUDIT" for p in cp.select_next(program, register, authority)
    )
    # Before completion (audit still in next_sequence) it was proposed first.
    authority = copy.deepcopy(authority)
    audit = next(
        e for e in authority["completed"] if e["id"] == program["audit"]["directive"]
    )
    authority["completed"].remove(audit)
    authority["next_sequence"].append(audit)
    assert cp.select_next(program, register, authority)[0]["kind"] == "AUDIT"


# -------------------------------------------------------------------- CLI


def test_cli_validates_and_proposes_without_side_effects(tmp_path: Path) -> None:
    run = lambda *a: subprocess.run(  # noqa: E731
        [sys.executable, "tools/ci/check_customer_one_program.py", *a],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=60,
    )
    before = subprocess.run(
        ["git", "status", "--porcelain"], cwd=REPO, capture_output=True, text=True
    ).stdout
    ok = run()
    assert ok.returncode == 0 and "customer-one program: OK" in ok.stdout
    nxt = run("--next")
    assert nxt.returncode == 0 and "founder approval required" in nxt.stdout
    after = subprocess.run(
        ["git", "status", "--porcelain"], cwd=REPO, capture_output=True, text=True
    ).stdout
    assert before == after


def test_cli_fails_closed_on_violation(tmp_path: Path) -> None:
    for rel in (
        "customer_one/customer_one_program.yaml",
        "customer_one/roadmap_authority.yaml",
    ):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text((REPO / rel).read_text())
    reg = json.loads((REPO / "customer_one/customer_one_gap_register.json").read_text())
    reg["audit_status"] = "UNAUDITED"
    reg["gaps"] = [_gap(1)]  # findings in an UNAUDITED register
    (tmp_path / "customer_one/customer_one_gap_register.json").write_text(
        json.dumps(reg)
    )
    assert cp.main(["--repo", str(tmp_path)]) == 1
    (tmp_path / "customer_one/customer_one_program.yaml").write_text(
        "- not a mapping\n"
    )
    assert cp.main(["--repo", str(tmp_path)]) == 1


def test_program_yaml_is_plain_yaml() -> None:
    assert isinstance(
        yaml.safe_load((REPO / "customer_one/customer_one_program.yaml").read_text()),
        dict,
    )


def test_i4_merge_is_recorded_without_claiming_acceptance() -> None:
    """FG-C1-POST-I4-MERGE-RECONCILIATION-001: #992 is recorded as merged, its
    engineering acceptance stays NOT MET, the below-threshold merge is a recorded
    (not ratified) deviation, and nothing is accepted or activated."""
    program, register, authority = _load()
    gap = next(g for g in register["gaps"] if g["id"] == "C1-GAP-0005")
    gap = gap["authorization_snapshot_994"]
    assert gap["status"] == "INDEPENDENT_VALIDATION_PENDING"
    assert gap["assigned_pr"] == "#992"
    assert gap["merged_sha"].startswith("35aba28ef")
    assert gap["independent_acceptance_status"] == "NOT_STARTED"
    assert gap["production_acceptance_status"] == "NOT_STARTED"
    entry = next(
        e
        for e in authority["completed"]
        if e["id"] == "FG-C1-CUSTOMER-REMEDIATION-LOOP-001"
    )
    assert entry["merge_record"]["merged_sha"].startswith("35aba28ef")
    assert entry["engineering_acceptance"].startswith("NOT MET")
    kinds = {d["kind"] for d in entry["governance_deviations"]}
    assert kinds == {
        "BELOW_THRESHOLD_MERGE",
        "MERGE_PRECONDITION_EVIDENCE",
        "AUTOMATED_FRONTEND_PRODUCTION_BUILD",
    }
    assert all(
        "not ratified" in " ".join(d["record"].split())
        or "Not an authorized" in d["record"]
        or "was not met" in d["record"]
        for d in entry["governance_deviations"]
    )
    assert "RF-002" in entry["separate_matters"] and "A33" in entry["separate_matters"]
    assert len(entry["production_activation_prerequisites"]) == 3
    assert program["readiness_reporting"]["commercial_gate"]["verdict"] == "NO_GO"


def test_i4_closeout_authorization_is_bounded_and_not_implemented() -> None:
    """FDR-C1-POST-I4-RECON D-6/D-7: I-4.1 is authorized for local synthetic work only,
    with exactly migration 0221 and FORCE RLS on fa_artifacts only. The retained
    snapshot is historical; current completion is asserted separately."""
    program, register, authority = _load()
    entry = next(
        e
        for e in authority["completed"]
        if e["id"] == "FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001"
    )
    assert entry["work_class"] == "FOUNDER_AUTHORIZED" and entry["status"] == "NEXT"
    assert entry["execution_lane"] == "B"
    assert entry["depends_on"] == ["FG-C1-CUSTOMER-REMEDIATION-LOOP-001"]
    assert entry["source_gaps"] == ["C1-GAP-0005"]
    assert "Effective only on" in entry["authorized_by"]
    assert "Authorization is not implementation" in " ".join(
        entry["authorized_by"].split()
    )
    scope = " ".join(entry["scope"].split())
    for required in (
        "LOCAL SYNTHETIC IMPLEMENTATION ONLY",
        "existing canonical artifact authority",
        "allocated 0221",
        "FORCE ROW LEVEL SECURITY to fa_artifacts only",
        "not a database-wide RLS campaign",
        "reusable by V-2, which it does not complete",
        "never pass through the operator evidence-upload route",
        "durable production artifact storage",
        "I-14",
    ):
        assert required in scope, required
    checklist = entry["completion_checklist"]
    assert len(checklist) == 16
    assert checklist[0] == "Canonical I-4.1 authorization effective"
    assert checklist[-2:] == [
        "Independent acceptance completed",
        "Founder-approved merge and reconciliation",
    ]
    assert entry["checklist_status"].startswith("NONE MET")
    assert any("9.700" in p for p in entry["merge_preconditions"])
    lanes = {lane["id"]: lane for lane in authority["execution_lanes"]["lanes"]}
    assert "FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001" in lanes["B"]["items"]
    roadmap = {
        d["ref"]: d for d in program["implementation_roadmap"]["proposed_directives"]
    }
    assert roadmap["I-4.1"]["status"] == "AUTHORIZED"
    assert roadmap["I-4.1"]["depends_on"] == ["I-4"]
    gap = next(g for g in register["gaps"] if g["id"] == "C1-GAP-0005")
    gap = gap["authorization_snapshot_994"]
    assert gap["status"] == "INDEPENDENT_VALIDATION_PENDING"
    assert gap["independent_acceptance_status"] == "NOT_STARTED"


def test_open_blockers_are_recorded_not_closed() -> None:
    _, _, authority = _load()
    entry = next(
        e
        for e in authority["completed"]
        if e["id"] == "FG-C1-CUSTOMER-REMEDIATION-LOOP-001"
    )
    text = " ".join(entry["open_blockers_and_verification_limitations"])
    for required in (
        "9.640",
        "9.655",
        "Production frontend promotion",
        "Durable artifact storage",
        "full-suite status NOT_VERIFIED",
        "Railway development migration 0220 state unknown",
        "commercial acceptance outstanding",
    ):
        assert required in text, required


def test_parallel_closeout_keeps_postmerge_acceptance_and_original_deviations() -> None:
    """Acceptance evidence must follow the already merged source, never rewrite it."""
    from datetime import datetime
    from decimal import Decimal

    program, register, authority = _load()
    completed = {entry["id"]: entry for entry in authority["completed"]}
    entry = completed["FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001"]
    merge = entry["merge_record"]
    acceptance = entry["engineering_acceptance_current"]
    review = acceptance["independent_review"]
    assert merge["source_tree"] == review["source_tree"]
    assert merge["candidate_tree_equals_merge_tree"] is True
    assert datetime.fromisoformat(
        review["reviewed_at"].replace("Z", "+00:00")
    ) > datetime.fromisoformat(merge["merged_at"].replace("Z", "+00:00"))
    assert Decimal(acceptance["weighted_score"]) == Decimal("9.700")
    assert acceptance["all_dimension_floors"] == "MET"
    assert acceptance["technical_veto"] == "NONE_IDENTIFIED_IN_SCOPE"
    deviation = entry["governance_deviations"][0]
    assert deviation["kind"] == "MERGE_BEFORE_INDEPENDENT_ACCEPTANCE"
    assert deviation["status"] == "RECORDED_NOT_RATIFIED"
    gap = next(g for g in register["gaps"] if g["id"] == "C1-GAP-0005")
    assert gap["status"] == "ACCEPTED"
    assert gap["independent_acceptance_status"] == "ACCEPTED"
    assert gap["independent_acceptance_evidence"]
    assert gap["verification_scope"] == "LOCAL_SYNTHETIC_ENGINEERING_ONLY"
    assert gap["production_acceptance_status"] == "NOT_STARTED"
    assert not gap["production_evidence"]
    assert (
        gap["authorization_snapshot_994"]["independent_acceptance_status"]
        == "NOT_STARTED"
    )
    original = completed["FG-C1-CUSTOMER-REMEDIATION-LOOP-001"]
    assert original["engineering_acceptance"].startswith("NOT MET")
    assert "9.640" in original["engineering_acceptance"]
    assert len(original["governance_deviations"]) == 3
    assert (
        completed["FG-C1-GOVERNANCE-ASSET-CUSTOMER-PROJECTION-001"][
            "rf001_production_remediation"
        ]
        == "NOT_VERIFIED"
    )
    assert program["readiness_reporting"]["commercial_gate"]["verdict"] == "NO_GO"


def test_c23b_new_scope_preserves_f1_and_synthetic_ci_boundary() -> None:
    """The consumed #989 authorization cannot silently authorize a new refactor."""
    from tools.ci import check_customer_one_roadmap as roadmap

    program, register, authority = _load()
    item = "FG-C1-C23B-ENGINEERING-ACCEPTANCE-CORRECTION-001"
    # FG-C1-C23B-FINAL-ACCEPTANCE-RECONCILIATION-001: the consumed authorization is
    # preserved verbatim in completed and no longer executable from next_sequence.
    assert not [e for e in authority["next_sequence"] if e["id"] == item]
    entries = [e for e in authority["completed"] if e["id"] == item]
    assert len(entries) == 1
    entry = entries[0]
    assert entry["work_class"] == "FOUNDER_AUTHORIZED"
    assert entry["status"] == "NEXT"
    assert set(entry["source_gaps"]) == {"C1-GAP-0013", "C1-GAP-0014"}
    assert "NEW SCOPE, not REPAIR" in " ".join(entry["freeze_law_basis"].split())
    assert "9.655 < 9.700" in entry["blocker_closed"]
    assert (
        "No open security/correctness defect or score uplift" in entry["blocker_closed"]
    )
    assert "explicit founder-approved merge" in entry["authorized_by"]
    assert "not effective implementation authority" in entry["authorized_by"]
    preconditions = " ".join(entry["implementation_preconditions"])
    for condition in (
        "F1",
        "merged-main",
        "checker ALLOW",
        "no implementation before F1",
    ):
        assert condition in preconditions
    scope = " ".join(entry["scope"].split())
    for restriction in (
        "consumed by #989",
        "proven migrator-only",
        "attestation/retention",
        "Provider construction already lives in release_continuity",
        "No ORM redesign",
        "checkpointing",
        "new or historical migration",
        "deployment configuration change",
        "automatic merge",
    ):
        assert restriction in scope
    ci = " ".join(entry["synthetic_ci_exception"].split())
    for boundary in (
        "existing required C23B approved-PR CI",
        "positively verified",
        "disposable isolated synthetic PostgreSQL 16 and 18",
        "test credentials and existing infrastructure",
        "No local migration",
        "NOT operational or E1 authority",
        "explicit founder F2/F3",
    ):
        assert boundary in ci
    assert "BEFORE founder merge" in " ".join(
        entry["implementation_merge_preconditions"]
    )
    assert "unchanged eight weights and floors" in " ".join(
        entry["implementation_merge_preconditions"]
    )
    assert "every floor met, no veto" in " ".join(
        entry["implementation_merge_preconditions"]
    )
    # Completed work is never re-executable: the checker fails closed, and it
    # would also fail closed if the entry were removed entirely.
    assert not roadmap._check_item(authority, item)
    prior = copy.deepcopy(authority)
    prior["completed"] = [e for e in prior["completed"] if e["id"] != item]
    assert not roadmap._check_item(prior, item)
    mirrors = program["implementation_roadmap"]["operational_items"]
    assert not [m for m in mirrors if m["id"] == item]
    assert program["readiness_reporting"]["commercial_gate"]["verdict"] == "NO_GO"
    gaps = {g["id"]: g for g in register["gaps"]}
    for gid in entry["source_gaps"]:
        assert gaps[gid]["status"] == "AUTHORIZED"
        assert gaps[gid]["production_acceptance_status"] == "NOT_STARTED"


def test_c23b_postmerge_acceptance_is_recorded_not_backdated() -> None:
    """FG-C1-C23B-POSTMERGE-ASSURANCE-REPAIR-001 (founder decision F1): #1002's
    independent 9.720 is postmerge engineering acceptance; the premerge review
    precondition was not met and stays a recorded, unratified deviation; the
    HOLD that #1003 recorded is preserved in closure_history."""
    _, _, authority = _load()
    entry = next(
        e
        for e in authority["completed"]
        if e["id"] == "FG-C1-C23B-ENGINEERING-ACCEPTANCE-CORRECTION-001"
    )
    merge = entry["merge_record"]
    assert merge["prs"] == ["#1002"]
    assert merge["merged_sha"].startswith("798aff955")
    review = entry["independent_review"]
    assert review["disposition"] == "POSTMERGE_ENGINEERING_ACCEPTANCE"
    assert review["score"].startswith("9.720")
    # the review never precedes the merge (ISO-8601 UTC strings compare in order)
    assert review["started_at"] >= merge["merged_at"]
    assert review["completed_at"] > merge["merged_at"]
    note = " ".join(review["note"].split())
    for required in (
        "not backdated",
        "does not satisfy the premerge",
        "not production",
    ):
        assert required in note, required
    (deviation,) = entry["governance_deviations"]
    assert deviation["kind"] == "PREMERGE_INDEPENDENT_REVIEW_NOT_MET"
    assert "not ratified" in " ".join(deviation["record"].split())
    findings = " ".join(entry["postmerge_findings"])
    assert "admin_gateway/Dockerfile" in findings and "NOT authorized" in findings
    # the HOLD recorded by #1003 is preserved as history, not overwritten
    assert entry["closure_history"][0].startswith("HOLD")
    assert "9.655 FAIL" in entry["closure_history"][0]
    assert "9.655 FAIL" in entry["closure"]
    assert any(
        "BEFORE founder merge" in p for p in entry["implementation_merge_preconditions"]
    )


def test_c23b_final_reconciliation_separates_acceptance_from_governance() -> None:
    """FG-C1-C23B-FINAL-ACCEPTANCE-RECONCILIATION-001: technical engineering
    acceptance is reconciled from two separately scored candidates, without
    ratifying any deviation, backdating any approval, or claiming production."""
    program, register, authority = _load()
    entry = next(
        e
        for e in authority["completed"]
        if e["id"] == "FG-C1-C23B-ENGINEERING-ACCEPTANCE-CORRECTION-001"
    )
    assert entry["prs"] == ["#1002", "#1003"]
    assert entry["implementation_status"] == "COMPLETE"
    assert entry["historical_deviation_disposition"] == "PRESERVED_NOT_RATIFIED"
    current = entry["engineering_acceptance_current"]
    assert current["disposition"] == "ENGINEERING_ACCEPTED_SYNTHETIC_SCOPE"
    assert "never combined" in " ".join(current["candidates"].split())
    assert current["historical_c23b_score"].startswith("9.655 FAIL")
    separation = " ".join(current["separation"].split())
    for required in ("not historical governance", "not production", "NO_GO"):
        assert required in separation, required
    # the two candidates keep their own scores and their own chronology
    assert entry["independent_review"]["score"].startswith("9.720")
    repair = entry["repair_followup_record"]
    assert repair["work_class"] == "REPAIR"
    assert repair["validated_candidate"].startswith("eb3f75c56")
    assert repair["source_tree"].startswith("58ea759c")
    assert repair["merged_sha"].startswith("0ea84728e")
    assert repair["candidate_tree_equals_merge_tree"] is True
    review = repair["independent_review"]
    assert review["score"].startswith("9.7375")
    assert review["disposition"] == "PREMERGE_ENGINEERING_ACCEPTANCE"
    assert review["completed_at"] < repair["merged_at"]
    timing = repair["synthetic_ci_authorization"]
    assert timing["kind"] == "AUTHORIZATION_TIMING_DEFICIENCY"
    assert timing["status"] == "RECORDED_NOT_RATIFIED"
    record = " ".join(timing["record"].split())
    for required in (
        "received after the replay had completed",
        "not backdated",
        "safety evidence, not procedural authorization",
    ):
        assert required in record, required
    assert "not retroactively" in " ".join(repair["main_push_ci_replay"].split())
    advance = entry["reconciliation_ci_authorization"]
    assert "before any push" in advance["received_at"]
    assert "Does not retroactively approve" in " ".join(advance["boundary"].split())
    assert entry["closure"].startswith("ENGINEERING_RECONCILED")
    for required in ("NOT_VERIFIED", "C2.3C NOT AUTHORIZED", "NO_GO"):
        assert required in entry["closure"], required
    # production recovery stays executable and separate; gaps stay open
    assert "FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001" in {
        e["id"] for e in authority["next_sequence"]
    }
    gaps = {g["id"]: g for g in register["gaps"]}
    for gid in ("C1-GAP-0013", "C1-GAP-0014"):
        assert gaps[gid]["production_acceptance_status"] == "NOT_STARTED"
    assert program["readiness_reporting"]["commercial_gate"]["verdict"] == "NO_GO"


def test_single_founder_control_is_bounded_and_never_claims_independence() -> None:
    """FDR-C1-SINGLE-FOUNDER-CONTROL-001 (D-G1, D-G4) amends the D-4 entry for E1
    synthetic qualification only: technical compensating controls are never
    recorded as independent human custody or review, residual risks stay on
    C1-GAP-0036 whose acceptance criteria are unchanged, and the migration
    exception authorizes no backup, restore or production migration."""
    program, register, authority = _load()
    entry = next(
        e
        for e in authority["next_sequence"]
        if e["id"] == "FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001"
    )
    assert entry["founder_decision"] == "D-4"
    sf = entry["single_founder_control"]
    assert sf["founder_decision"].startswith("FDR-C1-SINGLE-FOUNDER-CONTROL-001")
    assert "founder-approved merge" in sf["effective"]
    assert sf["scope"] == "E1 SYNTHETIC recovery qualification only"
    assert "not independent human" in " ".join(sf["fact"].split())
    assert len(sf["compensating_controls"]) == 10
    not_claimed = " ".join(sf["not_claimed"].split())
    for required in (
        "never recorded as, independent human custody, independent human review",
        "Technical separation is not human independence",
        "acceptance criteria are unchanged",
        "No production recovery acceptance",
        "obligation is waived",
    ):
        assert required in not_claimed, required
    assert [r["id"] for r in sf["residual_risks"]] == [
        "SF-R1",
        "SF-R2",
        "SF-R3",
        "SF-R4",
    ]
    assert sf["residual_risk_gap"] == "C1-GAP-0036"
    triggers = " ".join(sf["re_evaluation_triggers"])
    for trigger in ("DPA", "regulator", "SOC 2", "ISO", "insurer", "OFFER B"):
        assert trigger in triggers, trigger
    assert "before any production extraction" in " ".join(
        sf["custody_assurance_decision"].split()
    )
    exception = " ".join(entry["e1_synthetic_source_migration_exception"].split())
    for required in (
        "E1 SYNTHETIC only",
        "existing canonical migrations, unchanged",
        "ONE positively verified empty",
        "nonproduction PostgreSQL",
        "synthetic data, test credentials",
        "approved F2 ceilings",
        "controlled teardown",
        "No execution before this amendment is effective",
        "target is positively verified",
        "does NOT authorize backup transfer, decryption, restore, production migration or restored-copy rehearsal",
        "F3-STATE-PROOF and F3-EXECUTION remain separate",
    ):
        assert required in exception, required
    # E1 source instance-count deviation (2026-12-23): recorded, not ratified;
    # the exception text itself is unchanged. Record and verification texts are
    # pinned by hash and every evidence entry is pinned to its exact seal digest.
    (deviation,) = entry["governance_deviations"]
    assert deviation["id"] == "FG-C1-E1-SOURCE-INSTANCE-DEVIATION-001"
    assert deviation["kind"] == "EXCEPTION_INSTANCE_COUNT"
    assert deviation["status"] == "RECORDED_NOT_RATIFIED"
    record = " ".join(deviation["record"].split())
    assert (
        hashlib.sha256(record.encode()).hexdigest()
        == "2f3b4918c9601128a0d8aab52c1ed063cb0764689cd308b1a030eb69700a0daf"
    )
    for required in (
        "Three source instances were created",
        "no founder choice is recorded in the files",
        "as quoted by the agent in a sealed state proof",
        "never received QUALIFIED status",
        "41.31 seconds",
        "WITHOUT a further founder instruction",
        "that unrequested recreation is part of this deviation",
        "no contemporaneous sealed record of that report exists",
        "the agent ran a restore rehearsal without founder authorization",
        "second deviation by the agent",
        "no compliance is claimed",
        "not ratified",
        "any further E1 source instance or rehearsal needs an amended exception",
    ):
        assert required in record, required
    verification = " ".join(deviation["verification"].split())
    assert (
        hashlib.sha256(verification.encode()).hexdigest()
        == "6bd1618ad87354aac8285eb3f1abed8e3caf37431370936e76688549b96e20cb"
    )
    assert "were created on 2026-12-23 over files that already existed" in verification
    assert "they are not founder signatures" in verification
    assert [
        (item["name"], item["seal_file"], item["sha256"])
        for item in deviation["evidence"]
    ] == [
        (
            "run1_state_proof",
            "F3_STATE_PROOF_REQUAL_20261222T213827Z.sha256",
            "f595482fe8d581d63971cf6e5323b7234daf40db2c08840d456a54cc5f4876aa",
        ),
        (
            "run1_execution_receipt",
            "F3_EXECUTION_AUTHORIZATION_20261222T2.receipt.sha256",
            "4c87c1c0025987c2fb810d4fb4f34cbf670a615a3cb5253bda4d05a93e2b0d0b",
        ),
        (
            "run1_outcome",
            "E1_RUN_OUTCOME_e1-20261222T221424Z.md.sha256",
            "0a5518afcf8831397726d322fdb395a8de00486aef217235566cdf51e845dc31",
        ),
        (
            "instance1_requalification_proof",
            "F3_STATE_PROOF_REQUAL_20261222T031040Z.sha256",
            "cef2a8f6dc65d0c016b87795a09bf2b72ef68fd79a579159f737c29d00981cd8",
        ),
        (
            "instance1_history",
            "E1_INSTANCE1_HISTORY_20261223.sha256",
            "983be557b2a47298ef3300077b2d82cd644006a77a42385f18556982506f9fc7",
        ),
        (
            "instance2_superseded",
            "E1_INSTANCE2_SUPERSEDED_20261223.sha256",
            "3b945b3205b728314232019b2dedf61e92ab65b3026746bfd9974f0517b44c5c",
        ),
        (
            "run2_v2_state_proof",
            "F3_STATE_PROOF_REQUAL_RUN2_20261223T003219Z.sha256",
            "c6c52247452a53a6950f5c14bb781793a4ebf05fa11b9b8dc68c3997a8c3a365",
        ),
        (
            "run2_state_proof",
            "F3_STATE_PROOF_REQUAL_RUN2_V3_20261223T135403Z.sha256",
            "13b113c6d0e40db963824b25d3ffea07acea532ae64cf9cec7333804d7d24c16",
        ),
        (
            "run2_execution_receipt",
            "F3_EXECUTION_AUTHORIZATION_RUN2_20261223.receipt.sha256",
            "f3d133d80eeca924720039f1e76bd9e70460b8a40fc28b392c2fce4c53e48a91",
        ),
        (
            "run2_outcome",
            "E1_RUN_OUTCOME_e1-20261223T140529Z.sha256",
            "6a322ba0172c2f0196baa430355d3df65c1d61e0ae41ff98ead64d9d59135a05",
        ),
    ]
    # the older C23B CI-only boundary is untouched
    c23b = next(
        e
        for e in authority["completed"]
        if e["id"] == "FG-C1-C23B-ENGINEERING-ACCEPTANCE-CORRECTION-001"
    )
    assert "NOT operational or E1 authority" in " ".join(
        c23b["synthetic_ci_exception"].split()
    )
    gap = next(g for g in register["gaps"] if g["id"] == "C1-GAP-0036")
    assert gap["acceptance_criteria"] == [
        "Independent encrypted logical backup at a consistent snapshot exists outside Railway with independently held recovery keys",
        "Isolated restore drill at the current schema passes with same-snapshot completeness proof and measured RTO",
        "Native backup retention and capacity verified",
    ]
    assert gap["status"] == "AUTHORIZED"
    assert gap["independent_acceptance_status"] == "NOT_STARTED"
    assert gap["production_acceptance_status"] == "NOT_STARTED"
    limitations = " ".join(gap["remaining_limitations"])
    for required in ("SF-R1", "SF-R2", "SF-R3", "SF-R4", "are NOT provided"):
        assert required in limitations, required
    decisions = {
        d["id"]: d for d in program["implementation_roadmap"]["founder_decisions"]
    }
    assert decisions["FDR-C1-SINGLE-FOUNDER-CONTROL-001"]["status"].startswith(
        "DECIDED"
    )
    assert program["readiness_reporting"]["commercial_gate"]["verdict"] == "NO_GO"


def test_d2_retains_accept_001_for_every_offer_and_d1_stays_open() -> None:
    """Founder decision D-2: CUSTOMER-ZERO-ACCEPT-001 stays mandatory for every
    offer (R-1 option a). Nothing is unblocked and D-1 is not recorded."""
    from tools.ci import check_customer_one_roadmap as roadmap

    program, _, authority = _load()
    decisions = {
        d["id"]: d for d in program["implementation_roadmap"]["founder_decisions"]
    }
    d2 = decisions["D-2"]["status"]
    assert d2.startswith("DECIDED") and "no OFFER A exemption" in d2
    assert decisions["D-1"]["status"] == "OPEN"
    r1 = next(r for r in program["planning_reconciliation"] if r["id"] == "R-1")
    assert r1["status"].startswith("DECIDED") and "option (a)" in r1["status"]
    assert (
        authority["active_objective"]["immediate_prerequisite"]
        == "CUSTOMER-ZERO-ACCEPT-001"
    )
    assert "CUSTOMER-ZERO-ACCEPT-001" in {e["id"] for e in authority["blocked"]}
    assert not roadmap._check_item(authority, "CUSTOMER-ZERO-ACCEPT-001")


def test_outcome_gaps_registered_without_authorizing_implementation() -> None:
    """FDR-C1-OUTCOME-GAPS-001: three outcome gaps are registered only. They
    authorize no directive, are not sequenced, are manual-process capable and
    do not make full automation a launch prerequisite."""
    program, register, _ = _load()
    gaps = {g["id"]: g for g in register["gaps"]}
    expected = {"C1-GAP-0040": "P1", "C1-GAP-0041": "P1", "C1-GAP-0042": "P0"}
    for gid, prio in expected.items():
        g = gaps[gid]
        assert g["priority"] == prio
        assert g["status"] == "TRIAGED"
        assert g["assigned_directive"] is None and g["assigned_pr"] is None
        assert g["founder_decision_ref"] == "FDR-C1-OUTCOME-GAPS-001"
        assert g["commercial_blocker"] is True and g["security_blocker"] is False
        assert "MANUAL" in g["activation_requirement"].upper()
        assert (
            g["acceptance_criteria"] and g["customer_value"] and g["commercial_impact"]
        )
    assert "Automation deferred" in gaps["C1-GAP-0040"]["recommended_disposition"]
    assert "C1-GAP-0005" in gaps["C1-GAP-0041"]["dependencies"]
    assert "none invented" in " ".join(gaps["C1-GAP-0042"]["acceptance_criteria"])
    roadmap = program["implementation_roadmap"]
    unscheduled = {u["gap"] for u in roadmap["unscheduled_gaps"]}
    assert set(expected) <= unscheduled
    for d in roadmap["proposed_directives"]:
        assert not set(expected) & set(d.get("source_gaps", []))
    fdr = [
        d for d in roadmap["founder_decisions"] if d["id"] == "FDR-C1-OUTCOME-GAPS-001"
    ]
    assert len(fdr) == 1 and "authorizes no implementation" in fdr[0]["status"]
    gate = program["readiness_reporting"]["commercial_gate"]["verdict"]
    assert gate == "NO_GO"
