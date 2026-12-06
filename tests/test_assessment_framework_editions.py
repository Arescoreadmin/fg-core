"""Framework edition and profile compatibility — I-2 addendum.

FG-C1-FINDING-DOMAIN-MAPPING-AUTHORITY-001.

This subsystem is NOT standalone. It is a tenant-scoped component of the Field
Assessment Engagement Substrate.

Every edition below whose id ends in ``-SYNTHETIC`` is a test fixture. None is a
NIST publication, and none describes future NIST content: they exist only to
prove that the mechanism handles a later version, a retirement and an approved
profile without rewriting earlier results.
"""

from __future__ import annotations

import dataclasses
from typing import Any

from services.field_assessment import assessment_intelligence as ai
from services.governance.report import framework_mappings as fm

T, E = "tenant-a", "eng-1"
RMF_1_REAL = next(e for e in fm.FRAMEWORK_EDITIONS if e.edition_id == "NIST-AI-RMF@1.0")
# The real edition has no semantic relationship rule (H-02). The mechanism is
# exercised with a SYNTHETIC rule on a test copy; it is not reviewed NIST content.
RMF_1 = dataclasses.replace(
    RMF_1_REAL,
    relationship_rules=(
        ("SRC-AI-TOOL-001", "GOVERN 1.2", "SYNTHETIC test basis"),
        ("SRC-AI-TOOL-001", "GOVERN 9.9", "SYNTHETIC test basis"),
    ),
)
GAI = next(e for e in fm.FRAMEWORK_EDITIONS if e.framework == "NIST-AI-600-1")
BASE = tuple(RMF_1 if e is RMF_1_REAL else e for e in fm.FRAMEWORK_EDITIONS)

RMF_NEXT = dataclasses.replace(
    RMF_1,
    edition_id="NIST-AI-RMF@9.9-SYNTHETIC",
    version="9.9-SYNTHETIC",
    publication_id="SYNTHETIC TEST EDITION — not a NIST publication",
    publication_date=None,
    source_uri="urn:fg:test:synthetic",
    source_digest=None,
    publication_status="FINAL",
    predecessor="NIST-AI-RMF@1.0",
    control_taxonomy_version="synthetic",
    activation_status="DRAFT",
    # Synthetic changes: GOVERN 1.2 retired, GOVERN 9.9 added.
    controls=(RMF_1.controls - {"GOVERN 1.2"}) | {"GOVERN 9.9"},
)


def _with(*editions: fm.FrameworkEdition) -> tuple[fm.FrameworkEdition, ...]:
    ids = {e.edition_id for e in editions}
    return tuple(e for e in BASE if e.edition_id not in ids) + editions


def _finding(fid: str = "f1") -> dict[str, Any]:
    return {
        "finding_id": fid,
        "finding_type": "ai_tool_discovery.shadow_ai",
        "title": "shadow AI",
        "severity": "high",
        "status": "open",
        "source_attribution": "ai_tool_discovery:scan",
        "affected_resources": [fid],
        "confidence_effective": "CONFIRMED",
        "evidence": {
            "scan_result_ids": ["sr-1"],
            "provenance_status": "VERIFIED_INTEGRITY_ONLY",
        },
    }


def _run(
    findings: list[dict[str, Any]] | None = None,
    proposals: dict[str, list[dict[str, Any]]] | None = None,
    *,
    editions: tuple[fm.FrameworkEdition, ...] | None = None,
    selected: tuple[str, ...] | None = None,
    atype: str = "ai_governance",
    tenant: str = T,
) -> dict[str, Any]:
    findings = [_finding()] if findings is None else findings
    return ai.build_assessment_intelligence(
        tenant_id=tenant,
        engagement_id=E,
        assessment_type=atype,
        report_proof={
            "tenant_id": tenant,
            "engagement_id": E,
            "findings": findings,
            "severity_counts": {},
            "coverage": {
                "scans": [
                    {"scanner": "ai_tool_discovery", "collection_status": "COMPLETE"}
                ]
            },
        },
        collector_proposals=proposals
        if proposals is not None
        else {"f1": [{"framework": "NIST-AI-RMF", "control": "GOVERN 1.2"}]},
        evidence_ids={"sr-1"},
        editions=BASE if editions is None else editions,
        selected=selected,
    )


def _rels(intel: dict[str, Any], fid: str = "f1") -> list[dict[str, Any]]:
    return next(e for e in intel["finding_inventory"] if e["finding_id"] == fid)[
        "control_relationships"
    ]


def _conclusions(intel: dict[str, Any]) -> Any:
    return (intel["domain_results"], intel["posture"], intel["counts"])


def test_official_editions_record_publication_and_activation_separately() -> None:
    assert RMF_1_REAL.relationship_rules == ()  # no unreviewed semantic basis
    assert RMF_1.publication_status == "FINAL" and RMF_1.activation_status == "ACTIVE"
    assert RMF_1.official_element_count == len(fm.NIST_AI_RMF_1_0_SUBCATEGORIES) == 72
    assert RMF_1.controls <= fm.NIST_AI_RMF_1_0_SUBCATEGORIES
    assert "MANAGE 3.3" not in RMF_1.controls  # not an AI RMF 1.0 subcategory
    assert GAI.kind == "PROFILE" and GAI.parent_edition == RMF_1.edition_id
    assert GAI.publication_status == "FINAL" and GAI.activation_status == "DRAFT"
    ci = next(
        e for e in fm.FRAMEWORK_EDITIONS if e.framework == "NIST-AI-RMF-CI-PROFILE"
    )
    assert ci.publication_status == "CONCEPT_NOTE" and not ci.controls
    assert not fm.edition_can_validate(ci)


def test_1_two_versions_coexist_and_only_the_active_one_validates() -> None:
    intel = _run(editions=_with(RMF_NEXT))
    rmf = next(
        f for f in intel["framework_applicability"] if f["framework"] == "NIST-AI-RMF"
    )
    assert [e["edition_id"] for e in rmf["editions"]] == [
        "NIST-AI-RMF@1.0",
        "NIST-AI-RMF@9.9-SYNTHETIC",
    ]
    assert rmf["active_edition"] == "NIST-AI-RMF@1.0"
    assert _rels(intel)[0]["edition_id"] == "NIST-AI-RMF@1.0"


def test_2_and_8_results_stay_bound_to_their_original_edition() -> None:
    original = _run()
    frozen = repr(original)
    retired = dataclasses.replace(
        RMF_1, activation_status="RETIRED", superseded_by=RMF_NEXT.edition_id
    )
    active_next = dataclasses.replace(RMF_NEXT, activation_status="ACTIVE")
    later = _run(
        proposals={"f1": [{"framework": "NIST-AI-RMF", "control": "GOVERN 9.9"}]},
        editions=_with(retired, active_next),
    )
    assert _rels(original)[0]["edition_id"] == "NIST-AI-RMF@1.0"
    assert _rels(later)[0]["edition_id"] == "NIST-AI-RMF@9.9-SYNTHETIC"
    assert repr(original) == frozen  # nothing reaches back into an earlier result
    assert original["result_fingerprint"] != later["result_fingerprint"]
    assert (
        original["versions"]["control_catalog_fingerprint"]
        != later["versions"]["control_catalog_fingerprint"]
    )


def test_3_draft_content_never_becomes_authority_automatically() -> None:
    retired = dataclasses.replace(RMF_1, activation_status="RETIRED")
    published_not_activated = _run(editions=_with(retired, RMF_NEXT))
    assert _rels(published_not_activated)[0]["state"] == "REJECTED_EDITION_NOT_ACTIVE"
    activated_draft_publication = dataclasses.replace(
        RMF_NEXT, activation_status="ACTIVE", publication_status="DRAFT"
    )
    intel = _run(editions=_with(retired, activated_draft_publication))
    assert _rels(intel)[0]["state"] == "REJECTED_EDITION_NOT_ACTIVE"
    two_active = _run(
        editions=_with(dataclasses.replace(RMF_NEXT, activation_status="ACTIVE"))
    )
    assert _rels(two_active)[0]["state"] == "REJECTED_AMBIGUOUS_ACTIVE_EDITION"


def test_4_an_unapproved_profile_cannot_alter_conclusions() -> None:
    base = _run(proposals={}, selected=("NIST-AI-RMF", "NIST-AI-600-1"))
    with_profile = _run(
        proposals={"f1": [{"framework": "NIST AI 600-1", "control": "GV-1.1-001"}]},
        selected=("NIST-AI-RMF", "NIST-AI-600-1"),
    )
    assert _rels(with_profile)[0]["state"] == "REJECTED_EDITION_NOT_ACTIVE"
    assert _conclusions(with_profile) == _conclusions(base)
    assert ai.accepted_framework_summary(with_profile) == (
        ai.accepted_framework_summary(base)
    )
    assert "NIST-AI-600-1" not in ai.accepted_framework_summary(with_profile)


def _approved_profile() -> fm.FrameworkEdition:
    return dataclasses.replace(
        GAI,
        edition_id="NIST-AI-600-1@SYNTHETIC",
        activation_status="ACTIVE",
        controls=frozenset({"GV-SYNTHETIC-001"}),
        relationship_rules=(("SRC-AI-TOOL-001", "GV-SYNTHETIC-001", "SYNTHETIC"),),
    )


def test_5_parent_and_profile_relationships_stay_distinct() -> None:
    intel = _run(
        proposals={
            "f1": [
                {"framework": "NIST-AI-RMF", "control": "GOVERN 1.2"},
                {"framework": "NIST-AI-600-1", "control": "GV-SYNTHETIC-001"},
            ]
        },
        editions=_with(_approved_profile()),
        selected=("NIST-AI-RMF", "NIST-AI-600-1"),
    )
    rels = {r["framework"]: r for r in _rels(intel)}
    assert rels["NIST-AI-RMF"]["relationship"] == "RELATED_FINDING"
    assert rels["NIST-AI-RMF"]["edition_kind"] == "FRAMEWORK"
    assert rels["NIST-AI-600-1"]["relationship"] == "PROFILE_SUPPLEMENTAL"
    assert rels["NIST-AI-600-1"]["parent_edition"] == "NIST-AI-RMF@1.0"
    assert ai.accepted_framework_summary(intel) == {
        "NIST-AI-600-1": ["GV-SYNTHETIC-001"],
        "NIST-AI-RMF": ["GOVERN 1.2"],
    }
    parent_retired = _run(
        proposals={
            "f1": [{"framework": "NIST-AI-600-1", "control": "GV-SYNTHETIC-001"}]
        },
        editions=_with(
            _approved_profile(), dataclasses.replace(RMF_1, activation_status="RETIRED")
        ),
        selected=("NIST-AI-600-1",),
    )
    assert _rels(parent_retired)[0]["state"] == "REJECTED_PROFILE_PARENT_NOT_ACTIVE"


def test_6_shared_evidence_across_profiles_does_not_inflate_coverage() -> None:
    both = [
        {"framework": "NIST-AI-RMF", "control": "GOVERN 1.2"},
        {"framework": "NIST-AI-600-1", "control": "GV-SYNTHETIC-001"},
    ]
    intel = _run(
        findings=[_finding("f1"), _finding("f2")],
        proposals={"f1": both, "f2": both},
        editions=_with(_approved_profile()),
        selected=("NIST-AI-RMF", "NIST-AI-600-1"),
    )
    assert intel["coverage"]["control"]["related_controls"] == 2
    assert intel["coverage"]["control"]["evaluated_controls"] == 0
    assert intel["counts"]["canonical_findings"] == 2
    ai_gov = next(d for d in intel["domain_results"] if d["domain_id"] == ai.AI_GOV)
    assert ai_gov["active_adverse_count"] == 2


def test_7_retired_controls_remain_resolvable_for_historical_verification() -> None:
    original = _run()
    rel = _rels(original)[0]
    later_registry = _with(
        dataclasses.replace(RMF_1, activation_status="RETIRED"),
        dataclasses.replace(RMF_NEXT, activation_status="ACTIVE"),
    )
    edition = next(e for e in later_registry if e.edition_id == rel["edition_id"])
    assert rel["control_id"] in edition.controls
    assert rel["control_id"] not in RMF_NEXT.controls  # retired in the later edition
    rmf = next(
        f
        for f in ai.framework_applicability("ai_governance", editions=later_registry)
        if f["framework"] == "NIST-AI-RMF"
    )
    assert {e["edition_id"]: e["activation_status"] for e in rmf["editions"]} == {
        "NIST-AI-RMF@1.0": "RETIRED",
        "NIST-AI-RMF@9.9-SYNTHETIC": "ACTIVE",
    }


def test_9_unknown_applicability_never_becomes_pass() -> None:
    intel = _run(atype="comprehensive", editions=_with(_approved_profile()))
    assert _rels(intel)[0]["state"] == "REJECTED_FRAMEWORK_NOT_SELECTED"
    assert {f["selection"] for f in intel["framework_applicability"]} == {
        "APPLICABILITY_UNKNOWN"
    }
    assert all(d["result"] != "PASS" for d in intel["domain_results"])
    assert all(
        f["compliance_conclusion"] == "NONE" for f in intel["framework_applicability"]
    )


def test_10_supplemental_actions_never_become_evaluated_controls() -> None:
    intel = _run(
        proposals={
            "f1": [{"framework": "NIST-AI-600-1", "control": "GV-SYNTHETIC-001"}]
        },
        editions=_with(_approved_profile()),
        selected=("NIST-AI-600-1",),
    )
    rel = _rels(intel)[0]
    assert rel["state"] == "ACCEPTED" and rel["evaluation"] == "NOT_EVALUATED"
    assert intel["coverage"]["control"]["percentage"] is None
    assert intel["coverage"]["control"]["evaluated_controls"] == 0
    assert all(d["result"] != "PASS" for d in intel["domain_results"])


def test_12_framework_selection_and_results_are_isolated_per_tenant() -> None:
    a1 = _run(tenant="tenant-a")
    b = _run(tenant="tenant-b", atype="comprehensive")
    a2 = _run(tenant="tenant-a")
    assert a1 == a2
    assert _rels(a1)[0]["state"] == "ACCEPTED"
    assert _rels(b)[0]["state"] == "REJECTED_FRAMEWORK_NOT_SELECTED"
    assert b["scope"]["tenant_id"] == "tenant-b"
