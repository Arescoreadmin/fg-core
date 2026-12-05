"""Authority-agnostic extensibility proof — I-2 multi-authority addendum.

FG-C1-FINDING-DOMAIN-MAPPING-AUTHORITY-001.

This subsystem is NOT standalone. It is a tenant-scoped component of the Field
Assessment Engagement Substrate.

Every authority whose id starts with ``SYNTH-`` is a labelled test fixture, not
a real regulation, standard or certification program. Each is registered only
as data (a ``FrameworkEdition``); no foundational code is changed to evaluate
it, which is the extensibility claim under test.
"""

from __future__ import annotations

from typing import Any

from services.field_assessment import assessment_intelligence as ai
from services.governance.report import framework_mappings as fm

T, E = "tenant-a", "eng-1"


def _edition(**kw: Any) -> fm.FrameworkEdition:
    base: dict[str, Any] = {
        "kind": "FRAMEWORK",
        "parent_edition": None,
        "publisher": "SYNTHETIC TEST PUBLISHER",
        "publication_date": None,
        "source_uri": "urn:fg:test:synthetic",
        "source_digest": None,
        "publication_status": "FINAL",
        "predecessor": None,
        "superseded_by": None,
        "control_taxonomy_version": "synthetic",
        "activation_status": "ACTIVE",
        "approval_authority": "test fixture",
        "official_element_count": None,
    }
    base.update(kw)
    return fm.FrameworkEdition(**base)


REG = _edition(
    edition_id="SYNTH-REG@1",
    framework="SYNTH-REG",
    publication_id="SYNTHETIC REGULATION (test fixture)",
    version="1",
    authority_type="REGULATORY_OBLIGATION",
    jurisdiction="SYNTHETIC-JURISDICTION",
    requirement_hierarchy=("article", "paragraph"),
    applicability_basis="LEGAL_REVIEW_REQUIRED",
    applicability_criteria=("jurisdiction", "data_classification"),
    evaluation_semantics="REQUIREMENT_BASED",
    controls=frozenset({"Art.5(1)", "Art.9(2)"}),
    domain_scope=frozenset({ai.IAM, ai.DATA}),
    evidence_requirements=(("Art.9(2)", "VERIFIED_AUTHENTIC"),),
    required_reviewer_qualification="qualified legal reviewer",
)
MGMT = _edition(
    edition_id="SYNTH-MGMT@2024",
    framework="SYNTH-MGMT",
    publication_id="SYNTHETIC MANAGEMENT SYSTEM STANDARD (test fixture)",
    version="2024",
    authority_type="MANAGEMENT_SYSTEM_STANDARD",
    requirement_hierarchy=("clause", "annex_control"),
    evaluation_semantics="MATURITY_MODEL",
    controls=frozenset({"A.5.15"}),
    domain_scope=frozenset({ai.IAM}),
    evidence_requirements=(("A.5.15", "VERIFIED_INTEGRITY_ONLY"),),
    license_restriction="licensed content: identifiers only",
)
CERT = _edition(
    edition_id="SYNTH-CERT@1",
    framework="SYNTH-CERT",
    publication_id="SYNTHETIC CERTIFICATION PROGRAM (test fixture)",
    version="1",
    authority_type="CERTIFICATION_PROGRAM",
    evaluation_semantics="CERTIFICATION_PREPARATION",
    permitted_conclusions=("CERTIFICATION",),
    controls=frozenset({"C-1"}),
    domain_scope=frozenset({ai.IAM}),
)
REGISTRY = fm.FRAMEWORK_EDITIONS + (REG, MGMT, CERT)
ALL = ("NIST-AI-RMF", "SYNTH-REG", "SYNTH-MGMT", "SYNTH-CERT")


def _finding(fid: str = "f1", prov: str = "VERIFIED_INTEGRITY_ONLY") -> dict[str, Any]:
    return {
        "finding_id": fid,
        "finding_type": "entra_governance.no_mfa_conditional_access",
        "title": fid,
        "severity": "critical",
        "status": "open",
        "source_attribution": "entra_governance:scan",
        "affected_resources": [fid],
        "confidence_effective": "CONFIRMED",
        "evidence": {"scan_result_ids": ["sr-1"], "provenance_status": prov},
    }


PROPOSALS = [
    {"framework": "SYNTH-REG", "control": "Art.5(1)"},
    {"framework": "SYNTH-REG", "control": "Art.9(2)"},
    {"framework": "SYNTH-MGMT", "control": "A.5.15"},
    {"framework": "SYNTH-CERT", "control": "C-1"},
]


def _run(
    *,
    findings: list[dict[str, Any]] | None = None,
    proposals: dict[str, list[dict[str, Any]]] | None = None,
    registry: tuple[fm.FrameworkEdition, ...] = REGISTRY,
    selected: tuple[str, ...] = ALL,
    determinations: dict[str, str] | None = None,
    tenant: str = T,
) -> dict[str, Any]:
    findings = [_finding()] if findings is None else findings
    return ai.build_assessment_intelligence(
        tenant_id=tenant,
        engagement_id=E,
        assessment_type="comprehensive",
        report_proof={
            "tenant_id": tenant,
            "engagement_id": E,
            "findings": findings,
            "severity_counts": {},
            "coverage": {
                "scans": [
                    {"scanner": "entra_governance", "collection_status": "COMPLETE"}
                ]
            },
        },
        collector_proposals={f["finding_id"]: PROPOSALS for f in findings}
        if proposals is None
        else proposals,
        evidence_ids={"sr-1"},
        selected=selected,
        editions=registry,
        applicability_determinations=determinations,
    )


def _rels(
    intel: dict[str, Any], fid: str = "f1"
) -> dict[tuple[str, str], dict[str, Any]]:
    entry = next(e for e in intel["finding_inventory"] if e["finding_id"] == fid)
    return {
        (r["framework"], r["control_id"]): r for r in entry["control_relationships"]
    }


def _fw(intel: dict[str, Any], name: str) -> dict[str, Any]:
    return next(f for f in intel["framework_applicability"] if f["framework"] == name)


APPROVED_REG = {"SYNTH-REG@1": "APPLICABLE"}


def test_1_and_2_authorities_coexist_with_their_own_hierarchies() -> None:
    intel = _run()
    hierarchies = {
        name: _fw(intel, name)["editions"][0]["requirement_hierarchy"]
        for name in ("NIST-AI-RMF", "SYNTH-REG", "SYNTH-MGMT")
    }
    assert hierarchies == {
        "NIST-AI-RMF": ["function", "category", "subcategory"],
        "SYNTH-REG": ["article", "paragraph"],
        "SYNTH-MGMT": ["clause", "annex_control"],
    }
    assert (
        _fw(intel, "SYNTH-REG")["editions"][0]["authority_type"]
        == "REGULATORY_OBLIGATION"
    )


def test_3_applicability_conditions_differ_and_selection_is_not_legal_applicability() -> (
    None
):
    intel = _run()
    assert _fw(intel, "SYNTH-REG")["applicability"] == "REVIEW_REQUIRED"
    assert _fw(intel, "SYNTH-MGMT")["applicability"] == "APPLICABLE"
    assert _rels(intel)[("SYNTH-REG", "Art.5(1)")]["state"] == (
        "REJECTED_APPLICABILITY_REVIEW_REQUIRED"
    )
    reviewed = _run(determinations=APPROVED_REG)
    assert _rels(reviewed)[("SYNTH-REG", "Art.5(1)")]["state"] == "ACCEPTED"


def test_4_evaluation_semantics_differ_and_certification_is_never_concluded() -> None:
    intel = _run(determinations=APPROVED_REG)
    semantics = {
        n: _fw(intel, n)["editions"][0]["evaluation_semantics"]
        for n in ("NIST-AI-RMF", "SYNTH-REG", "SYNTH-MGMT")
    }
    assert semantics == {
        "NIST-AI-RMF": "RISK_BASED",
        "SYNTH-REG": "REQUIREMENT_BASED",
        "SYNTH-MGMT": "MATURITY_MODEL",
    }
    assert _rels(intel)[("SYNTH-CERT", "C-1")]["state"] == (
        "REJECTED_CONCLUSION_NOT_PERMITTED_FOR_FROSTGATE"
    )
    assert all(r["evaluation"] == "NOT_EVALUATED" for r in _rels(intel).values())


def test_5_one_finding_related_to_many_authorities_counts_once() -> None:
    intel = _run(determinations=APPROVED_REG)
    accepted = [r for r in _rels(intel).values() if r["state"] == "ACCEPTED"]
    assert {r["framework"] for r in accepted} == {"SYNTH-REG", "SYNTH-MGMT"}
    assert intel["counts"]["canonical_findings"] == 1
    assert intel["counts"]["active_adverse"] == 1
    iam = next(d for d in intel["domain_results"] if d["domain_id"] == ai.IAM)
    assert iam["active_adverse_count"] == 1


def test_6_shared_evidence_can_support_one_requirement_and_not_another() -> None:
    rels = _rels(_run(determinations=APPROVED_REG))
    assert (
        rels[("SYNTH-MGMT", "A.5.15")]["evidence_sufficiency"]
        == "SUFFICIENT_FOR_RELATIONSHIP"
    )
    assert (
        rels[("SYNTH-REG", "Art.9(2)")]["evidence_sufficiency"]
        == "INSUFFICIENT_EVIDENCE"
    )
    assert rels[("SYNTH-REG", "Art.5(1)")]["evidence_sufficiency"] == "NOT_DEFINED"


def test_7_authority_versions_coexist() -> None:
    reg2 = _edition(
        **{
            **{k: getattr(REG, k) for k in REG.__dataclass_fields__},
            "edition_id": "SYNTH-REG@2",
            "version": "2",
            "activation_status": "DRAFT",
            "predecessor": "SYNTH-REG@1",
        }
    )
    intel = _run(registry=REGISTRY + (reg2,), determinations=APPROVED_REG)
    assert [e["edition_id"] for e in _fw(intel, "SYNTH-REG")["editions"]] == [
        "SYNTH-REG@1",
        "SYNTH-REG@2",
    ]
    assert _rels(intel)[("SYNTH-REG", "Art.5(1)")]["edition_id"] == "SYNTH-REG@1"


def test_8_supplemental_profile_does_not_overwrite_its_parent() -> None:
    profile = _edition(
        edition_id="SYNTH-REG-PROFILE@1",
        framework="SYNTH-REG-PROFILE",
        kind="PROFILE",
        parent_edition="SYNTH-REG@1",
        publication_id="SYNTHETIC SECTOR PROFILE (test fixture)",
        version="1",
        authority_type="SUPPLEMENTAL_PROFILE",
        controls=frozenset({"P-1"}),
    )
    proposals = {
        "f1": [*PROPOSALS, {"framework": "SYNTH-REG-PROFILE", "control": "P-1"}]
    }
    intel = _run(
        registry=REGISTRY + (profile,),
        selected=(*ALL, "SYNTH-REG-PROFILE"),
        proposals=proposals,
        determinations=APPROVED_REG,
    )
    rels = _rels(intel)
    assert rels[("SYNTH-REG", "Art.5(1)")]["relationship"] == "RELATED_FINDING"
    assert rels[("SYNTH-REG-PROFILE", "P-1")]["relationship"] == "PROFILE_SUPPLEMENTAL"
    assert rels[("SYNTH-REG-PROFILE", "P-1")]["parent_edition"] == "SYNTH-REG@1"
    assert "P-1" not in REG.controls


def test_9_an_unapproved_authority_cannot_change_conclusions() -> None:
    draft = tuple(
        _edition(
            **{
                **{k: getattr(e, k) for k in e.__dataclass_fields__},
                "activation_status": "DRAFT",
            }
        )
        if e.framework.startswith("SYNTH-")
        else e
        for e in REGISTRY
    )
    with_draft = _run(registry=draft, determinations=APPROVED_REG)
    without = _run(
        registry=fm.FRAMEWORK_EDITIONS, selected=("NIST-AI-RMF",), proposals={}
    )
    assert with_draft["domain_results"] == without["domain_results"]
    assert with_draft["posture"] == without["posture"]
    assert ai.accepted_framework_summary(with_draft) == {}


def test_10_new_authority_is_data_only() -> None:
    """SYNTH-* are evaluated without any change to foundational code.

    The only extension points touched are the edition registry entry and
    (when needed) a REQUIREMENT_ID_FORMATS key; both are data tables.
    """
    intel = _run(determinations=APPROVED_REG)
    assert {
        r["edition_id"] for r in _rels(intel).values() if r["state"] == "ACCEPTED"
    } == {
        "SYNTH-REG@1",
        "SYNTH-MGMT@2024",
    }
    assert set(ai.REQUIREMENT_ID_FORMATS) == {"verbatim", "nist_ai_rmf_core"}


def test_12_coverage_denominators_stay_per_authority() -> None:
    intel = _run(
        findings=[_finding("f1"), _finding("f2")],
        determinations=APPROVED_REG,
    )
    by = intel["coverage"]["control"]["by_edition"]
    assert by["SYNTH-REG@1"]["related_requirements"] == 2
    assert by["SYNTH-MGMT@2024"]["related_requirements"] == 1
    assert all(v["percentage"] is None for v in by.values())
    assert all(v["applicable_requirement_population"] is None for v in by.values())


def test_13_selections_and_results_are_isolated_per_tenant() -> None:
    a1 = _run(tenant="tenant-a", determinations=APPROVED_REG)
    b = _run(tenant="tenant-b", selected=("NIST-AI-RMF",))
    a2 = _run(tenant="tenant-a", determinations=APPROVED_REG)
    assert a1 == a2
    assert (
        _rels(b)[("SYNTH-REG", "Art.5(1)")]["state"]
        == "REJECTED_FRAMEWORK_NOT_SELECTED"
    )


def test_14_unknown_applicability_never_passes() -> None:
    intel = _run(determinations={"SYNTH-REG@1": "UNKNOWN"})
    assert (
        _rels(intel)[("SYNTH-REG", "Art.5(1)")]["state"]
        == "REJECTED_APPLICABILITY_UNKNOWN"
    )
    assert all(d["result"] != "PASS" for d in intel["domain_results"])


def test_15_unsupported_mappings_never_become_compliance_claims() -> None:
    intel = _run(
        proposals={
            "f1": [
                {"framework": "SYNTH-REG", "control": "Art.99"},
                {"framework": "UNREGISTERED", "control": "X"},
            ]
        },
        determinations=APPROVED_REG,
    )
    states = {k: r["state"] for k, r in _rels(intel).items()}
    assert states == {
        ("SYNTH-REG", "Art.99"): "REJECTED_UNKNOWN_CONTROL",
        ("UNREGISTERED", "X"): "REJECTED_UNKNOWN_FRAMEWORK",
    }
    assert ai.accepted_framework_summary(intel) == {}
    assert {f["compliance_conclusion"] for f in intel["framework_applicability"]} == {
        "NONE"
    }


def _crosswalk(
    rid: str,
    src: tuple[str, str, str],
    dst: tuple[str, str, str],
    *,
    status: str = "active",
    review: str = "approved",
    tenant: str | None = None,
) -> Any:
    from datetime import datetime, timezone

    from services.readiness.framework_mapping import models as cm

    return cm.MappingRelationship(
        relationship_id=rid,
        source_control_id=src[2],
        source_framework_id=src[0],
        source_framework_version=src[1],
        target_control_id=dst[2],
        target_framework_id=dst[0],
        target_framework_version=dst[1],
        relationship_type=cm.MappingRelationshipType.EQUIVALENT,
        mapping_status=cm.MappingStatus(status),
        provenance=cm.MappingProvenance(
            provenance_id=f"p-{rid}",
            source_authority="test fixture",
            mapping_rationale="synthetic",
            mapping_origin="test",
            mapping_version="1",
            author_metadata={},
            governance_metadata={},
            framework_source_metadata={},
        ),
        compatibility=cm.MappingCompatibilityRecord(
            source_framework_id=src[0],
            source_version_tag=src[1],
            target_framework_id=dst[0],
            target_version_tag=dst[1],
            is_compatible=True,
            compatibility_notes="synthetic",
            compatibility_metadata={},
        ),
        is_bidirectional=False,
        created_by="test fixture",
        created_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        tenant_id=tenant,
        mapping_review_status=cm.MappingReviewStatus(review),
    )


def test_cross_authority_relationships_reuse_the_canonical_crosswalk_direct_only() -> (
    None
):
    reg, mgmt, cert = (
        ("SYNTH-REG", "1", "Art.5(1)"),
        ("SYNTH-MGMT", "2024", "A.5.15"),
        ("SYNTH-CERT", "1", "C-1"),
    )
    rels = (
        _crosswalk("r1", reg, mgmt),
        _crosswalk("r2", mgmt, cert),  # A -> B -> C must not become A -> C
        _crosswalk("r3", reg, ("SYNTH-CERT", "1", "C-2"), review="pending"),
        _crosswalk("r4", reg, ("SYNTH-CERT", "1", "C-3"), status="draft"),
        _crosswalk("r5", reg, ("SYNTH-CERT", "1", "C-4"), tenant="tenant-b"),
    )
    direct = ai.direct_cross_authority_relationships(REG, "Art.5(1)", rels, tenant_id=T)
    assert [(r["target_framework"], r["target_requirement"]) for r in direct] == [
        ("SYNTH-MGMT", "A.5.15")
    ]
    assert all(
        r["inferred_compliance"] is False and r["applied_to_findings"] is False
        for r in direct
    )
    # Relating a finding to Art.5(1) never relates it to the crosswalk target.
    intel = _run(
        proposals={"f1": [{"framework": "SYNTH-REG", "control": "Art.5(1)"}]},
        determinations=APPROVED_REG,
    )
    assert ai.accepted_framework_summary(intel) == {"SYNTH-REG": ["Art.5(1)"]}
