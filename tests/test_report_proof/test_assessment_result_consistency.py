# ruff: noqa: F811 — fixtures are re-exported from test_report_end_to_end
"""Report JSON, PDF and history agree with one assessment result.

FG-C1-FINDING-DOMAIN-MAPPING-AUTHORITY-001 (C1-GAP-0001, C1-GAP-0010).

This subsystem is NOT standalone. It is a tenant-scoped component of the Field
Assessment Engagement Substrate.

Runs the real report routes over the synthetic engagement persisted through
the production bridges (``_synthetic``), renders the real PDF and parses it
with pypdf. No renderer is mocked.
"""

from __future__ import annotations

import io

import pytest

from services.field_assessment import assessment_intelligence as ai
from tests.test_report_proof import _synthetic as S
from tests.test_report_proof.test_report_end_to_end import (  # noqa: F401 — fixtures
    _approved_clean_version,
    client,
    release_client,
    scenario,
)

pypdf = pytest.importorskip("pypdf")


def _flat(text: str) -> str:
    return " ".join(text.split())


def test_json_and_pdf_render_one_assessment_result(scenario):
    report = scenario["json"]["report"]
    intel = report["assessment_intelligence"]
    text = _flat(scenario["text"])

    # One severity source: the signed proof.
    assert (
        intel["counts"]["severity_counts"] == report["report_proof"]["severity_counts"]
    )
    assert intel["counts"]["findings_in_proof"] == len(
        report["report_proof"]["findings"]
    )

    # The PDF prints the same posture, counts and every dispositioned domain.
    assert f"Observed exposure: {intel['posture']['observed_exposure']}" in text
    assert f"{intel['counts']['canonical_findings']} canonical" in text
    assert f"{intel['counts']['mapped']} mapped to a domain" in text
    for d in intel["domain_results"]:
        if d["result"] == "NOT_APPLICABLE":
            continue
        assert d["name"] in text, d["domain_id"]
    assert intel["result_fingerprint"][:16] in text
    assert "Domain coverage: not determinable" in text
    assert "Evidence completeness: not determinable" in text
    posture = intel["posture"]
    assert (
        f"Overall assessment posture: {posture['overall_assessment_posture']}" in text
    )
    assert posture["overall_assessment_posture"] == "NOT_DETERMINABLE"
    assert posture["comprehensive_assurance"] is False
    # Confidence: the PDF confidence table counts equal the proof's.
    for level, n in report["report_proof"]["confidence_counts"].items():
        assert intel["confidence"]["finding_confidence_counts"].get(level, 0) == n
    # Limitations recorded by the proof are disclosed.
    assert (
        f"{len(report['report_proof']['coverage']['limitations'])} limitation(s)"
        in (text)
    )

    # Engine findings are the canonical domains, never a default domain.
    engine_domains = {f["domain"] for f in report["findings"]}
    assert "data_governance" not in engine_domains
    assert engine_domains == set(ai.engine_domain_results(intel))
    worst = {f["severity"] for f in report["findings"]} & {
        "critical",
        "high",
        "medium",
        "low",
    }
    if "critical" in worst:
        assert intel["posture"]["observed_exposure"] == "CRITICAL_EXPOSURE_IDENTIFIED"

    # No unselected-framework or unscoped relationship reaches the export.
    assert set(report["framework_summary"]) <= {"NIST-AI-RMF"}
    for fw, controls in report["framework_summary"].items():
        assert controls == ai.accepted_framework_summary(intel)[fw]
    assert "control_coverage" not in report["confidence"]
    assert "evidence_completeness" not in report["confidence"]


def test_historical_approved_report_is_not_rewritten_by_a_new_mapping_version(
    release_client, monkeypatch
):
    c = release_client
    eid, _rid, _vid, version = _approved_clean_version(c)
    before = S.export(c, eid, version, "json")
    assert before.status_code == 200, before.text
    old = before.json()
    assert (
        old["report"]["assessment_intelligence"]["versions"]["mapping_authority"]
        == ai.MAPPING_AUTHORITY_VERSION
    )

    # A new mapping version and a framework registry change (1.0 retired, a
    # synthetic successor activated; not a NIST publication) must not touch
    # the approved revision or its signature.
    import dataclasses

    from services.governance.report import framework_mappings as fm

    rmf = next(e for e in fm.FRAMEWORK_EDITIONS if e.edition_id == "NIST-AI-RMF@1.0")
    monkeypatch.setattr(
        fm,
        "FRAMEWORK_EDITIONS",
        tuple(e for e in fm.FRAMEWORK_EDITIONS if e is not rmf)
        + (
            dataclasses.replace(rmf, activation_status="RETIRED"),
            dataclasses.replace(
                rmf,
                edition_id="NIST-AI-RMF@9.9-SYNTHETIC",
                version="9.9-SYNTHETIC",
                predecessor=rmf.edition_id,
            ),
        ),
    )
    monkeypatch.setattr(ai, "MAPPING_AUTHORITY_VERSION", "fg.c1.finding_mapping.v999")
    new = S.generate_report(c, eid)
    assert new["version"] == version + 1

    after = S.export(c, eid, version, "json")
    assert after.status_code == 200, after.text
    assert after.json()["report"] == old["report"]
    assert after.json()["manifest_hash"] == old["manifest_hash"]
    latest = S.export(c, eid, new["version"], "json").json()
    assert (
        latest["report"]["assessment_intelligence"]["versions"]["mapping_authority"]
        == "fg.c1.finding_mapping.v999"
    )
    assert (
        "NIST-AI-RMF@9.9-SYNTHETIC"
        in (
            latest["report"]["assessment_intelligence"]["versions"][
                "framework_editions"
            ]
        )
    )
    assert (
        latest["report"]["assessment_intelligence"]["versions"][
            "control_catalog_fingerprint"
        ]
        != old["report"]["assessment_intelligence"]["versions"][
            "control_catalog_fingerprint"
        ]
    )


@pytest.mark.parametrize("field", ["tenant_id", "engagement_id"])
def test_foreign_finding_fails_report_generation_closed(client, monkeypatch, field):
    import api.field_assessment as fa

    eid = S.create_engagement(client, "Scope Guard Org (test fixture)")
    S.seed(eid)
    real = fa.list_findings

    def leaking(db, **kwargs):
        rows = real(db, **kwargs)
        if rows and kwargs.get("offset", 0) == 0:
            setattr(rows[0], field, "foreign-" + field)
        return rows

    monkeypatch.setattr(fa, "list_findings", leaking)
    with pytest.raises(ai.AssessmentScopeError):
        client.post(
            f"/field-assessment/engagements/{eid}/reports",
            json={"report_type": "full_assessment"},
        )


def test_empty_engagement_reports_not_assessed_everywhere(client):
    eid = S.create_engagement(client, "Empty Engagement (test fixture)")
    rep = S.generate_report(client, eid)
    js = S.export(client, eid, rep["version"], "json").json()["report"]
    intel = js["assessment_intelligence"]
    assert intel["posture"]["observed_exposure"] == "NOT_ASSESSED"
    assert js["findings"] == []
    assert intel["coverage"]["domain"]["percentage"] is None
    pdf = S.export(client, eid, rep["version"], "pdf")
    text = _flat(
        "\n".join(
            p.extract_text() or ""
            for p in pypdf.PdfReader(io.BytesIO(pdf.content)).pages
        )
    )
    assert "Observed exposure: NOT_ASSESSED" in text


def test_multi_authority_report_json_and_pdf_agree(client, monkeypatch):
    """H-09: a report generated through the canonical routes with a second,
    labelled SYNTHETIC authority registered as data (not a real standard)."""
    import dataclasses

    from services.governance.report import framework_mappings as fm

    synth = dataclasses.replace(
        fm.FRAMEWORK_EDITIONS[0],
        edition_id="SYNTH-WEB-STD@1",
        framework="SYNTH-WEB-STD",
        kind="FRAMEWORK",
        parent_edition=None,
        publication_id="SYNTHETIC WEB STANDARD (test fixture)",
        version="1",
        source_uri="urn:fg:test:synthetic",
        source_digest=None,
        identifier_aliases=frozenset(),
        requirement_id_format="verbatim",
        authority_type="SECURITY_STANDARD",
        requirement_hierarchy=("section", "requirement"),
        evaluation_semantics="REQUIREMENT_BASED",
        controls=frozenset({"WEB-1", "WEB-2"}),
        domain_scope=frozenset({ai.APPSEC}),
        selected_by_assessment_types=frozenset({"ai_governance"}),
        relationship_rules=(("SRC-WEB-001", "WEB-1", "SYNTHETIC basis"),),
        evidence_requirements=(),
    )
    monkeypatch.setattr(fm, "FRAMEWORK_EDITIONS", fm.FRAMEWORK_EDITIONS + (synth,))
    eid = S.create_engagement(client, "Multi Authority Org (test fixture)")
    S.seed(eid)
    rep = S.generate_report(client, eid)
    report = S.export(client, eid, rep["version"], "json").json()["report"]
    intel = report["assessment_intelligence"]
    by_edition = intel["coverage"]["control"]["by_edition"]
    assert set(by_edition) == {"SYNTH-WEB-STD@1"}  # NIST: no semantic rule
    assert report["framework_summary"] == {"SYNTH-WEB-STD": ["WEB-1"]}
    pdf = S.export(client, eid, rep["version"], "pdf")
    text = _flat(
        "\n".join(
            p.extract_text() or ""
            for p in pypdf.PdfReader(io.BytesIO(pdf.content)).pages
        )
    )
    n = by_edition["SYNTH-WEB-STD@1"]["related_requirements"]
    assert f"SYNTH-WEB-STD@1: {n} related, 0 evaluated" in text
    posture = intel["posture"]
    assert f"Observed exposure: {posture['observed_exposure']}" in text
    assert (
        f"Overall assessment posture: {posture['overall_assessment_posture']}" in text
    )
    assert posture["overall_assessment_posture"] == "NOT_DETERMINABLE"
    for d in intel["domain_results"]:
        if d["result"] != "NOT_APPLICABLE":
            assert d["name"] in text
