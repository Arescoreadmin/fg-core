"""Canonical assessment intelligence authority — FG-C1-FINDING-DOMAIN-MAPPING-AUTHORITY-001.

This subsystem is NOT standalone. It is a tenant-scoped component of the Field
Assessment Engagement Substrate. It is called only by the canonical engagement
report builder (``api.field_assessment._build_engagement_report_json``) after
the signed ``report_proof`` has been assembled. It is not a second report
authority, severity engine, evidence ledger or scoring formula.

Responsibilities (all pure, deterministic, no I/O):

* **Domain taxonomy.** Stable identifiers for the 25 proposed Customer One
  assessment domains (``customer_one/customer_one_program.yaml``
  ``acceptance_contracts.field_assessment.proposed_domains``). The names are
  reused verbatim; a test binds this module to that list so no competing
  taxonomy can drift in.
* **Finding-to-domain mapping.** Versioned rules keyed only on the collector
  (``source_attribution``) and the canonical ``finding_type``. Free text
  (titles, descriptions, evidence payloads) never selects a rule, so text
  embedded in evidence cannot steer classification. A finding no rule covers
  enters ``REVIEW_REQUIRED``; there is no default domain.
* **Control and framework relationships.** Collector-emitted
  ``framework_mappings`` are untrusted proposals. A proposal is accepted only
  when the framework is selected for the engagement, the control exists in the
  approved catalog and the rule's domain is in that framework's scope.
  Accepted relationships are ``RELATED_FINDING`` links, never control
  evaluations or compliance conclusions.
* **Results.** Domain results, posture, coverage and evidence completeness use
  explicit populations; unknown denominators stay unknown. Evidence confidence
  is reported beside posture and never feeds it.

Severity, effective confidence, evidence provenance, collection status and
finding reconciliation are read from ``report_proof`` — the same signed object
the PDF renders — so JSON and PDF cannot diverge on those values.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from services.governance.report import framework_mappings as _framework_registry
from services.governance.report.framework_mappings import (
    FROSTGATE_CONCLUSIONS,
    FrameworkEdition,
    edition_can_validate,
)
from services.readiness.framework_mapping.models import (
    MappingRelationship,
    MappingReviewStatus,
    MappingStatus,
)


def _editions(
    editions: Sequence[FrameworkEdition] | None,
) -> tuple[FrameworkEdition, ...]:
    """The edition registry in force at call time (never an import-time copy)."""
    return tuple(
        _framework_registry.FRAMEWORK_EDITIONS if editions is None else editions
    )


SCHEMA_VERSION = "fg.assessment_intelligence.v1"
TAXONOMY_VERSION = "fg.c1.domain_taxonomy.v1"
MAPPING_AUTHORITY_VERSION = "fg.c1.finding_mapping.v1"
FRAMEWORK_APPLICABILITY_VERSION = "fg.c1.framework_applicability.v1"
CALCULATION_VERSION = "fg.c1.assessment_result.v1"
TAXONOMY_SOURCE = (
    "customer_one/customer_one_program.yaml#acceptance_contracts.field_assessment."
    "proposed_domains (status PROPOSED_UNRECONCILED)"
)

UNMAPPED_DOMAIN = "unmapped_findings_review_required"


class AssessmentScopeError(ValueError):
    """A finding outside the requested tenant or engagement reached the authority."""


# ---------------------------------------------------------------------------
# Domain taxonomy
# ---------------------------------------------------------------------------

PROPOSED_DOMAIN_NAMES: tuple[str, ...] = (
    "Business and organizational governance",
    "Enterprise risk management",
    "Identity and access management",
    "Network security",
    "Endpoint security",
    "Server and infrastructure security",
    "Cloud security",
    "Application security",
    "Data security and privacy",
    "Database security",
    "Email and collaboration security",
    "Vulnerability management",
    "Security monitoring",
    "Incident response",
    "Business continuity",
    "Backup and disaster recovery",
    "Third-party and supply-chain risk",
    "Regulatory and compliance readiness",
    "Physical security",
    "Personnel security",
    "AI governance",
    "AI security and data protection",
    "Autonomous system governance",
    "Evidence and audit integrity",
    "Remediation effectiveness",
)


def domain_id_for(name: str) -> str:
    """Deterministic identifier for a taxonomy name (lowercase, ``_``-joined)."""
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")


DOMAIN_NAMES: dict[str, str] = {domain_id_for(n): n for n in PROPOSED_DOMAIN_NAMES}
DOMAIN_IDS: tuple[str, ...] = tuple(DOMAIN_NAMES)

IAM = "identity_and_access_management"
NETWORK = "network_security"
ENDPOINT = "endpoint_security"
SERVER = "server_and_infrastructure_security"
APPSEC = "application_security"
DATA = "data_security_and_privacy"
EMAIL = "email_and_collaboration_security"
VULN = "vulnerability_management"
MONITORING = "security_monitoring"
THIRD_PARTY = "third_party_and_supply_chain_risk"
AI_GOV = "ai_governance"
AI_SEC = "ai_security_and_data_protection"
AUTONOMOUS = "autonomous_system_governance"
PHYSICAL = "physical_security"

# Domains whose applicability waits on an open founder decision.
DOMAIN_FOUNDER_DECISIONS: dict[str, str] = {PHYSICAL: "D-6", AUTONOMOUS: "D-6"}

# ---------------------------------------------------------------------------
# Finding classes and result states
# ---------------------------------------------------------------------------

CLASS_SECURITY_WEAKNESS = "SECURITY_WEAKNESS"
CLASS_GOVERNANCE_WEAKNESS = "GOVERNANCE_WEAKNESS"
CLASS_OBSERVED_CONDITION = "OBSERVED_TECHNICAL_CONDITION"
CLASS_MISSING_EVIDENCE = "MISSING_EVIDENCE"
CLASS_INFORMATIONAL = "INFORMATIONAL_OBSERVATION"
FINDING_CLASSES = frozenset(
    {
        CLASS_SECURITY_WEAKNESS,
        CLASS_GOVERNANCE_WEAKNESS,
        CLASS_OBSERVED_CONDITION,
        CLASS_MISSING_EVIDENCE,
        CLASS_INFORMATIONAL,
        "POLICY_DEVIATION",
        "CONTROL_FAILURE",
        "ASSESSMENT_LIMITATION",
        "ACCEPTED_RISK",
    }
)

# Domain result states. PASS is part of the vocabulary but no rule emits it:
# it requires a control-level evaluation method, and none is implemented
# (I-9 catalog, I-11 methods). A collector that ran without adverse findings
# yields INSUFFICIENT_EVIDENCE, never PASS.
RESULT_STATES = (
    "PASS",
    "FAIL",
    "PARTIAL",
    "UNKNOWN",
    "NOT_ASSESSED",
    "NOT_APPLICABLE",
    "INSUFFICIENT_EVIDENCE",
    "NOT_IMPLEMENTED",
    "BLOCKED",
    "REVIEW_REQUIRED",
)

SEVERITIES = ("critical", "high", "medium", "low", "informational")
_ADVERSE_SEVERITIES = ("critical", "high", "medium", "low")
_SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}

# Finding status semantics. "acknowledged" means seen, not fixed: it stays
# adverse. An accepted risk is residual risk, never remediation.
ACTIVE_STATUSES = frozenset({"open", "in_progress", "acknowledged"})
ACCEPTED_RISK_STATUSES = frozenset({"accepted_risk"})
RESOLVED_STATUSES = frozenset({"remediated", "closed", "resolved"})

_COLLECTED = frozenset({"COMPLETE"})
_PARTIAL = frozenset({"PARTIAL"})
_BLOCKED = frozenset({"DENIED", "TIMEOUT", "FAILED", "CANCELLED"})


# ---------------------------------------------------------------------------
# Mapping rules
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MappingRule:
    rule_id: str
    source: str
    match: str  # "exact" | "source_scope" | "registry_family"
    key: str  # finding_type (exact), "*" (source scope) or registry code prefix
    primary_domain: str
    secondary_domains: tuple[str, ...]
    finding_class: str
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "source": self.source,
            "match": self.match,
            "key": self.key,
            "primary_domain": self.primary_domain,
            "secondary_domains": list(self.secondary_domains),
            "finding_class": self.finding_class,
            "rationale": self.rationale,
            "version": MAPPING_AUTHORITY_VERSION,
        }


def _r(
    rule_id: str,
    source: str,
    match: str,
    key: str,
    primary: str,
    rationale: str,
    *,
    secondary: tuple[str, ...] = (),
    cls: str = CLASS_SECURITY_WEAKNESS,
) -> MappingRule:
    return MappingRule(rule_id, source, match, key, primary, secondary, cls, rationale)


# Expected finding_type prefix per collector. A finding whose type does not
# carry its collector's prefix is a source-classification conflict.
SOURCE_TYPE_PREFIXES: dict[str, tuple[str, ...]] = {
    "entra_governance": ("entra_governance.",),
    "endpoint_inventory": ("endpoint.",),
    "network_scan": ("network.",),
    "web_headers": ("web_headers.",),
    "dns_email": ("dns_email.",),
    "sharepoint_onedrive": ("sharepoint.",),
    "oauth_inventory": ("oauth.",),
    "oauth_risk": ("oauth_risk.",),
    "microsoft_graph": ("msgraph.",),
    "ai_tool_discovery": ("ai_tool_discovery.",),
    "ai_data_access_mapping": ("ai_data_access.",),
    "ai_vendor_governance": ("ai_vendor_governance.",),
    "external_ai_risk_register": ("external_ai_risk.",),
}

MAPPING_RULES: tuple[MappingRule, ...] = (
    # ── Single-purpose collectors: the collector's scope fixes the domain ──
    _r(
        "SRC-ENTRA-001",
        "entra_governance",
        "source_scope",
        "*",
        IAM,
        "The Entra ID governance collector reads only identity-provider "
        "configuration (authentication, conditional access, privileged roles, "
        "access reviews).",
    ),
    _r(
        "SRC-ENDPOINT-001",
        "endpoint_inventory",
        "source_scope",
        "*",
        ENDPOINT,
        "The endpoint inventory collector reads only managed-device state.",
    ),
    _r(
        "SRC-NETWORK-001",
        "network_scan",
        "source_scope",
        "*",
        NETWORK,
        "The network scan collector observes only network-reachable services "
        "of authorized targets.",
    ),
    _r(
        "SRC-WEB-001",
        "web_headers",
        "source_scope",
        "*",
        APPSEC,
        "The web header collector observes only HTTP response security headers "
        "of authorized web applications.",
    ),
    _r(
        "SRC-SHAREPOINT-001",
        "sharepoint_onedrive",
        "source_scope",
        "*",
        DATA,
        "The SharePoint/OneDrive collector reads only content-sharing "
        "configuration, which governs data exposure.",
        secondary=(EMAIL,),
    ),
    _r(
        "SRC-OAUTH-INV-001",
        "oauth_inventory",
        "source_scope",
        "*",
        IAM,
        "OAuth application grants are delegated access to identities and data; "
        "the grantee is a third party.",
        secondary=(THIRD_PARTY,),
    ),
    _r(
        "SRC-OAUTH-RISK-001",
        "oauth_risk",
        "source_scope",
        "*",
        IAM,
        "OAuth consent risk concerns access granted to third-party applications.",
        secondary=(THIRD_PARTY,),
    ),
    _r(
        "SRC-AI-TOOL-001",
        "ai_tool_discovery",
        "source_scope",
        "*",
        AI_GOV,
        "AI tool discovery reports which AI applications are in use and whether "
        "they are governed.",
        cls=CLASS_GOVERNANCE_WEAKNESS,
    ),
    _r(
        "SRC-AI-DATA-001",
        "ai_data_access_mapping",
        "source_scope",
        "*",
        AI_SEC,
        "AI data access mapping reports which data AI applications can reach.",
    ),
    _r(
        "SRC-AI-VENDOR-001",
        "ai_vendor_governance",
        "source_scope",
        "*",
        AI_GOV,
        "AI vendor governance records AI supplier oversight.",
        secondary=(THIRD_PARTY,),
        cls=CLASS_GOVERNANCE_WEAKNESS,
    ),
    _r(
        "SRC-AI-RISKREG-001",
        "external_ai_risk_register",
        "source_scope",
        "*",
        AI_GOV,
        "Entries imported from an external AI risk register are AI governance "
        "risk records.",
        cls=CLASS_GOVERNANCE_WEAKNESS,
    ),
    # ── Exact refinements inside single-purpose collectors ──
    _r(
        "EX-ENDPOINT-EDR-001",
        "endpoint_inventory",
        "exact",
        "endpoint.missing_edr",
        ENDPOINT,
        "Missing EDR is an endpoint protection gap; EDR is also the endpoint "
        "detection telemetry source.",
        secondary=(MONITORING,),
    ),
    _r(
        "EX-ENDPOINT-PATCH-001",
        "endpoint_inventory",
        "exact",
        "endpoint.patch_management_incomplete",
        ENDPOINT,
        "Endpoint patch level is an endpoint control and a vulnerability "
        "management outcome.",
        secondary=(VULN,),
    ),
    _r(
        "EX-ENDPOINT-ENCEVID-001",
        "endpoint_inventory",
        "exact",
        "endpoint.encryption_evidence_incomplete",
        ENDPOINT,
        "Encryption state could not be evidenced: missing evidence, not an "
        "observed encryption failure.",
        secondary=(DATA,),
        cls=CLASS_MISSING_EVIDENCE,
    ),
    _r(
        "EX-ENDPOINT-UNENC-001",
        "endpoint_inventory",
        "exact",
        "endpoint.unencrypted_devices",
        ENDPOINT,
        "Unencrypted devices expose stored data.",
        secondary=(DATA,),
    ),
    _r(
        "EX-NETWORK-OS-001",
        "network_scan",
        "exact",
        "network.unsupported_os",
        SERVER,
        "An unsupported server operating system is a host weakness observed "
        "over the network; it is also unpatchable.",
        secondary=(VULN,),
    ),
    _r(
        "EX-NETWORK-ADMIN-001",
        "network_scan",
        "exact",
        "network.exposed_admin_service",
        NETWORK,
        "A remotely reachable administration service is a network exposure of "
        "the host that runs it.",
        secondary=(SERVER,),
    ),
    _r(
        "EX-NETWORK-AIPORT-001",
        "network_scan",
        "exact",
        "network.ai_ports_exposed",
        NETWORK,
        "Exposed AI service ports are network exposure of AI systems.",
        secondary=(AI_SEC,),
    ),
    _r(
        "EX-NETWORK-HTTP-001",
        "network_scan",
        "exact",
        "network.plain_http_services",
        NETWORK,
        "Plain HTTP services expose application traffic in transit.",
        secondary=(APPSEC,),
    ),
    _r(
        "EX-OAUTH-AI-001",
        "oauth_risk",
        "exact",
        "oauth_risk.ai_tool_oauth_data_access",
        AI_SEC,
        "An AI tool holding OAuth data access is AI data exposure granted "
        "through identity consent.",
        secondary=(IAM,),
    ),
    # ── dns_email covers DNS and mail: exact rules only, no source scope ──
    *(
        _r(
            f"EX-DNS-EMAIL-{i:03d}",
            "dns_email",
            "exact",
            f"dns_email.{t}",
            EMAIL,
            "Sender authentication (SPF, DKIM, DMARC) protects email against spoofing.",
        )
        for i, t in enumerate(
            (
                "missing_spf",
                "spf_permissive",
                "spf_no_all",
                "missing_dmarc",
                "dmarc_policy_none",
                "dmarc_partial_coverage",
                "dmarc_no_reporting",
                "no_dkim_found",
            ),
            start=1,
        )
    ),
    _r(
        "EX-DNS-MX-001",
        "dns_email",
        "exact",
        "dns_email.no_mx",
        EMAIL,
        "No MX record: an observed mail-routing condition, not a weakness by itself.",
        cls=CLASS_OBSERVED_CONDITION,
    ),
    _r(
        "EX-DNS-DNSSEC-001",
        "dns_email",
        "exact",
        "dns_email.dnssec_not_enabled",
        NETWORK,
        "DNSSEC protects the integrity of the organization's DNS answers, a "
        "network infrastructure service.",
    ),
    # ── microsoft_graph: canonical registry families (code prefix) ──
    _r(
        "REG-MSGRAPH-MFA-001",
        "microsoft_graph",
        "registry_family",
        "MFA",
        IAM,
        "Registry family MFA: multi-factor authentication coverage.",
    ),
    _r(
        "REG-MSGRAPH-CA-001",
        "microsoft_graph",
        "registry_family",
        "CA",
        IAM,
        "Registry family CA: conditional access policy.",
    ),
    _r(
        "REG-MSGRAPH-PRIV-001",
        "microsoft_graph",
        "registry_family",
        "PRIV",
        IAM,
        "Registry family PRIV: privileged role assignment.",
    ),
    _r(
        "REG-MSGRAPH-GUEST-001",
        "microsoft_graph",
        "registry_family",
        "GUEST",
        IAM,
        "Registry family GUEST: external (guest) identities.",
        secondary=(THIRD_PARTY,),
    ),
    _r(
        "REG-MSGRAPH-APP-001",
        "microsoft_graph",
        "registry_family",
        "APP",
        IAM,
        "Registry family APP: application permissions held by third-party "
        "applications.",
        secondary=(THIRD_PARTY,),
    ),
    _r(
        "REG-MSGRAPH-OAUTH-001",
        "microsoft_graph",
        "registry_family",
        "OAUTH",
        IAM,
        "Registry family OAUTH: user and admin consent grants.",
        secondary=(THIRD_PARTY,),
    ),
    _r(
        "REG-MSGRAPH-AIDLP-001",
        "microsoft_graph",
        "registry_family",
        "AI-DLP",
        AI_SEC,
        "Registry codes AI-001 and AI-002: DLP exposure of AI applications.",
    ),
    _r(
        "REG-MSGRAPH-AI-001",
        "microsoft_graph",
        "registry_family",
        "AI",
        AI_GOV,
        "Registry codes AI-003 to AI-006: AI application approval and policy.",
        cls=CLASS_GOVERNANCE_WEAKNESS,
    ),
)

_EXACT: dict[tuple[str, str], MappingRule] = {
    (r.source, r.key): r for r in MAPPING_RULES if r.match == "exact"
}
_SOURCE_SCOPE: dict[str, MappingRule] = {
    r.source: r for r in MAPPING_RULES if r.match == "source_scope"
}
_REGISTRY: dict[str, MappingRule] = {
    r.key: r for r in MAPPING_RULES if r.match == "registry_family"
}
_AI_DLP_CODES = frozenset({"AI-001", "AI-002"})


def _msgraph_registry() -> dict[tuple[str, str], str]:
    """(control_id, title) → registry code, from the canonical msgraph registry."""
    from services.connectors.msgraph.findings import registry  # noqa: PLC0415

    out: dict[tuple[str, str], str] = {}
    for value in vars(registry).values():
        if isinstance(value, registry.FindingDef):
            out[(value.control_id, value.title)] = value.code
    return out


_MSGRAPH_REGISTRY = _msgraph_registry()


@dataclass(frozen=True)
class Classification:
    mapping_state: str  # MAPPED | REVIEW_REQUIRED
    rule: MappingRule | None
    uncertainty_reason: str | None
    registry_code: str | None = None


def source_of(finding: Mapping[str, Any]) -> str:
    """Collector identity from the persisted source attribution."""
    return str(finding.get("source_attribution") or "").split(":", 1)[0]


def classify_finding(finding: Mapping[str, Any]) -> Classification:
    """Select the mapping rule for one finding, or REVIEW_REQUIRED.

    Only the collector identity, the canonical finding_type and (for
    microsoft_graph) the exact canonical registry entry are consulted.
    """
    source = source_of(finding)
    finding_type = str(finding.get("finding_type") or "")
    prefixes = SOURCE_TYPE_PREFIXES.get(source)
    if prefixes is None:
        return Classification("REVIEW_REQUIRED", None, "NO_RULE_FOR_SOURCE")
    if not finding_type.startswith(prefixes):
        return Classification("REVIEW_REQUIRED", None, "SOURCE_FINDING_TYPE_MISMATCH")
    exact = _EXACT.get((source, finding_type))
    if exact is not None:
        return Classification("MAPPED", exact, None)
    if source == "microsoft_graph":
        control_id = finding_type.split(".", 1)[1]
        code = _MSGRAPH_REGISTRY.get((control_id, str(finding.get("title") or "")))
        if code is None:
            return Classification(
                "REVIEW_REQUIRED", None, "NO_CANONICAL_REGISTRY_ENTRY"
            )
        family = "AI-DLP" if code in _AI_DLP_CODES else code.split("-", 1)[0]
        rule = _REGISTRY.get(family)
        if rule is None:
            return Classification(
                "REVIEW_REQUIRED", None, "NO_RULE_FOR_REGISTRY_FAMILY", code
            )
        return Classification("MAPPED", rule, None, code)
    scoped = _SOURCE_SCOPE.get(source)
    if scoped is not None:
        return Classification("MAPPED", scoped, None)
    return Classification("REVIEW_REQUIRED", None, "NO_RULE_FOR_FINDING_TYPE")


# ---------------------------------------------------------------------------
# Framework applicability and control relationships
# ---------------------------------------------------------------------------


# Frameworks that have only domain-level reference lists in the repository:
# no edition, no requirement catalog, no finding-level mapping rules. An
# assessment type may name one as its scope; nothing can be related to it.
_REFERENCE_ONLY_FRAMEWORKS = frozenset({"SOC2", "HIPAA", "CMMC"})
_REFERENCE_SELECTION: dict[str, tuple[str, ...]] = {
    "hipaa": ("HIPAA",),
    "soc2": ("SOC2",),
    "cmmc": ("CMMC",),
    "iso27001": ("ISO-27001",),
    "pci_dss": ("PCI-DSS",),
    "dora": ("DORA",),
    "fedramp": ("FEDRAMP",),
    "nist_800_171": ("NIST-SP-800-171",),
}


def _nist_ai_rmf_core_id(value: str) -> str:
    raw = value.strip()
    if raw.startswith("NIST-AI-RMF-"):
        raw = raw[len("NIST-AI-RMF-") :]
    match = re.fullmatch(r"(GOVERN|MAP|MEASURE|MANAGE)[ -](\d+(?:\.\d+)?)", raw)
    return f"{match.group(1)} {match.group(2)}" if match else raw


# Constrained extension interface: an authority names one of these formats in
# its registry entry. Adding a format is a reviewed change to this table only.
REQUIREMENT_ID_FORMATS = {
    "verbatim": lambda value: value.strip(),
    "nist_ai_rmf_core": _nist_ai_rmf_core_id,
}

_PROVENANCE_RANK = {"NONE": 0, "VERIFIED_INTEGRITY_ONLY": 1, "VERIFIED_AUTHENTIC": 2}


def control_catalog_fingerprint(
    editions: Sequence[FrameworkEdition] | None = None,
) -> str:
    editions = _editions(editions)
    payload = json.dumps(
        sorted((e.to_dict() for e in editions), key=lambda d: str(d["edition_id"])),
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode()).hexdigest()


def _canonical_framework(
    value: Any, editions: Sequence[FrameworkEdition]
) -> str | None:
    raw = str(value or "").strip()
    for e in editions:
        if raw == e.framework or raw in e.identifier_aliases:
            return e.framework
    return None


def selected_frameworks(
    assessment_type: str, editions: Sequence[FrameworkEdition] | None = None
) -> tuple[str, ...]:
    editions = _editions(editions)
    chosen = set(_REFERENCE_SELECTION.get(assessment_type, ()))
    chosen |= {
        e.framework
        for e in editions
        if assessment_type in e.selected_by_assessment_types
    }
    return tuple(sorted(chosen))


def _selection_known(
    assessment_type: str, editions: Sequence[FrameworkEdition]
) -> bool:
    return bool(selected_frameworks(assessment_type, editions))


def _by_id(editions: Sequence[FrameworkEdition]) -> dict[str, FrameworkEdition]:
    return {e.edition_id: e for e in editions}


def resolve_edition(
    framework: str, editions: Sequence[FrameworkEdition]
) -> tuple[FrameworkEdition | None, str | None]:
    """The single edition that may validate new relationships, or a reason.

    Exactly one ACTIVE edition of a FINAL publication must exist; a profile's
    parent must itself be able to validate; an edition may only permit
    conclusions FrostGate is entitled to draw. Ambiguity fails closed.
    """
    known = [e for e in editions if e.framework == framework]
    if not known:
        return None, "REJECTED_NO_FRAMEWORK_EDITION"
    usable = [e for e in known if edition_can_validate(e)]
    if len(usable) > 1:
        return None, "REJECTED_AMBIGUOUS_ACTIVE_EDITION"
    if not usable:
        return None, "REJECTED_EDITION_NOT_ACTIVE"
    edition = usable[0]
    if edition.requirement_id_format not in REQUIREMENT_ID_FORMATS:
        return None, "REJECTED_UNSUPPORTED_IDENTIFIER_FORMAT"
    if not set(edition.permitted_conclusions) <= FROSTGATE_CONCLUSIONS:
        return None, "REJECTED_CONCLUSION_NOT_PERMITTED_FOR_FROSTGATE"
    if edition.parent_edition is not None:
        parent = _by_id(editions).get(edition.parent_edition)
        if parent is None or not edition_can_validate(parent):
            return None, "REJECTED_PROFILE_PARENT_NOT_ACTIVE"
    return edition, None


def _domain_scope(
    edition: FrameworkEdition, editions: Sequence[FrameworkEdition]
) -> frozenset[str]:
    if edition.domain_scope or edition.parent_edition is None:
        return edition.domain_scope
    parent = _by_id(editions).get(edition.parent_edition)
    return parent.domain_scope if parent else frozenset()


def edition_applicability(
    edition: FrameworkEdition,
    *,
    selected: bool,
    determinations: Mapping[str, str],
) -> str:
    """APPLICABLE, NOT_SELECTED, REVIEW_REQUIRED or a recorded determination.

    Selecting an authority whose applicability is a legal question never makes
    it applicable: an authorized determination must be recorded.
    """
    recorded = determinations.get(edition.edition_id)
    if recorded in {"APPLICABLE", "NOT_APPLICABLE", "UNKNOWN"}:
        return recorded
    if not selected:
        return "NOT_SELECTED"
    if edition.applicability_basis == "LEGAL_REVIEW_REQUIRED":
        return "REVIEW_REQUIRED"
    return "APPLICABLE"


def framework_applicability(
    assessment_type: str,
    *,
    selected: Sequence[str] | None = None,
    editions: Sequence[FrameworkEdition] | None = None,
    determinations: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
    editions = _editions(editions)
    determinations = determinations or {}
    chosen = set(
        selected_frameworks(assessment_type, editions) if selected is None else selected
    )
    selection_known = selected is not None or _selection_known(
        assessment_type, editions
    )
    frameworks = sorted(
        {*(e.framework for e in editions), *_REFERENCE_ONLY_FRAMEWORKS, *chosen}
    )
    out: list[dict[str, Any]] = []
    for fw in frameworks:
        if fw in chosen:
            selection = "SELECTED"
        elif selection_known:
            selection = "NOT_SELECTED"
        else:
            selection = "APPLICABILITY_UNKNOWN"
        fw_editions = sorted(
            (e for e in editions if e.framework == fw), key=lambda e: e.edition_id
        )
        active, reason = resolve_edition(fw, editions)
        if active is not None and active.controls:
            catalog = "CONTROL_CATALOG_AVAILABLE"
        elif fw in _REFERENCE_ONLY_FRAMEWORKS:
            catalog = "REFERENCE_LIST_ONLY_NO_FINDING_MAPPING_RULES"
        elif fw_editions:
            catalog = "EDITION_REGISTERED_NO_ACTIVE_CATALOG"
        else:
            catalog = "NOT_AVAILABLE"
        out.append(
            {
                "framework": fw,
                "selection": selection,
                "selection_basis": (
                    f"assessment_type={assessment_type}"
                    if selection_known
                    else "assessment type selects no framework; scope decision D-1 open"
                ),
                "active_edition": active.edition_id if active else None,
                "active_edition_reason": reason,
                "applicability": (
                    edition_applicability(
                        active, selected=fw in chosen, determinations=determinations
                    )
                    if active is not None
                    else (
                        "UNKNOWN"
                        if selection == "APPLICABILITY_UNKNOWN"
                        else "NO_ACTIVE_EDITION"
                    )
                ),
                "editions": [
                    {
                        "edition_id": e.edition_id,
                        "kind": e.kind,
                        "authority_type": e.authority_type,
                        "jurisdiction": e.jurisdiction,
                        "parent_edition": e.parent_edition,
                        "publication_id": e.publication_id,
                        "version": e.version,
                        "publication_status": e.publication_status,
                        "activation_status": e.activation_status,
                        "requirement_hierarchy": list(e.requirement_hierarchy),
                        "evaluation_semantics": e.evaluation_semantics,
                        "applicability_basis": e.applicability_basis,
                        "permitted_conclusions": list(e.permitted_conclusions),
                        "source_digest": e.source_digest,
                        "catalogued_controls": len(e.controls),
                        "official_element_count": e.official_element_count,
                    }
                    for e in fw_editions
                ],
                "control_catalog": catalog,
                "control_evaluation_method": "NOT_IMPLEMENTED",
                "compliance_conclusion": "NONE",
                "compliance_conclusion_reason": (
                    "No control-level evaluation method exists; related findings "
                    "are not a compliance determination, certification or "
                    "attestation."
                ),
            }
        )
    return out


def _evidence_sufficiency(
    edition: FrameworkEdition, requirement: str, provenance: str
) -> tuple[str, str | None]:
    """Authority-specific evidence sufficiency for a relationship.

    Collector evidence is point-in-time: a requirement that needs evidence over
    a period is never satisfied by it.
    """
    spec = next((r for r in edition.evidence_requirements if r[0] == requirement), None)
    if spec is None:
        return "NOT_DEFINED", None
    minimum = spec[1] if len(spec) > 1 else "NONE"
    timing = spec[2] if len(spec) > 2 else "POINT_IN_TIME"
    if timing != "POINT_IN_TIME":
        return "INSUFFICIENT_EVIDENCE", f"PERIOD_EVIDENCE_REQUIRED:{timing}"
    have = _PROVENANCE_RANK.get(provenance, 0)
    need = _PROVENANCE_RANK.get(minimum, len(_PROVENANCE_RANK))
    if have >= need:
        return "SUFFICIENT_FOR_RELATIONSHIP", None
    return "INSUFFICIENT_EVIDENCE", f"PROVENANCE_BELOW:{minimum}"


METHOD_LIMITATION = (
    "No assessment method exists for this requirement (I-11): the finding is "
    "related to it; the requirement was not evaluated."
)


def _relationship_entry(
    edition: FrameworkEdition | None,
    *,
    framework: str,
    control: str,
    state: str,
    origin: str,
    applicability: str | None,
    mapping_rule_id: str | None = None,
    rationale: str | None = None,
    sufficiency: tuple[str, str | None] | None = None,
) -> dict[str, Any]:
    accepted = state == "ACCEPTED" and edition is not None
    return {
        "framework": framework,
        "control_id": control,
        "edition_id": edition.edition_id if edition else None,
        "edition_kind": edition.kind if edition else None,
        "authority_type": edition.authority_type if edition else None,
        "parent_edition": edition.parent_edition if edition else None,
        "applicability": applicability,
        "origin": origin,
        "state": state,
        "mapping_rule_id": mapping_rule_id,
        "rationale": rationale,
        "relationship": (
            ("PROFILE_SUPPLEMENTAL" if edition.kind == "PROFILE" else "RELATED_FINDING")
            if accepted and edition is not None
            else None
        ),
        "evaluated_requirement": False,
        "evidence_sufficiency": sufficiency[0] if sufficiency else None,
        "evidence_sufficiency_reason": sufficiency[1] if sufficiency else None,
        "corroborated_by_collector": False,
        "evaluation": "NOT_EVALUATED",
        "assessment_method_limitation": METHOD_LIMITATION if accepted else None,
    }


def evaluate_control_proposals(
    proposals: Iterable[Mapping[str, Any]],
    *,
    primary_domain: str | None,
    assessment_type: str,
    mapping_rule_id: str | None = None,
    selected: Sequence[str] | None = None,
    editions: Sequence[FrameworkEdition] | None = None,
    determinations: Mapping[str, str] | None = None,
    evidence_provenance: str = "NONE",
) -> list[dict[str, Any]]:
    """Requirement relationships for one finding.

    A relationship exists only where an ACTIVE edition of a selected, applicable
    authority holds a semantic rule for the finding's mapping rule
    (``relationship_rules``), the requirement is catalogued, the finding's
    domain is in scope and the evidence meets the authority's expectation.
    Collector-suggested mappings are untrusted: one that matches an authority
    relationship corroborates it; any other is rejected or REVIEW_REQUIRED and
    never creates a relationship. Every authority takes the same path; what
    differs is read from its registry entry.
    """
    editions = _editions(editions)
    determinations = determinations or {}
    chosen = set(
        selected_frameworks(assessment_type, editions) if selected is None else selected
    )
    out: dict[tuple[str, str, str], dict[str, Any]] = {}
    derived: dict[tuple[str, str], tuple[str, str, str]] = {}
    # None is meaningful below: an unknown framework, or applicability that was
    # never established for a rejected collector suggestion.
    framework: str | None
    applicability: str | None

    # ── Authority-derived relationships (the only source of ACCEPTED) ──
    for framework in sorted(chosen):
        edition, _reason = resolve_edition(framework, editions)
        if edition is None or primary_domain is None or mapping_rule_id is None:
            continue
        applicability = edition_applicability(
            edition, selected=True, determinations=determinations
        )
        if applicability != "APPLICABLE":
            continue
        if primary_domain not in _domain_scope(edition, editions):
            continue
        for rule_id, requirement, rationale in edition.relationship_rules:
            if rule_id != mapping_rule_id or requirement not in edition.controls:
                continue
            sufficiency = _evidence_sufficiency(
                edition, requirement, evidence_provenance
            )
            state = (
                "REVIEW_REQUIRED_EVIDENCE_INSUFFICIENT"
                if sufficiency[0] == "INSUFFICIENT_EVIDENCE"
                else "ACCEPTED"
            )
            key = (framework, requirement, state)
            derived[(framework, requirement)] = key
            out[key] = _relationship_entry(
                edition,
                framework=framework,
                control=requirement,
                state=state,
                origin="AUTHORITY_RULE",
                applicability=applicability,
                mapping_rule_id=rule_id,
                rationale=rationale,
                sufficiency=sufficiency,
            )

    # ── Collector suggestions: corroborate, or reject / review ──
    for proposal in proposals:
        if not isinstance(proposal, Mapping):
            continue
        raw_fw = str(proposal.get("framework") or "")
        raw_ctrl = str(proposal.get("control") or proposal.get("control_id") or "")
        framework = _canonical_framework(raw_fw, editions)
        edition = None
        control = raw_ctrl
        applicability = None
        if framework is None:
            state = "REJECTED_UNKNOWN_FRAMEWORK"
        elif framework not in chosen:
            state = "REJECTED_FRAMEWORK_NOT_SELECTED"
        else:
            edition, reason = resolve_edition(framework, editions)
            if edition is None:
                state = str(reason)
            else:
                control = REQUIREMENT_ID_FORMATS[edition.requirement_id_format](
                    raw_ctrl
                )
                applicability = edition_applicability(
                    edition, selected=True, determinations=determinations
                )
                if applicability != "APPLICABLE":
                    state = f"REJECTED_APPLICABILITY_{applicability}"
                elif control not in edition.controls:
                    state = "REJECTED_UNKNOWN_CONTROL"
                elif primary_domain is None:
                    state = "REJECTED_FINDING_UNMAPPED"
                elif primary_domain not in _domain_scope(edition, editions):
                    state = "REJECTED_DOMAIN_OUTSIDE_FRAMEWORK_SCOPE"
                elif (framework, control) in derived:
                    out[derived[(framework, control)]]["corroborated_by_collector"] = (
                        True
                    )
                    continue
                else:
                    state = "REVIEW_REQUIRED_NO_SEMANTIC_BASIS"
        key = (framework or raw_fw, control, state)
        out[key] = _relationship_entry(
            edition,
            framework=framework or raw_fw,
            control=control,
            state=state,
            origin="COLLECTOR_PROPOSED",
            applicability=applicability,
        )
    return [out[k] for k in sorted(out)]


def direct_cross_authority_relationships(
    edition: FrameworkEdition,
    requirement: str,
    relationships: Sequence[MappingRelationship],
    *,
    tenant_id: str,
) -> list[dict[str, Any]]:
    """Approved crosswalk entries that start at one requirement — direct only.

    Reuses the canonical crosswalk model (services.readiness.framework_mapping).
    Only ACTIVE relationships with an APPROVED review, in platform or this
    tenant's scope, are returned. Nothing is followed transitively, nothing is
    applied to findings and nothing implies compliance with the target.
    """
    out: list[dict[str, Any]] = []
    here = (edition.framework, edition.version, requirement)
    for r in relationships:
        if r.mapping_status != MappingStatus.ACTIVE:
            continue
        if r.mapping_review_status != MappingReviewStatus.APPROVED:
            continue
        if r.tenant_id not in (None, tenant_id):
            continue
        source = (
            r.source_framework_id,
            r.source_framework_version,
            r.source_control_id,
        )
        target = (
            r.target_framework_id,
            r.target_framework_version,
            r.target_control_id,
        )
        if source == here:
            other = target
        elif r.is_bidirectional and target == here:
            other = source
        else:
            continue
        out.append(
            {
                "relationship_id": r.relationship_id,
                "relationship_type": r.relationship_type.value,
                "target_framework": other[0],
                "target_version": other[1],
                "target_requirement": other[2],
                "rationale": r.provenance.mapping_rationale,
                "authority_level": r.mapping_authority_level.value,
                "inferred_compliance": False,
                "applied_to_findings": False,
            }
        )
    return sorted(out, key=lambda x: (x["target_framework"], x["target_requirement"]))


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------


def _severity(value: Any) -> str:
    sev = str(value or "").lower()
    return sev if sev in _SEVERITY_RANK else "unrated"


def _treatment(status: str) -> str:
    if status in ACTIVE_STATUSES:
        return "ACTIVE"
    if status in ACCEPTED_RISK_STATUSES:
        return "RISK_ACCEPTED_NOT_REMEDIATED"
    if status in RESOLVED_STATUSES:
        return "RESOLVED"
    return "UNKNOWN_STATUS"


def _is_adverse(entry: Mapping[str, Any]) -> bool:
    return (
        entry["finding_class"] != CLASS_INFORMATIONAL
        and entry["aggregation_severity"] in _ADVERSE_SEVERITIES
    )


def _fingerprint(payload: Mapping[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()


def _source_domains() -> dict[str, frozenset[str]]:
    reach: dict[str, set[str]] = {}
    for rule in MAPPING_RULES:
        reach.setdefault(rule.source, set()).add(rule.primary_domain)
    return {k: frozenset(v) for k, v in reach.items()}


SOURCE_PRIMARY_DOMAINS = _source_domains()
DOMAINS_WITH_COLLECTOR = frozenset().union(*SOURCE_PRIMARY_DOMAINS.values())


def build_assessment_intelligence(
    *,
    tenant_id: str,
    engagement_id: str,
    assessment_type: str,
    report_proof: Mapping[str, Any],
    collector_proposals: Mapping[str, Sequence[Mapping[str, Any]]] | None = None,
    evidence_ids: Iterable[str] = (),
    selected: Sequence[str] | None = None,
    editions: Sequence[FrameworkEdition] | None = None,
    applicability_determinations: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Derive the canonical assessment result from the signed report proof.

    ``collector_proposals`` maps finding id → persisted ``framework_mappings``
    (untrusted). ``evidence_ids`` is the engagement's eligible evidence
    population (scan result ids); references outside it are reported as
    unresolved, never trusted.
    """
    editions = _editions(editions)
    if report_proof.get("tenant_id") != tenant_id or (
        report_proof.get("engagement_id") != engagement_id
    ):
        raise AssessmentScopeError("report proof scope does not match the request")
    proposals = collector_proposals or {}
    population = set(evidence_ids)

    # ── Finding inventory (one canonical identity per finding) ──
    inventory: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    by_content: dict[tuple[str, str, str, str], str] = {}
    for f in sorted(
        report_proof.get("findings") or [], key=lambda x: str(x.get("finding_id"))
    ):
        fid = str(f.get("finding_id") or "")
        if not fid or fid in seen_ids:
            continue
        seen_ids.add(fid)
        cls = classify_finding(f)
        rule = cls.rule
        severity = _severity(f.get("severity"))
        finding_class = (
            CLASS_INFORMATIONAL
            if severity == "informational"
            else (rule.finding_class if rule else CLASS_OBSERVED_CONDITION)
        )
        evidence = f.get("evidence") or {}
        refs = sorted({str(e) for e in evidence.get("scan_result_ids") or []})
        unresolved = sorted(r for r in refs if r not in population)
        content_key = (
            source_of(f),
            str(f.get("finding_type") or ""),
            str(f.get("title") or ""),
            json.dumps(sorted(f.get("affected_resources") or []), default=str),
        )
        duplicate_of = by_content.get(content_key)
        if duplicate_of is None:
            by_content[content_key] = fid
        primary = rule.primary_domain if rule else None
        status = str(f.get("status") or "")
        inventory.append(
            {
                "finding_id": fid,
                "source": source_of(f),
                "finding_type": str(f.get("finding_type") or ""),
                "severity": severity,
                # An unrated finding is aggregated as high (the grounded-summary
                # precedent): missing severity data never improves posture.
                "aggregation_severity": "high" if severity == "unrated" else severity,
                "status": status,
                "treatment": _treatment(status),
                "finding_class": finding_class,
                "mapping_state": cls.mapping_state,
                "primary_domain": primary,
                "secondary_domains": list(rule.secondary_domains) if rule else [],
                "rule_id": rule.rule_id if rule else None,
                "registry_code": cls.registry_code,
                "uncertainty_reason": cls.uncertainty_reason,
                "confidence_effective": str(f.get("confidence_effective") or "UNKNOWN"),
                "evidence_scan_result_ids": refs,
                "unresolved_evidence_ids": unresolved,
                "evidence_provenance": str(evidence.get("provenance_status") or "NONE"),
                "duplicate_of": duplicate_of,
                "control_relationships": evaluate_control_proposals(
                    proposals.get(fid, ()),
                    primary_domain=primary,
                    assessment_type=assessment_type,
                    mapping_rule_id=rule.rule_id if rule else None,
                    selected=selected,
                    editions=editions,
                    determinations=applicability_determinations,
                    evidence_provenance=str(
                        evidence.get("provenance_status") or "NONE"
                    ),
                ),
            }
        )

    canonical = [e for e in inventory if e["duplicate_of"] is None]

    # ── Domain results ──
    coverage_scans = (report_proof.get("coverage") or {}).get("scans") or []
    source_status: dict[str, set[str]] = {}
    for scan in coverage_scans:
        source_status.setdefault(str(scan.get("scanner") or ""), set()).add(
            str(scan.get("collection_status") or "UNKNOWN")
        )

    domain_results: list[dict[str, Any]] = []
    for did in (*DOMAIN_IDS, UNMAPPED_DOMAIN):
        primary_entries = [
            e for e in canonical if (e["primary_domain"] or UNMAPPED_DOMAIN) == did
        ]
        secondary_ids = sorted(
            e["finding_id"] for e in canonical if did in e["secondary_domains"]
        )
        adverse = [e for e in primary_entries if _is_adverse(e)]
        active = [e for e in adverse if e["treatment"] == "ACTIVE"]
        accepted = [
            e for e in adverse if e["treatment"] == "RISK_ACCEPTED_NOT_REMEDIATED"
        ]
        sources = sorted(
            s for s, domains in SOURCE_PRIMARY_DOMAINS.items() if did in domains
        )
        statuses = sorted({st for s in sources for st in source_status.get(s, ())})
        decision = DOMAIN_FOUNDER_DECISIONS.get(did)
        if did == UNMAPPED_DOMAIN:
            result = "REVIEW_REQUIRED" if primary_entries else "NOT_APPLICABLE"
            reason = (
                "Findings no mapping rule covers; an assessor must classify them."
                if primary_entries
                else "No unmapped finding."
            )
        elif active or accepted:
            result, reason = "FAIL", "Adverse finding present in this domain."
        elif any(st in _COLLECTED or st in _PARTIAL for st in statuses):
            result = "INSUFFICIENT_EVIDENCE"
            reason = (
                "A collector covering this domain ran without an adverse finding; "
                "control effectiveness was not evaluated."
            )
        elif any(st in _BLOCKED for st in statuses):
            result = "BLOCKED"
            reason = "Collection for this domain did not complete: " + ", ".join(
                statuses
            )
        elif "UNKNOWN" in statuses:
            result = "UNKNOWN"
            reason = "Collection status for this domain is unknown."
        elif statuses or did in DOMAINS_WITH_COLLECTOR:
            result = "NOT_ASSESSED"
            reason = (
                "A collector exists for this domain but did not assess it."
                if statuses
                else "A collector exists for this domain but did not run."
            )
        else:
            result = "NOT_IMPLEMENTED"
            reason = "No assessment method for this domain exists (I-9, I-11)."
        sev_counts = {s: 0 for s in (*SEVERITIES, "unrated")}
        for e in primary_entries:
            if e["severity"] in sev_counts:
                sev_counts[e["severity"]] += 1
        highest = min(
            (e["aggregation_severity"] for e in active),
            key=lambda s: _SEVERITY_RANK[s],
            default=None,
        )
        domain_results.append(
            {
                "domain_id": did,
                "name": DOMAIN_NAMES.get(did, "Unmapped findings (review required)"),
                "applicability": (
                    f"UNKNOWN_PENDING_FOUNDER_DECISION_{decision}"
                    if decision
                    else "UNKNOWN_PENDING_SCOPE_DECISION_D-1"
                )
                if did != UNMAPPED_DOMAIN
                else "NOT_APPLICABLE",
                "result": result,
                "result_reason": reason,
                "assessment_method": (
                    "COLLECTOR_AVAILABLE"
                    if did in DOMAINS_WITH_COLLECTOR
                    else "NOT_IMPLEMENTED"
                ),
                "collectors": sources,
                "collection_statuses": statuses,
                "primary_finding_ids": sorted(e["finding_id"] for e in primary_entries),
                "secondary_finding_ids": secondary_ids,
                "severity_counts": sev_counts,
                "active_adverse_count": len(active),
                "accepted_risk_count": len(accepted),
                "highest_active_severity": highest,
            }
        )

    # ── Posture (severity only; confidence never consulted) ──
    active_all = [e for e in canonical if _is_adverse(e) and e["treatment"] == "ACTIVE"]
    accepted_all = [
        e
        for e in canonical
        if _is_adverse(e) and e["treatment"] == "RISK_ACCEPTED_NOT_REMEDIATED"
    ]
    worst = min(
        (e["aggregation_severity"] for e in active_all),
        key=lambda s: _SEVERITY_RANK[s],
        default=None,
    )
    # Observed exposure: what the findings establish. It is never a statement
    # about the organization as a whole (see overall_assessment_posture).
    if worst is not None:
        exposure = f"{worst.upper()}_EXPOSURE_IDENTIFIED"
    elif accepted_all:
        exposure = "RESIDUAL_ACCEPTED_RISK_ONLY"
    elif coverage_scans:
        exposure = "NO_ADVERSE_FINDINGS_IN_COLLECTED_SCOPE"
    else:
        exposure = "NOT_ASSESSED"

    # ── Coverage ──
    states = [d["result"] for d in domain_results if d["domain_id"] != UNMAPPED_DOMAIN]
    accepted_controls = sorted(
        {
            (rel["edition_id"], rel["control_id"])
            for e in canonical
            for rel in e["control_relationships"]
            if rel["state"] == "ACCEPTED"
        }
    )
    coverage = {
        "domain": {
            "taxonomy_total": len(DOMAIN_IDS),
            "applicable": None,
            "applicability_unknown": len(DOMAIN_IDS),
            "not_applicable": 0,
            "with_adverse_findings": states.count("FAIL"),
            "collected_without_adverse_findings": states.count("INSUFFICIENT_EVIDENCE"),
            "collection_blocked": states.count("BLOCKED"),
            "not_assessed": states.count("NOT_ASSESSED"),
            "no_assessment_method": states.count("NOT_IMPLEMENTED"),
            "percentage": None,
            "percentage_reason": (
                "APPLICABLE_POPULATION_UNKNOWN: no domain applicability has been "
                "decided for this engagement (founder decisions D-1 and D-6); an "
                "unknown denominator is never replaced by the assessed domains."
            ),
        },
        "control": {
            "selected_frameworks": sorted(
                selected_frameworks(assessment_type, editions)
                if selected is None
                else selected
            ),
            "applicable_control_population": None,
            "evaluated_controls": 0,
            "related_controls": len(accepted_controls),
            # Each authority keeps its own population; nothing is pooled.
            "by_edition": {
                edition_id: {
                    "related_requirements": sum(
                        1 for ed, _ in accepted_controls if ed == edition_id
                    ),
                    "evaluated_requirements": 0,
                    "applicable_requirement_population": None,
                    "percentage": None,
                }
                for edition_id in sorted({ed for ed, _ in accepted_controls})
            },
            "percentage": None,
            "percentage_reason": (
                "NO_APPLICABLE_CONTROL_POPULATION: no approved control catalog with "
                "applicability rules exists for this scope (I-9) and no control "
                "evaluation method is implemented (I-11)."
            ),
        },
        "collection": {
            "coverage_percentage": (report_proof.get("coverage") or {}).get(
                "coverage_percentage"
            ),
            "coverage_statement": (report_proof.get("coverage") or {}).get(
                "coverage_statement"
            ),
            "limitations_count": len(
                (report_proof.get("coverage") or {}).get("limitations") or []
            ),
            "source": "report_proof.coverage",
        },
    }

    # ── Evidence completeness ──
    provenance = [e["evidence_provenance"] for e in canonical]
    evidence_completeness = {
        "status": "NOT_DETERMINABLE",
        "percentage": None,
        "reason": (
            "NO_AUTHORITATIVE_EVIDENCE_REQUIREMENTS: no required-evidence set is "
            "defined for this assessment scope, so received evidence cannot be "
            "compared with required evidence."
        ),
        "counts": {
            "evidence_items_in_population": len(population),
            "findings_with_evidence": sum(
                1 for e in canonical if e["evidence_scan_result_ids"]
            ),
            "findings_without_evidence": sum(
                1 for e in canonical if not e["evidence_scan_result_ids"]
            ),
            "findings_with_unresolved_evidence": sum(
                1 for e in canonical if e["unresolved_evidence_ids"]
            ),
            "findings_integrity_verified_only": provenance.count(
                "VERIFIED_INTEGRITY_ONLY"
            ),
            "findings_authenticity_verified": provenance.count("VERIFIED_AUTHENTIC"),
        },
        "notes": [
            "Integrity verification (digest match) does not establish source "
            "authenticity or that the observed assertion is true.",
            "Missing evidence lowers assurance; it never lowers risk.",
        ],
    }

    conf_counts: dict[str, int] = {}
    for e in canonical:
        conf_counts[e["confidence_effective"]] = (
            conf_counts.get(e["confidence_effective"], 0) + 1
        )

    body: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "versions": {
            "taxonomy": TAXONOMY_VERSION,
            "taxonomy_source": TAXONOMY_SOURCE,
            "mapping_authority": MAPPING_AUTHORITY_VERSION,
            "framework_applicability": FRAMEWORK_APPLICABILITY_VERSION,
            "calculation": CALCULATION_VERSION,
            "control_catalog_fingerprint": control_catalog_fingerprint(editions),
            "framework_editions": sorted(e.edition_id for e in editions),
            "report_proof_fingerprint": report_proof.get("proof_fingerprint"),
        },
        "scope": {
            "tenant_id": tenant_id,
            "engagement_id": engagement_id,
            "assessment_type": assessment_type,
        },
        "finding_inventory": inventory,
        # Each applied rule once (rationale is not repeated per finding).
        "mapping_rules_applied": {
            r.rule_id: r.to_dict()
            for r in MAPPING_RULES
            if r.rule_id in {e["rule_id"] for e in inventory}
        },
        "counts": {
            "findings_in_proof": len(inventory),
            "canonical_findings": len(canonical),
            "duplicates_collapsed": len(inventory) - len(canonical),
            "mapped": sum(1 for e in canonical if e["mapping_state"] == "MAPPED"),
            "review_required": sum(
                1 for e in canonical if e["mapping_state"] == "REVIEW_REQUIRED"
            ),
            "active_adverse": len(active_all),
            "risk_accepted_not_remediated": len(accepted_all),
            "severity_source": "report_proof.severity_counts",
            "severity_counts": dict(report_proof.get("severity_counts") or {}),
        },
        "framework_applicability": framework_applicability(
            assessment_type,
            selected=selected,
            editions=editions,
            determinations=applicability_determinations,
        ),
        "domain_results": domain_results,
        "posture": overall_posture(
            exposure=exposure,
            coverage=coverage,
            evidence_completeness=evidence_completeness,
            active_adverse=len(active_all),
        ),
        "confidence": {
            "semantics": (
                "Reliability of the evidence behind each finding (report_proof "
                "confidence_effective). Not organizational health or security "
                "posture."
            ),
            "finding_confidence_counts": dict(sorted(conf_counts.items())),
        },
        "coverage": coverage,
        "evidence_completeness": evidence_completeness,
        "limitations": [
            "Domain applicability is undecided for every domain (D-1; D-6 for "
            "physical security and autonomous systems).",
            "No control-level evaluation method exists, so no control or domain is "
            "ever reported as PASS.",
            "Mapping rules classify by collector and finding type; they are "
            "deterministic and do not replace qualified assessor judgment.",
        ],
    }
    body["result_fingerprint"] = _fingerprint(body)
    return body


def overall_posture(
    *,
    exposure: str,
    coverage: Mapping[str, Any],
    evidence_completeness: Mapping[str, Any],
    active_adverse: int,
) -> dict[str, Any]:
    """Distinct posture dimensions; organizational security is never inferred.

    Severity establishes observed weaknesses. A comprehensive conclusion would
    need known assessment coverage, evaluated control effectiveness, known
    evidence completeness and business context; while any is missing the
    overall posture is NOT_DETERMINABLE (or NOT_ASSESSED when nothing was
    collected), and observed findings stay visible either way.
    """
    reasons: list[str] = []
    if coverage["domain"]["percentage"] is None:
        reasons.append("ASSESSMENT_COVERAGE_UNKNOWN")
    if coverage["control"]["evaluated_controls"] == 0:
        reasons.append("CONTROL_EFFECTIVENESS_NOT_EVALUATED")
    if evidence_completeness["status"] == "NOT_DETERMINABLE":
        reasons.append("EVIDENCE_COMPLETENESS_NOT_DETERMINABLE")
    reasons.append("ORGANIZATIONAL_RISK_CONTEXT_ABSENT")
    if exposure == "NOT_ASSESSED":
        overall = "NOT_ASSESSED"
    elif reasons:
        overall = "NOT_DETERMINABLE"
    else:  # pragma: no cover - unreachable until I-11 evaluation exists
        overall = "REVIEW_REQUIRED"
    return {
        "observed_exposure": exposure,
        "observed_exposure_basis": (
            "Highest canonical severity among active adverse findings. Establishes "
            "observed weaknesses only; evidence confidence and coverage are never "
            "inputs."
        ),
        "active_adverse_findings": active_adverse,
        "overall_assessment_posture": overall,
        "overall_not_determinable_reasons": reasons
        if overall != "NOT_ASSESSED"
        else [],
        "comprehensive_assurance": False,
        "assessment_coverage": (
            "NOT_DETERMINABLE"
            if coverage["domain"]["percentage"] is None
            else coverage["domain"]["percentage"]
        ),
        "evidence_completeness": evidence_completeness["status"],
        "control_effectiveness": "NOT_EVALUATED",
        "organizational_risk": "NOT_DETERMINABLE",
        "evidence_confidence": "REPORTED_SEPARATELY (confidence section)",
    }


def engine_domain_results(intelligence: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Per-domain inputs for ``GovernanceReportEngine.generate(domain_results=)``.

    One entry per domain with an active adverse primary finding. ``confidence``
    is the share of those findings whose effective confidence is CONFIRMED —
    a defined, reproducible ratio, never a posture.
    """
    by_id = {e["finding_id"]: e for e in intelligence["finding_inventory"]}
    out: dict[str, dict[str, Any]] = {}
    for d in intelligence["domain_results"]:
        active = [
            by_id[fid]
            for fid in d["primary_finding_ids"]
            if _is_adverse(by_id[fid]) and by_id[fid]["treatment"] == "ACTIVE"
        ]
        if not active:
            continue
        confirmed = sum(1 for e in active if e["confidence_effective"] == "CONFIRMED")
        evidence = sorted(
            {
                ref
                for e in active
                for ref in e["evidence_scan_result_ids"]
                if ref not in e.get("unresolved_evidence_ids", ())
            }
        )
        out[d["domain_id"]] = {
            "severity": d["highest_active_severity"],
            "confidence": round(confirmed / len(active), 6),
            "evidence_ids": evidence,
            "description": (
                f"{d['name']}: {len(active)} active adverse finding(s); highest "
                f"severity {d['highest_active_severity']}. Domain result "
                f"{d['result']} (mapping {MAPPING_AUTHORITY_VERSION})."
            ),
        }
    return out


def accepted_framework_summary(intelligence: Mapping[str, Any]) -> dict[str, list[str]]:
    """Framework → related control ids, from ACCEPTED relationships only."""
    summary: dict[str, set[str]] = {}
    for e in intelligence["finding_inventory"]:
        if e["duplicate_of"] is not None:
            continue
        for rel in e["control_relationships"]:
            if rel["state"] == "ACCEPTED":
                summary.setdefault(rel["framework"], set()).add(rel["control_id"])
    return {k: sorted(v) for k, v in sorted(summary.items())}


_POSTURE_SUMMARY = {
    "NOT_ASSESSED": (
        "not_assessed",
        "No assessment data was collected for this engagement. No conclusion about "
        "security posture can be drawn.",
    ),
    "NO_ADVERSE_FINDINGS_IN_COLLECTED_SCOPE": (
        "undetermined",
        "No adverse finding was recorded in the collected scope. This is not a "
        "statement that the organization is secure: control effectiveness was not "
        "evaluated and collection limitations apply.",
    ),
    "RESIDUAL_ACCEPTED_RISK_ONLY": (
        "undetermined",
        "Only risk-accepted findings remain. Accepted risk is residual risk, not "
        "remediation.",
    ),
}


def bind_summary_to_posture(
    summary: Mapping[str, Any], intelligence: Mapping[str, Any]
) -> dict[str, Any]:
    """Keep the advisory executive summary consistent with canonical posture.

    Applied after grounded-claim enforcement. When no adverse finding exists the
    advisory narrative cannot claim a risk level; it is replaced by the
    canonical statement.
    """
    out = dict(summary)
    posture = intelligence["posture"]
    exposure = posture["observed_exposure"]
    override = _POSTURE_SUMMARY.get(exposure)
    if override is not None:
        out["risk_posture"], out["narrative"] = override
        out["key_concerns"] = []
    out["canonical_posture"] = exposure
    out["overall_assessment_posture"] = posture["overall_assessment_posture"]
    if posture["overall_assessment_posture"] == "NOT_DETERMINABLE":
        out["posture_limitation"] = (
            "Observed findings establish weaknesses; overall security posture is "
            "not determinable ("
            + ", ".join(posture["overall_not_determinable_reasons"])
            + ")."
        )
    return out


def active_adverse_finding_ids(intelligence: Mapping[str, Any]) -> frozenset[str]:
    """Canonical (non-duplicate) findings that are active and adverse."""
    return frozenset(
        e["finding_id"]
        for e in intelligence["finding_inventory"]
        if e["duplicate_of"] is None and _is_adverse(e) and e["treatment"] == "ACTIVE"
    )


def confidence_section(
    confidence: Any, intelligence: Mapping[str, Any]
) -> dict[str, Any]:
    """Report ``confidence`` section with truthful metric names (C1-GAP-0010).

    The engine's ``evidence_completeness`` is the share of evidence references
    marked validated and its ``control_coverage`` is the share not marked
    missing. Neither is completeness or control coverage, so they are published
    under their real meaning; completeness and coverage carry their canonical
    NOT_DETERMINABLE values from the assessment result.
    """
    return {
        "overall": confidence.overall,
        "overall_semantics": (
            "Evidence confidence index: weighted validation ratio, freshness, "
            "presence ratio and reviewer validation. Not security posture, not "
            "coverage, not completeness."
        ),
        "evidence_validation_ratio": confidence.evidence_completeness,
        "evidence_presence_ratio": confidence.control_coverage,
        "evidence_freshness": confidence.evidence_freshness,
        "reviewer_validated": confidence.reviewer_validated,
        "degradation_reasons": list(confidence.degradation_reasons),
        "evidence_completeness_status": intelligence["evidence_completeness"]["status"],
        "control_coverage_status": "NOT_DETERMINABLE",
        "calculation_version": CALCULATION_VERSION,
    }


# ---------------------------------------------------------------------------
# Signed, customer-safe projection (H-04)
# ---------------------------------------------------------------------------

PROJECTION_VERSION = "fg.assessment_intelligence.signed_projection.v1"

# Disclosure class of every field the authority emits. The signed report body
# is what a customer receives after release (#961 release authority), so only
# CUSTOMER_SAFE content is placed in it; the rest is replaced by counts before
# signing and stays reproducible from persisted inputs (full_result_fingerprint).
# Founder decision 2026-12-05 (PR #966): customer-safe mapping rule identifiers
# and evidence-supported mapping explanations are authorized in the signed
# result; operator-only diagnostics, reviewer identities, proprietary
# implementation logic, credentials, restricted evidence identifiers,
# unauthorized source metadata and cross-tenant information are not.
FIELD_DISCLOSURE: dict[str, str] = {
    "schema_version": "CUSTOMER_SAFE",
    "versions": "CUSTOMER_SAFE",
    "scope": "CUSTOMER_SAFE (own tenant and engagement)",
    "finding_inventory[].finding_id/source/finding_type/severity/status/treatment": "CUSTOMER_SAFE",
    "finding_inventory[].finding_class/mapping_state/primary_domain/secondary_domains/rule_id/registry_code": "CUSTOMER_SAFE",
    "finding_inventory[].uncertainty_reason": "CUSTOMER_SAFE (explains why review is required)",
    "finding_inventory[].confidence_effective/evidence_provenance": "CUSTOMER_SAFE (already in report_proof)",
    "finding_inventory[].evidence_scan_result_ids (resolved only)": "CUSTOMER_SAFE (already in report_proof)",
    "finding_inventory[].unresolved_evidence_ids": "RESTRICTED (may identify another engagement's or tenant's evidence) — count only",
    "finding_inventory[].control_relationships (AUTHORITY_RULE)": "CUSTOMER_SAFE (rule id, rationale, edition)",
    "finding_inventory[].control_relationships (COLLECTOR_PROPOSED, not accepted)": "OPERATOR_ONLY (internal mapping diagnostics) — count only",
    "finding_inventory[].duplicate_of": "CUSTOMER_SAFE",
    "mapping_rules_applied": "CUSTOMER_SAFE (rule id and evidence-supported explanation; founder-authorized disclosure policy, 2026-12-05)",
    "counts/domain_results/posture/confidence/coverage/evidence_completeness/limitations": "CUSTOMER_SAFE",
    "framework_applicability": "CUSTOMER_SAFE",
    "result_fingerprint/full_result_fingerprint": "CUSTOMER_SAFE (digests only)",
}


def signed_projection(intelligence: Mapping[str, Any]) -> dict[str, Any]:
    """The customer-safe form stored in the signed report body.

    Applied before signing, never after: the signature covers exactly this
    content. Operator diagnostics are reduced to counts; the full result's
    fingerprint lets an operator re-derive and verify them.
    """
    proj = json.loads(json.dumps(intelligence))
    dispositions: dict[str, int] = {}
    for entry in proj["finding_inventory"]:
        unresolved = set(entry.pop("unresolved_evidence_ids", []))
        entry["evidence_scan_result_ids"] = [
            r for r in entry["evidence_scan_result_ids"] if r not in unresolved
        ]
        entry["unresolved_evidence_count"] = len(unresolved)
        kept = []
        for rel in entry["control_relationships"]:
            if rel["origin"] == "AUTHORITY_RULE":
                kept.append(rel)
            else:
                dispositions[rel["state"]] = dispositions.get(rel["state"], 0) + 1
        entry["collector_suggestions_not_accepted"] = sum(
            1 for r in entry["control_relationships"] if r["origin"] != "AUTHORITY_RULE"
        )
        entry["control_relationships"] = kept
    proj["collector_suggestion_dispositions"] = dict(sorted(dispositions.items()))
    proj["projection"] = PROJECTION_VERSION
    proj["full_result_fingerprint"] = intelligence["result_fingerprint"]
    proj.pop("result_fingerprint", None)
    proj["result_fingerprint"] = _fingerprint(proj)
    return proj
