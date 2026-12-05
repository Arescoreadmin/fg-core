# Assessment intelligence authority

**Work item:** FG-C1-FINDING-DOMAIN-MAPPING-AUTHORITY-001 (I-2; C1-GAP-0001, C1-GAP-0010).

This subsystem is NOT standalone. It is a tenant-scoped component of the Field Assessment Engagement Substrate.

## 1. What it does

`services/field_assessment/assessment_intelligence.py` turns the signed `report_proof` into one canonical, versioned assessment result. The report builder (`api.field_assessment._build_engagement_report_json`) stores that result in the signed report as `assessment_intelligence`. The result also feeds:
- the engine findings and material claims;
- `framework_summary`;
- the `confidence` section;
- the executive-summary posture;
- the PDF section "Assessment Results by Domain".

The module is pure and deterministic, with no I/O. It is not a second report authority, scoring formula or evidence ledger:
- **Severity, effective confidence, evidence provenance and collection status** come from `report_proof`, which the PDF already renders.
- **The engine** (`GovernanceReportEngine.generate(domain_results=...)`) receives canonical per-domain inputs. Its score-threshold path is unchanged for other callers.

## 2. Layers

| Layer | Where | Rule |
|---|---|---|
| Domain taxonomy | `PROPOSED_DOMAIN_NAMES` | The 25 program domains, verbatim; a test binds them to `customer_one_program.yaml`. |
| Finding → domain | `MAPPING_RULES` (`fg.c1.finding_mapping.v1`) | Keyed on the collector (`source_attribution`) and the canonical `finding_type`. Microsoft Graph findings match the canonical registry exactly. Free text never selects a rule. No rule → `REVIEW_REQUIRED`; there is no default domain. |
| Finding → requirement | `evaluate_control_proposals` | A relationship exists only where an authorized semantic rule exists. The rule lives in the edition's `relationship_rules` as (mapping rule, requirement, rationale). It also needs: a selected framework, exactly one ACTIVE and FINAL edition, established applicability, a catalogued requirement, an in-scope domain, and evidence meeting the authority's expectation (provenance and point-in-time or period). A valid identifier is never a basis. Collector `framework_mappings` are untrusted: one matching an authorized relationship corroborates it, and any other is rejected or `REVIEW_REQUIRED_NO_SEMANTIC_BASIS`. An accepted relationship is `RELATED_FINDING` / `PROFILE_SUPPLEMENTAL` with `evaluated_requirement: false`, `NOT_EVALUATED` and an assessment-method limitation. It is never compliance. The official NIST AI RMF 1.0 edition has no rule yet (C1-GAP-0034, I-9). |
| Results | `build_assessment_intelligence` | Domain results: `FAIL`, `INSUFFICIENT_EVIDENCE`, `BLOCKED`, `UNKNOWN`, `NOT_ASSESSED`, `NOT_IMPLEMENTED`, `REVIEW_REQUIRED`. `PASS` exists but nothing emits it until a control evaluation method exists (I-11). |
| Posture | `overall_posture` | Separate dimensions: **observed exposure**, from the highest canonical severity of active adverse findings; it establishes weaknesses only. **Overall assessment posture** is `NOT_ASSESSED`, or `NOT_DETERMINABLE` with reasons (coverage unknown, control effectiveness not evaluated, completeness not determinable, no organizational-risk context). `comprehensive_assurance` is always false. Confidence, coverage, completeness, control effectiveness and organizational risk are reported separately and never feed exposure. |
| Coverage, completeness | same | Unknown populations stay `null` with a reason, and counts are reported alongside. Coverage is never computed over the assessed subset. |

## 2a. Signed customer-safe projection

The report stores `signed_projection(result)`, produced before signing and never after, because the signed body is what a customer receives after release.
- **Replaced by counts:** collector mapping diagnostics (rejected or unreviewed suggestions; OPERATOR_ONLY) and unresolved evidence identities (which may name another engagement's or tenant's evidence; RESTRICTED).
- **Kept:** findings, domains, rule identifiers and explanations, authorized relationships and every conclusion.
- **Fingerprints:** `full_result_fingerprint` links the projection to the full result, which an operator can re-derive from persisted inputs.
- **Classification:** every field's disclosure class is recorded in `FIELD_DISCLOSURE`.
- **Founder decision (2026-12-05):** customer-safe rule identifiers and evidence-supported mapping explanations are authorized in the signed result. Operator-only diagnostics, reviewer identities, proprietary implementation logic, credentials, restricted evidence identifiers, unauthorized source metadata and cross-tenant information are not.
- **#961 AC-03 stays open:** the pre-existing signed sections (`normalized_findings`, `report_proof`, record metadata) still expose `asset_id`, `compiled_by`, `evidence_envelope_id`, `evidence_ref_ids` and `source_attribution` in the customer report detail, identically to the pre-I-2 baseline. It must be reconciled before affected governed delivery paths are accepted. The assessment result adds none of these.

## 3. Framework editions and the extension interface

`services/governance/report/framework_mappings.py` holds `FRAMEWORK_EDITIONS`, the versioned identities of the static catalog.

**Publication status vs activation:**
- Publication status (`DRAFT`, `FINAL`, `SUPERSEDED`, `WITHDRAWN`, `ARCHIVED`, `CONCEPT_NOTE`) is recorded separately from FrostGate activation (`DRAFT`, `ACTIVE`, `RETIRED`; the `fa_frameworks` vocabulary).
- Only an ACTIVE edition of a FINAL publication validates new relationships.
- A RETIRED edition stays resolvable, so earlier results can still be verified.

**Edition binding:** every accepted relationship records its `edition_id`. The result records the edition list and a catalog fingerprint.

Adding an authority is a registry entry. Everything that differs between authorities is data on `FrameworkEdition`:

| Field | Meaning |
|---|---|
| `authority_type` | Regulatory obligation, voluntary framework, security standard, management system standard, attestation criteria, certification program, supplemental profile, contractual, internal policy or customer requirement. |
| `jurisdiction`, `effective_from`, `effective_to` | Where and when the authority applies. |
| `requirement_hierarchy` | Free-form levels, e.g. function/category/subcategory, or article/paragraph. |
| `identifier_aliases`, `requirement_id_format` | Identifier normalization: a key of `REQUIREMENT_ID_FORMATS`, the only code-level extension point. |
| `domain_scope` | The domains the authority's subject covers. A profile inherits its parent's. |
| `selected_by_assessment_types` | How an engagement selects the authority. |
| `applicability_basis`, `applicability_criteria` | `LEGAL_REVIEW_REQUIRED` means selection never establishes applicability; a recorded determination is needed. |
| `evaluation_semantics` | Risk-based, requirement-based, maturity, design, operating effectiveness, point-in-time, period-based, management-system, or certification preparation. |
| `permitted_conclusions` | Must be a subset of `READINESS_GAP_ASSESSMENT` / `INTERNAL_EVALUATION`. Certification and attestation are refused. |
| `required_reviewer_qualification`, `license_restriction` | Who may review, and any content licensing limit. |
| `evidence_requirements` | Per-requirement minimum provenance (`NONE` < `VERIFIED_INTEGRITY_ONLY` < `VERIFIED_AUTHENTIC`) and timing (`POINT_IN_TIME` or `PERIOD:<days>`; collector evidence is point-in-time). |
| `relationship_rules` | Authorized semantic basis: (mapping rule id, requirement, rationale). |
| `result_vocabulary` | The authority's result states once a method exists (e.g. MET/NOT_MET, maturity levels). Nothing is evaluated today. |

`tests/test_assessment_multi_authority.py::test_10_new_authority_is_data_only` registers synthetic regulatory, management-system, certification and profile authorities and evaluates them with no source change.

**Cross-authority relationships** reuse the canonical crosswalk, `services.readiness.framework_mapping.models.MappingRelationship`. `direct_cross_authority_relationships` returns only ACTIVE, APPROVED relationships in platform or own-tenant scope, and only direct ones. Nothing is followed transitively, nothing is applied to findings, and nothing implies compliance.

## 4. Current content (as registered)

| Edition | Publication | Activation | Catalogued |
|---|---|---|---|
| `NIST-AI-RMF@1.0` (NIST AI 100-1, 2023-01-26) | FINAL | ACTIVE | 36 of 72 official subcategories. `MANAGE 3.3` in the legacy catalog is not an AI RMF 1.0 subcategory and is excluded. |
| `NIST-AI-600-1@2024-07` | FINAL | DRAFT | None (suggested actions: I-9; methods: I-11). |
| `NIST-AI-RMF-CI-PROFILE@concept-2026-04` | CONCEPT_NOTE | DRAFT | None (no profile published). |

The AI RMF 1.0 revision announced by NIST has no published content, so it is not registered.

## 5. History

**Approved results:** a report stores its result inside the signed `report_json`. New mapping versions, editions or rules produce a new revision only. Earlier revisions keep their bytes, their manifest hash and their verification.

**Historical exports:** reports signed before this change keep the old `confidence` keys; `deserialize_report` reads both shapes. A historical revision without `assessment_intelligence` renders "Domain assessment results were not recorded in this report revision."

## 6. Known limitations

- Domain applicability is undecided (D-1, and D-6 for physical security and autonomous systems), so domain and control coverage are not determinable.
- Framework selection comes from the assessment type. Neither a persisted per-engagement selection nor reviewed applicability determinations exist yet.
- Two `dns_email` types in the synthetic journey (`weak_email_authentication`, `dnssec_absent`) are not collector vocabulary, so they correctly enter `REVIEW_REQUIRED`.
- Grounded-claim wording ("… has a verified … governance deficiency", title-cased ids) is unchanged; it belongs to I-6.
- The crosswalk vocabulary has no "conflicting" relationship type.
- The governance-report AI RMF catalog's internal titles diverge from the official text for 34 of 36 identifiers (C1-GAP-0034). The field-assessment path does not use them.
