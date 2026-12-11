"""Stage C2.3B: canonical migrator integration of the recovery continuity
authorities (FG-PRODUCTION-RELEASE-AUTHORITY-001C2.3, D-4 Stage C2.3 amendment).

Not standalone: a component of FrostGate's shared, infrastructure-wide
release authority (``api.schema_migrator`` is the only executor). It holds no
tenant data and adds no competing authority.

* :func:`construct_providers` turns explicit configuration into the external
  authorities the dedicated migrator may use. Unset or invalid configuration
  yields UNAVAILABLE authorities (fail closed), never a default or synthetic
  provider. AWS providers are constructed only through the reviewed
  ``connect()`` interfaces and only for ``FG_DB_EXECUTION_MODE=migrator`` (a
  mode the API refuses to serve), so the API runtime cannot acquire them.
* :func:`verified_ledger` verifies the database ledger's signed evidence with
  the canonical model (``release_protocol.verify_receipt_chain`` and
  ``verify_policy_chain``): receipt chain and digests, every receipt's
  authorizing document under its historical trust policy with revocations
  effective at issuance, trust-update receipts against the root-verified
  policy chain, recovery approvals and every revocation. Anchor records are
  then bound to this evidence by ``release_anchor.ledger_binding``.
  Historical authenticity is not present authorization: new operations are
  still admitted only by the migrator's current-policy verification.
* :func:`assessment` assembles independently read evidence (database,
  register, anchor) for the pure ``release_anchor.assess``.

The three stores share no transaction; nothing here claims atomicity. Every
external read happens outside database locks.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import text

from api.release_anchor import (
    DEFAULT_MAX_RECORDS,
    IDENT_RE,
    AnchorScope,
    AuthorityUnavailable,
    DatabaseEvidence,
    LedgerEvidenceInvalid,
    LedgerReceipt,
    LedgerRecovery,
    ReconciliationInputs,
    RecoveryAssessment,
    RecoveryAuthorizationEvidence,
    RegisterEvidence,
    UnavailableRecoveryAnchor,
    VerifiedLedger,
    _safe_identity,
    assess,
    production_capable,
    read_records,
)
from api.release_protocol import ReleaseAuthorityError

ENV_PROVIDERS = "FG_RELEASE_PROVIDERS"
ENV_REGISTER_ID = "FG_RELEASE_REGISTER_ID"
ENV_EXECUTION_MODE = "FG_DB_EXECUTION_MODE"
ENV_REGISTER_ROLE = "FG_RELEASE_REGISTER_ROLE_ARN"
ENV_ANCHOR_ROLE = "FG_RELEASE_ANCHOR_ROLE_ARN"
REGISTER_SESSION = "fg-release-register-writer"
ANCHOR_SESSION = "fg-release-anchor-writer"
WRITER_SESSION_SECONDS = 900
MODE_UNAVAILABLE = "unavailable"
MODE_AWS = "aws"
PROVIDER_MODES = (MODE_UNAVAILABLE, MODE_AWS)
LEDGER_VERIFIER = "release_protocol.verify_receipt_chain+verify_policy_chain"
_REGISTER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/+-]{0,127}$")
_ROLE_ARN_RE = re.compile(
    r"^arn:aws[a-z-]*:iam::(?P<account>[0-9]{12}):role/[A-Za-z0-9+=,.@_/-]{1,512}$"
)


def _assume_role_session(role_arn: str, session_name: str, region: str) -> Any:
    """A boto3 session holding ONLY the temporary credentials of one
    separately assumed writer role (SDK imported here only)."""
    import boto3  # type: ignore[import-untyped,import-not-found,unused-ignore]
    from botocore.config import Config  # type: ignore[import-untyped,import-not-found,unused-ignore]

    sts = boto3.client(
        "sts",
        region_name=region,
        config=Config(
            connect_timeout=2.0,
            read_timeout=3.0,
            retries={"total_max_attempts": 1, "mode": "standard"},
        ),
    )
    creds = sts.assume_role(
        RoleArn=role_arn,
        RoleSessionName=session_name,
        DurationSeconds=WRITER_SESSION_SECONDS,
    )["Credentials"]
    return boto3.session.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name=region,
    )


def writer_separation_refusal(
    env: Mapping[str, str], *, production: bool, anchor_owner: str
) -> tuple[str | None, tuple[str, str] | None]:
    """Software-enforceable writer separation. Production requires distinct
    register-writer and anchor-writer roles in DIFFERENT accounts, the anchor
    writer in the anchor bucket's account. Elsewhere the roles are optional
    but all-or-nothing. Returns (refusal code, (register role, anchor role))."""
    reg = (env.get(ENV_REGISTER_ROLE) or "").strip()
    anc = (env.get(ENV_ANCHOR_ROLE) or "").strip()
    if not reg and not anc:
        return ("writer_roles_required", None) if production else (None, None)
    if not reg or not anc:
        return "writer_roles_incomplete", None
    mr, ma = _ROLE_ARN_RE.match(reg), _ROLE_ARN_RE.match(anc)
    if mr is None or ma is None:
        return "writer_role_misconfigured", None
    if reg == anc:
        return "writer_roles_not_distinct", None
    if mr.group("account") == ma.group("account"):
        return "writer_accounts_not_distinct", None
    if ma.group("account") != anchor_owner:
        return "anchor_writer_account_mismatch", None
    return None, (reg, anc)


# ---------------------------------------------------------------------------
# Provider construction
# ---------------------------------------------------------------------------


@dataclass
class Providers:
    """External authorities for one migrator process. ``anchor`` is None when
    no anchor is configured; the migrator then requires one only for a
    production-capable environment (where None means unavailable)."""

    register: Any
    anchor: Any
    register_id: str | None
    retention_policy_id: str | None
    status: dict[str, Any] = field(default_factory=dict)


def _unavailable(code: str | None, mode: str, production: bool) -> Providers:
    from api.release_state import UnavailableReplayRegister

    return Providers(
        UnavailableReplayRegister(),
        UnavailableRecoveryAnchor() if production else None,
        None,
        None,
        {"mode": mode, "status": "unavailable", **({"code": code} if code else {})},
    )


def construct_providers(env: Mapping[str, str]) -> Providers:
    """Explicit provider construction. Never raises; every problem yields
    unavailable authorities with a stable code (no secrets, no URLs)."""
    production = production_capable(env)
    raw = (env.get(ENV_PROVIDERS) or "").strip()
    mode = raw or MODE_UNAVAILABLE
    if mode not in PROVIDER_MODES:
        return _unavailable("providers_misconfigured", "invalid", production)
    if mode == MODE_UNAVAILABLE:
        return _unavailable(None, mode, production)
    if (env.get(ENV_EXECUTION_MODE) or "").strip() != "migrator":
        # only the dedicated schema authority may hold release providers
        return _unavailable("providers_require_migrator_mode", mode, production)
    from api import release_anchor_s3 as s3a
    from api import release_register_dynamodb as ddb

    register_id = (env.get(ENV_REGISTER_ID) or "").strip()
    if not _REGISTER_ID_RE.match(register_id):
        return _unavailable("register_id_misconfigured", mode, production)
    try:
        rcfg = ddb.DynamoDBRegisterConfig.from_env(env)
        acfg = s3a.S3AnchorConfig.from_env(env)
    except ReleaseAuthorityError as exc:
        return _unavailable(exc.code, mode, production)
    if production and (rcfg.endpoint_url is not None or acfg.endpoint_url is not None):
        # endpoint overrides (emulators) are integration-only
        return _unavailable("provider_endpoint_override_prohibited", mode, production)
    refusal, roles = writer_separation_refusal(
        env, production=production, anchor_owner=acfg.expected_bucket_owner
    )
    if refusal:
        return _unavailable(refusal, mode, production)
    rsession = asession = None
    if roles is not None:
        try:
            rsession = _assume_role_session(roles[0], REGISTER_SESSION, rcfg.region)
            asession = _assume_role_session(roles[1], ANCHOR_SESSION, acfg.region)
        except Exception:  # noqa: BLE001 - no writer credentials, no provider
            return _unavailable("writer_role_assumption_failed", mode, production)
        if rsession is asession:
            return _unavailable("writer_sessions_not_distinct", mode, production)
    try:
        register = ddb.connect(rcfg, session=rsession)
        anchor = s3a.connect(acfg, session=asession)
    except ReleaseAuthorityError as exc:
        return _unavailable(exc.code, mode, production)
    except Exception:  # noqa: BLE001 - construction failure is unavailability
        return _unavailable("provider_construction_failed", mode, production)
    ident = anchor.provider_identity()
    return Providers(
        register,
        anchor,
        register_id,
        acfg.retention_policy_id,
        {
            "mode": mode,
            "status": "constructed",
            "anchor_provider": ident.provider,
            "anchor_synthetic": ident.synthetic,
            "anchor_retention_verified": ident.retention_verified,
            # booleans only: role ARNs and account ids are not evidence output
            "writer_roles_separated": roles is not None,
        },
    )


# ---------------------------------------------------------------------------
# Canonical ledger verification (historical authenticity)
# ---------------------------------------------------------------------------


ATTESTATION_TABLE = "fg_release_authority.execution_attestations"
STORE_PRESENT = "present"
STORE_ABSENT = "absent"
STORE_UNREADABLE = "unreadable"


def attestation_store(conn: Any) -> str:
    """Whether the ledger's execution-attestation table (0219) exists and this
    session can read it. A database that predates 0219 is ``absent``; a
    table this session cannot read is ``unreadable`` (never treated as
    empty)."""
    present = conn.execute(
        text("SELECT to_regclass(:t) IS NOT NULL"), {"t": ATTESTATION_TABLE}
    ).scalar()
    if not present:
        return STORE_ABSENT
    readable = conn.execute(
        text("SELECT has_table_privilege(:t, 'SELECT')"), {"t": ATTESTATION_TABLE}
    ).scalar()
    return STORE_PRESENT if readable else STORE_UNREADABLE


def retained_attestations(conn: Any) -> dict[str, dict[str, Any]]:
    """Retained execution attestations by receipt digest (read only)."""
    return {
        r[0]: dict(r[1])
        for r in conn.execute(
            text(
                "SELECT receipt_digest, document FROM"
                " fg_release_authority.execution_attestations"
                " ORDER BY receipt_sequence"
            )
        )
    }


def verified_ledger(
    conn: Any,
    *,
    pinned_root_fingerprints: frozenset[str],
    environment: str,
    candidate_attestations: Mapping[str, Mapping[str, Any]] | None = None,
) -> VerifiedLedger | LedgerEvidenceInvalid:
    """Verify the ledger's signed evidence with the canonical model. Read
    only. Any verification failure is ``LedgerEvidenceInvalid`` (never an
    exception, never partial evidence).

    D8: every retained execution attestation is verified with the receipt it
    describes (signature under the receipt's historical trust policy by a
    dedicated execution key not revoked at issuance; every signed claim equal
    to the receipt). ``candidate_attestations`` (receipt digest -> document)
    are verified the same way before the migrator retains them; one that
    differs from an already retained attestation is a conflict."""
    from api.release_protocol import (
        RECOVERY_APPROVAL,
        REVOCATION,
        chain_policies,
        digest,
        parse_envelope,
        verify_receipt_chain,
    )
    from api.release_state import ChainHead, database_chain_head

    policies: list[Mapping[str, Any]] = [
        dict(r[0])
        for r in conn.execute(
            text(
                "SELECT document FROM fg_release_authority.trust_policies"
                " ORDER BY policy_version"
            )
        )
    ]
    revocations = [
        dict(r[0])
        for r in conn.execute(
            text(
                "SELECT document FROM fg_release_authority.revocations"
                " ORDER BY effective_at, document_digest"
            )
        )
    ]
    rows = conn.execute(
        text(
            "SELECT release_id::text, kind, authorization_digest,"
            " authorization_document FROM fg_release_authority.releases"
        )
    ).all()
    receipts: list[Mapping[str, Any]] = [
        {"receipt": dict(r[0]), "receipt_digest": r[1]}
        for r in conn.execute(
            text(
                "SELECT receipt, receipt_digest FROM fg_release_authority.receipts"
                " ORDER BY sequence"
            )
        )
    ]
    head = database_chain_head(conn)
    store = attestation_store(conn)
    if store == STORE_UNREADABLE:
        return LedgerEvidenceInvalid("ledger_attestations_unreadable")
    attestations = retained_attestations(conn) if store == STORE_PRESENT else {}
    conflict = False
    for d, doc in (candidate_attestations or {}).items():
        # a candidate is verified in place of what is retained, so a forged
        # document is reported as invalid, never as a recovery conflict
        conflict = conflict or (d in attestations and attestations[d] != dict(doc))
        attestations[d] = dict(doc)
    if set(attestations) - {item["receipt_digest"] for item in receipts}:
        return LedgerEvidenceInvalid("ledger_attestation_orphaned")
    if not policies:
        if receipts or revocations:
            return LedgerEvidenceInvalid("ledger_policy_chain_missing")
        return VerifiedLedger(
            ChainHead(0, None), {}, {}, frozenset(), LEDGER_VERIFIER, store
        )
    documents = {r[0]: (r[1], r[2], dict(r[3])) for r in rows}
    approvals: dict[str, Any] = {}
    for item in receipts:
        rec = item["receipt"]
        rid = rec.get("release_id")
        row = documents.get(rid)
        if row is None:
            return LedgerEvidenceInvalid("ledger_authorization_missing")
        if row[0] != "trust_update":
            approvals[rid] = row[2]
    try:
        verdict = verify_receipt_chain(
            receipts,
            policy_chain=policies,
            pinned_root_fingerprints=pinned_root_fingerprints,
            approvals=approvals,
            revocations=revocations,
            attestations=attestations,
            expect_environment=environment,
        )
        chain = chain_policies(policies)
        chain_digests = frozenset(p.digest for p in chain)
        revocation_digests = frozenset(
            digest(REVOCATION, d["payload"]) for d in revocations
        )
        out: dict[int, LedgerReceipt] = {}
        recoveries: dict[str, LedgerRecovery] = {}
        for item in receipts:
            rec = item["receipt"]
            kind = documents[rec["release_id"]][0]
            if (
                kind == "trust_update"
                and rec["authorization_digest"] not in chain_digests
            ):
                return LedgerEvidenceInvalid("ledger_trust_update_unverified")
            if kind == "recovery":
                env = parse_envelope(approvals[rec["release_id"]], RECOVERY_APPROVAL)
                p = env.payload
                recoveries[env.digest] = LedgerRecovery(
                    p["action"],
                    p["recovers"]["release_id"],
                    p["recovers"]["authorization_digest"],
                )
            out[int(rec["sequence"])] = LedgerReceipt(
                int(rec["sequence"]),
                item["receipt_digest"],
                rec["release_id"],
                rec["authorization_digest"],
                kind,
                rec["outcome"],
                "attested" if item["receipt_digest"] in attestations else "unattested",
            )
    except ReleaseAuthorityError as exc:
        return LedgerEvidenceInvalid(exc.code)
    except (KeyError, TypeError, ValueError):
        return LedgerEvidenceInvalid("ledger_evidence_malformed")
    if verdict.get("head_digest") != head.receipt_digest:
        return LedgerEvidenceInvalid("ledger_head_mismatch")
    if conflict:
        return LedgerEvidenceInvalid("execution_attestation_conflict")
    return VerifiedLedger(
        head,
        out,
        recoveries,
        chain_digests | revocation_digests,
        LEDGER_VERIFIER,
        store,
    )


def database_evidence(conn: Any, database_id: str) -> DatabaseEvidence:
    from api.release_state import database_chain_head, database_security_state

    head = database_chain_head(conn)
    policies, revocations = database_security_state(conn)
    row = conn.execute(
        text(
            "SELECT release_id::text, authorization_digest FROM"
            " fg_release_authority.releases WHERE database_id = :d"
            " AND state = 'executing'"
        ),
        {"d": database_id},
    ).first()
    return DatabaseEvidence(
        head,
        tuple(policies),
        frozenset(revocations),
        row[0] if row else None,
        row[1] if row else None,
    )


# ---------------------------------------------------------------------------
# Assessment
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ContinuityContext:
    scope: AnchorScope
    anchor: Any
    production: bool
    retention_policy_id: str
    max_records: int = DEFAULT_MAX_RECORDS


def scope_for(
    environment: str, service: str, database_id: str, register_id: str | None
) -> AnchorScope | None:
    if register_id is None or not IDENT_RE.match(register_id):
        return None
    try:
        return AnchorScope(environment, service, database_id, register_id)
    except ReleaseAuthorityError:
        return None


def assessment(
    cc: ContinuityContext,
    *,
    database: DatabaseEvidence | AuthorityUnavailable,
    ledger: VerifiedLedger | LedgerEvidenceInvalid | AuthorityUnavailable,
    register: Any,
    recovery: RecoveryAuthorizationEvidence | None = None,
) -> RecoveryAssessment:
    """Read the register and the anchor (outside any database lock) and
    assess. Provider failures become unavailable evidence, never exceptions."""
    reg_ev: RegisterEvidence | AuthorityUnavailable
    try:
        reg_ev = RegisterEvidence(
            register.head(cc.scope.database_id),
            register.security_state(cc.scope.database_id),
        )
    except Exception:  # noqa: BLE001 - provider failure is unavailability
        reg_ev = AuthorityUnavailable("register_unavailable")
    read = read_records(cc.anchor, cc.scope, cc.max_records)
    return assess(
        ReconciliationInputs(
            scope=cc.scope,
            production=cc.production,
            expected_retention_policy_id=cc.retention_policy_id,
            anchor_provider=_safe_identity(cc.anchor),
            anchor=read,
            database=database,
            register=reg_ev,
            recovery_authorization=recovery,
            max_records=cc.max_records,
            ledger=ledger,
        )
    )
