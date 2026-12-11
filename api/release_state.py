"""Release authority database state (FG-PRODUCTION-RELEASE-AUTHORITY-001B).

Read-only measurements and the durable state helpers used by
``api.schema_migrator``:

* ``database_identity``: ``sha256("FG-DATABASE-ID/v1" | system_identifier |
  datname)``. A TEMPLATE clone (other name) or another cluster (other system
  identifier) is a different target; a physical restore of the same database
  is the same target, which is why replay across restores needs the external
  register below.
* ``ledger_fingerprint`` (v1): the applied migration versions.
* ``schema_fingerprint`` (v1): the security-relevant catalog of the schemas
  ``public`` and ``fg_release_authority`` (relations, columns, defaults,
  indexes, constraints, RLS flags, policies, triggers, functions incl.
  SECURITY DEFINER and configuration, ownership, ACLs, default ACLs, schema
  ACLs, extensions, attributes and memberships of the roles involved). No row
  data, no passwords; function bodies and configuration are hashed, never
  exported. A fingerprint proves byte-identical catalog state within its
  scope, not semantic equivalence beyond it.
* ``authority_state``: ``absent`` (no schema), ``empty`` (0214 applied, not
  bootstrapped) or ``governed`` (a trust policy is recorded). Governance is
  anchored in the database, not in configuration.
* ``ReplayRegister``: the external, restore-independent single-use and
  trust-continuity authority (contract only; no production implementation
  exists yet — Stage C). 001B.1: the register is the security-effective
  authority for the trust-policy chain and revocations; the database holds a
  replica that must equal it (``security_continuity``).
* ``ungoverned_change_refusal`` (001B.1): who may change a never-bootstrapped
  database without authorization — a declared non-production process or a
  database its creator declared disposable; every other target is
  production-capable and governed even before bootstrap.
* ``authority_conformance`` (001B.1): structural identity of an existing
  empty authority schema with the verified 0214 before it is adopted.
* ``GovernedExecution``: the in-process capability that lets
  ``apply_migrations`` / ``construct_schema`` change a governed database.
"""

from __future__ import annotations

import contextlib
import hashlib
import re
import uuid
import weakref
from dataclasses import dataclass
from typing import Any, Iterator, Protocol, Sequence

from sqlalchemy import text

from api.release_protocol import ReleaseAuthorityError

AUTHORITY_SCHEMA = "fg_release_authority"
SCOPE_SCHEMAS = ("public", AUTHORITY_SCHEMA)


def database_identity(conn: Any) -> str:
    row = conn.execute(
        text(
            "SELECT (SELECT system_identifier FROM pg_control_system())::text, current_database()"
        )
    ).one()
    return (
        "sha256:"
        + hashlib.sha256(f"FG-DATABASE-ID/v1\n{row[0]}\n{row[1]}".encode()).hexdigest()
    )


def applied_versions(conn: Any) -> list[str]:
    if (
        conn.execute(text("SELECT to_regclass('public.schema_migrations')")).scalar()
        is None
    ):
        return []
    return sorted(
        r[0] for r in conn.execute(text("SELECT version FROM schema_migrations"))
    )


def ledger_fingerprint(versions: list[str]) -> str:
    body = "FG-LEDGER-FINGERPRINT/v1\n" + "\n".join(sorted(versions))
    return "sha256:" + hashlib.sha256(body.encode()).hexdigest()


_SCHEMA_SQL = text(
    r"""
WITH scope AS (SELECT oid, nspname FROM pg_namespace WHERE nspname = ANY(:schemas)),
owners AS (
  SELECT DISTINCT c.relowner AS r FROM pg_class c JOIN scope s ON s.oid = c.relnamespace
  UNION SELECT p.proowner FROM pg_proc p JOIN scope s ON s.oid = p.pronamespace
  UNION SELECT n.nspowner FROM pg_namespace n JOIN scope s ON s.oid = n.oid
  UNION SELECT oid FROM pg_roles WHERE rolname = :runtime_role
)
SELECT 'rel|' || s.nspname || '.' || c.relname || '|' || c.relkind::text || '|' || pg_get_userbyid(c.relowner)
       || '|' || c.relrowsecurity || '|' || c.relforcerowsecurity || '|' || coalesce(c.relacl::text, '')
  FROM pg_class c JOIN scope s ON s.oid = c.relnamespace
UNION ALL
SELECT 'col|' || s.nspname || '.' || c.relname || '|' || a.attname || '|' || format_type(a.atttypid, a.atttypmod)
       || '|' || a.attnotnull || '|' || coalesce(pg_get_expr(d.adbin, d.adrelid), '') || '|' || a.attidentity::text
       || '|' || a.attgenerated::text || '|' || coalesce(a.attacl::text, '')
  FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN scope s ON s.oid = c.relnamespace
  LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
 WHERE a.attnum > 0 AND NOT a.attisdropped AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
UNION ALL
SELECT 'idx|' || pg_get_indexdef(i.indexrelid) || '|' || i.indisvalid
  FROM pg_index i JOIN pg_class c ON c.oid = i.indrelid JOIN scope s ON s.oid = c.relnamespace
UNION ALL
SELECT 'con|' || s.nspname || '.' || coalesce(c.relname, '') || '|' || k.conname || '|' || pg_get_constraintdef(k.oid)
       || '|' || k.convalidated
  FROM pg_constraint k JOIN scope s ON s.oid = k.connamespace LEFT JOIN pg_class c ON c.oid = k.conrelid
UNION ALL
SELECT 'pol|' || schemaname || '.' || tablename || '|' || policyname || '|' || permissive || '|'
       || array_to_string(roles, ',') || '|' || cmd || '|' || coalesce(qual, '') || '|' || coalesce(with_check, '')
  FROM pg_policies WHERE schemaname = ANY(:schemas)
UNION ALL
SELECT 'trg|' || s.nspname || '.' || c.relname || '|' || t.tgname || '|' || pg_get_triggerdef(t.oid) || '|' || t.tgenabled::text
  FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN scope s ON s.oid = c.relnamespace
 WHERE NOT t.tgisinternal
UNION ALL
SELECT 'fn|' || s.nspname || '.' || p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')|'
       || pg_get_function_result(p.oid) || '|' || encode(sha256(convert_to(coalesce(p.prosrc, ''), 'UTF8')), 'hex')
       || '|' || p.prosecdef || '|' || p.provolatile::text || '|' || l.lanname || '|' || pg_get_userbyid(p.proowner)
       || '|' || coalesce(p.proacl::text, '') || '|'
       || encode(sha256(convert_to(coalesce(array_to_string(p.proconfig, ','), ''), 'UTF8')), 'hex')
  FROM pg_proc p JOIN scope s ON s.oid = p.pronamespace JOIN pg_language l ON l.oid = p.prolang
UNION ALL
SELECT 'nsp|' || n.nspname || '|' || pg_get_userbyid(n.nspowner) || '|' || coalesce(n.nspacl::text, '')
  FROM pg_namespace n JOIN scope s ON s.oid = n.oid
UNION ALL
SELECT 'dacl|' || coalesce(s.nspname, '*') || '|' || pg_get_userbyid(d.defaclrole) || '|' || d.defaclobjtype::text
       || '|' || coalesce(d.defaclacl::text, '')
  FROM pg_default_acl d LEFT JOIN pg_namespace s ON s.oid = d.defaclnamespace
 WHERE d.defaclnamespace = 0 OR s.nspname = ANY(:schemas)
UNION ALL
SELECT 'ext|' || e.extname || '|' || e.extversion || '|' || n.nspname
  FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace
UNION ALL
SELECT 'role|' || r.rolname || '|' || r.rolsuper || '|' || r.rolbypassrls || '|' || r.rolcreaterole
       || '|' || r.rolcreatedb || '|' || r.rolcanlogin || '|' || r.rolinherit
  FROM pg_roles r JOIN owners o ON o.r = r.oid
UNION ALL
SELECT 'mem|' || pg_get_userbyid(m.roleid) || '>' || pg_get_userbyid(m.member) || '|' || m.admin_option
  FROM pg_auth_members m WHERE m.member IN (SELECT r FROM owners) OR m.roleid IN (SELECT r FROM owners)
"""
)


def schema_fingerprint(conn: Any, runtime_role: str) -> str:
    rows = sorted(
        r[0]
        for r in conn.execute(
            _SCHEMA_SQL, {"schemas": list(SCOPE_SCHEMAS), "runtime_role": runtime_role}
        )
    )
    body = "FG-SCHEMA-FINGERPRINT/v1\n" + "\n".join(rows)
    return "sha256:" + hashlib.sha256(body.encode()).hexdigest()


ABSENT, EMPTY, GOVERNED, UNKNOWN = "absent", "empty", "governed", "unknown"


def authority_state(conn: Any) -> str:
    """absent | empty | governed; ``unknown`` when the connected role cannot
    read the authority schema (callers treat unknown as governed)."""
    if (
        conn.execute(
            text("SELECT to_regnamespace(:s)"), {"s": AUTHORITY_SCHEMA}
        ).scalar()
        is None
    ):
        return ABSENT
    if not conn.execute(
        text("SELECT has_schema_privilege(current_user, :s, 'USAGE')"),
        {"s": AUTHORITY_SCHEMA},
    ).scalar():
        return UNKNOWN
    if (
        conn.execute(
            text("SELECT to_regclass('fg_release_authority.trust_policies')")
        ).scalar()
        is None
    ):
        return EMPTY
    if conn.execute(
        text("SELECT EXISTS (SELECT 1 FROM fg_release_authority.trust_policies)")
    ).scalar():
        return GOVERNED
    return EMPTY


def authority_row_counts(conn: Any) -> int:
    return int(
        conn.execute(
            text(
                "SELECT (SELECT count(*) FROM fg_release_authority.trust_policies)"
                " + (SELECT count(*) FROM fg_release_authority.releases)"
                " + (SELECT count(*) FROM fg_release_authority.receipts)"
                " + (SELECT count(*) FROM fg_release_authority.revocations)"
            )
        ).scalar()
    )


@dataclass(frozen=True)
class ChainHead:
    sequence: int
    receipt_digest: str | None


def database_chain_head(conn: Any) -> ChainHead:
    row = conn.execute(
        text(
            "SELECT sequence, receipt_digest FROM fg_release_authority.receipts ORDER BY sequence DESC LIMIT 1"
        )
    ).first()
    return ChainHead(0, None) if row is None else ChainHead(int(row[0]), row[1])


def active_policy_document(conn: Any) -> dict[str, Any]:
    row = conn.execute(
        text(
            "SELECT document FROM fg_release_authority.trust_policies ORDER BY policy_version DESC LIMIT 1"
        )
    ).first()
    if row is None:
        raise ReleaseAuthorityError("bootstrap_required")
    return dict(row[0])


def revoked_signers(conn: Any, now: Any) -> frozenset[str]:
    rows = conn.execute(
        text(
            "SELECT subject FROM fg_release_authority.revocations WHERE kind = 'signer' AND effective_at <= :now"
        ),
        {"now": now},
    )
    return frozenset(r[0] for r in rows)


def release_revoked(conn: Any, release_id: str) -> bool:
    return bool(
        conn.execute(
            text(
                "SELECT EXISTS (SELECT 1 FROM fg_release_authority.revocations WHERE kind = 'release' AND subject = :r)"
            ),
            {"r": release_id},
        ).scalar()
    )


def executing_release(conn: Any, database_id: str) -> str | None:
    row = conn.execute(
        text(
            "SELECT release_id::text FROM fg_release_authority.releases WHERE database_id = :d AND state = 'executing'"
        ),
        {"d": database_id},
    ).first()
    return None if row is None else row[0]


def release_known(conn: Any, release_id: str, authorization_digest: str) -> bool:
    return bool(
        conn.execute(
            text(
                "SELECT EXISTS (SELECT 1 FROM fg_release_authority.releases"
                " WHERE release_id = CAST(:r AS uuid) OR authorization_digest = :a)"
            ),
            {"r": release_id, "a": authorization_digest},
        ).scalar()
    )


def db_clock(conn: Any) -> Any:
    return conn.execute(text("SELECT clock_timestamp()")).scalar()


# ---------------------------------------------------------------------------
# External replay register (contract)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RegisterHead:
    sequence: int
    receipt_digest: str | None
    pending_release_id: str | None
    epoch: int
    pending_authorization_digest: str | None = None
    security_epoch: int = 0


@dataclass(frozen=True)
class SecurityState:
    """The external, restore-independent security high-water mark of one
    database (001B.1): the signed trust-policy chain (bootstrap policy first)
    and every signed revocation, as the register recorded them. The register
    is the security-effective authority; the database holds a replica that
    must equal it before anything is admitted."""

    epoch: int
    policies: tuple[dict[str, Any], ...]
    revocations: tuple[dict[str, Any], ...]

    @property
    def policy_digests(self) -> list[str]:
        from api.release_protocol import TRUST_POLICY, digest

        return [digest(TRUST_POLICY, d["payload"]) for d in self.policies]

    @property
    def revocation_digests(self) -> frozenset[str]:
        from api.release_protocol import REVOCATION, digest

        return frozenset(digest(REVOCATION, d["payload"]) for d in self.revocations)

    @property
    def digest(self) -> str:
        from api.release_protocol import security_state_digest

        return security_state_digest(self.policy_digests, self.revocation_digests)


class ReplayRegister(Protocol):
    """Restore-independent single-use and trust-continuity authority, outside
    the governed database. Required semantics (all atomic, compare-and-set):

    * ``reserve``: refuses a release id ever reserved anywhere
      (``release_replayed``), a revoked id (``release_revoked``), a database
      with a pending reservation (``recovery_required``), whose recorded
      sequence differs from ``expected_sequence`` (``restore_detected``) or
      whose security epoch differs from ``expected_security_epoch``
      (``security_state_changed``).
    * ``finalize``: only for the pending release, at exactly sequence + 1.
    * ``revoke``: future reservations of the id are refused.
    * ``recover``: resolves a pending reservation (``mark_failed``) or adopts
      a restored database head (``accept_restored_state``, new epoch); never
      makes a consumed id reusable and NEVER changes the security state.
    * ``security_state``: the recorded chain, revocations and security epoch.
    * ``advance_security``: appends one signed trust policy or revocation
      when the security epoch equals ``expected_epoch`` (else
      ``security_state_conflict``); recording a document already recorded is
      idempotent (a retry after a lost response). Monotonic: nothing is ever
      removed, and no operation resets a database's security state.
    """

    def head(self, database_id: str) -> RegisterHead: ...

    def reserve(
        self,
        *,
        database_id: str,
        release_id: str,
        authorization_digest: str,
        expected_sequence: int,
        expected_security_epoch: int,
    ) -> None: ...

    def security_state(self, database_id: str) -> SecurityState: ...

    def advance_security(
        self,
        *,
        database_id: str,
        expected_epoch: int,
        kind: str,
        document: dict[str, Any],
    ) -> int: ...

    def finalize(
        self,
        *,
        database_id: str,
        release_id: str,
        sequence: int,
        receipt_digest: str,
        outcome: str,
    ) -> None: ...

    def revoke(self, *, release_id: str) -> None: ...

    def recover(
        self,
        *,
        database_id: str,
        release_id: str,
        action: str,
        sequence: int,
        receipt_digest: str | None,
    ) -> None: ...


class UnavailableReplayRegister:
    """The only register the command line constructs in Stage B: production
    has no restore-independent replay authority yet (Stage C), so every
    governed mutation fails closed with ``replay_authority_unavailable``."""

    def _no(self, *a: Any, **k: Any) -> Any:
        raise ReleaseAuthorityError("replay_authority_unavailable")

    head = reserve = finalize = revoke = recover = _no  # type: ignore[assignment]
    security_state = advance_security = _no  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# Trust continuity (001B.1): the database security state versus the register
# ---------------------------------------------------------------------------


def database_security_state(conn: Any) -> tuple[list[str], frozenset[str]]:
    """(trust policy digests in version order, revocation document digests)."""
    policies = [
        r[0]
        for r in conn.execute(
            text(
                "SELECT policy_digest FROM fg_release_authority.trust_policies"
                " ORDER BY policy_version"
            )
        )
    ]
    revocations = frozenset(
        r[0]
        for r in conn.execute(
            text("SELECT document_digest FROM fg_release_authority.revocations")
        )
    )
    return policies, revocations


def security_continuity(
    conn: Any,
    register: Any,
    database_id: str,
    *,
    allow_register_ahead_by: str | None = None,
) -> SecurityState:
    """Refuse unless the database security state equals the register's.

    * register has documents the database lacks (a database restore, or a
      register-first transition whose database step did not complete):
      ``revocation_rollback_detected`` / ``trust_policy_rollback_detected`` —
      repaired only by ``--reconcile``, which re-records the register's signed
      documents; recovery cannot accept the older state.
    * the database has documents the register lacks, or no register security
      state exists for a governed database: ``security_authority_conflict`` /
      ``security_authority_missing`` — the external authority was reset,
      rolled back or bypassed; no automatic repair exists.

    ``allow_register_ahead_by`` admits exactly one register-recorded trust
    policy the database does not hold yet (the trust update being applied).
    """
    try:
        sec = register.security_state(database_id)
    except ReleaseAuthorityError:
        raise
    except Exception:
        raise ReleaseAuthorityError("replay_authority_unavailable") from None
    db_policies, db_revocations = database_security_state(conn)
    code = security_comparison(
        db_policies,
        db_revocations,
        sec.policy_digests,
        sec.revocation_digests,
        allow_register_ahead_by=allow_register_ahead_by,
    )
    if code is not None:
        raise ReleaseAuthorityError(code)
    return sec


def security_comparison(
    db_policies: list[str],
    db_revocations: frozenset[str],
    reg_policies: list[str],
    reg_revocations: frozenset[str],
    *,
    allow_register_ahead_by: str | None = None,
) -> str | None:
    """The pure decision of ``security_continuity`` (C2.2 reuses it for
    recovery reconciliation): None when the database replica equals the
    register, else the refusal code. Order of checks is part of the
    contract."""
    if not reg_policies:
        return "security_authority_missing"
    if db_revocations - reg_revocations or (
        reg_policies[: len(db_policies)] != db_policies
    ):
        return "security_authority_conflict"
    if reg_revocations - db_revocations:
        return "revocation_rollback_detected"
    ahead = reg_policies[len(db_policies) :]
    if ahead and ahead != [allow_register_ahead_by]:
        return "trust_policy_rollback_detected"
    return None


def register_revoked(sec: SecurityState) -> tuple[frozenset[str], frozenset[str]]:
    """(revoked signer key ids, revoked release ids) the register holds."""
    signers: set[str] = set()
    releases: set[str] = set()
    for d in sec.revocations:
        (signers if d["payload"]["kind"] == "signer" else releases).add(
            d["payload"]["subject"]
        )
    return frozenset(signers), frozenset(releases)


# ---------------------------------------------------------------------------
# Ungoverned (pre-bootstrap) schema change: who may construct a database
# ---------------------------------------------------------------------------

# FG_ENV values that declare a non-production process. Anything else,
# including an unset FG_ENV, is production-capable.
NON_PRODUCTION_ENVIRONMENTS = frozenset(
    {"dev", "development", "local", "test", "testing", "ci"}
)
# A disposable database is declared by whoever created it, on the database
# itself (COMMENT ON DATABASE <db> IS '<marker>'; owner or superuser only).
# Application code never writes it. A production database never carries it.
DISPOSABLE_DATABASE_MARKER = "frostgate:disposable-database/v1"


def disposable_database(conn: Any) -> bool:
    return (
        conn.execute(
            text(
                "SELECT shobj_description(d.oid, 'pg_database') FROM pg_database d"
                " WHERE d.datname = current_database()"
            )
        ).scalar()
        == DISPOSABLE_DATABASE_MARKER
    )


def ungoverned_change_refusal(conn: Any, env: Any) -> str | None:
    """Why an ungoverned schema change of this database is refused, or None.

    Governed (or unreadable) authority: always refused. Never-bootstrapped:
    permitted only for a declared non-production process (FG_ENV) or a
    database declared disposable by its creator; every other target is
    production-capable and needs the governed migrator even before
    bootstrap. FG_ENV alone never makes a production-capable process
    permitted: an unset or unknown value is production-capable."""
    if authority_state(conn) in (GOVERNED, UNKNOWN):
        return "governed_authority_required"
    if (env.get("FG_ENV") or "").strip().lower() in NON_PRODUCTION_ENVIRONMENTS:
        return None
    if disposable_database(conn):
        return None
    return "production_target_requires_governance"


# ---------------------------------------------------------------------------
# Authority schema conformance (bootstrap adoption of an existing schema)
# ---------------------------------------------------------------------------

_REFERENCE_SCHEMA = "fgra_conformance_ref"

_CONFORMANCE_SQL = text(
    r"""
WITH s AS (SELECT oid, nspname FROM pg_namespace WHERE nspname = :schema)
SELECT 'nsp|' || pg_get_userbyid(n.nspowner) || '|' || coalesce(n.nspacl::text, '')
  FROM pg_namespace n JOIN s ON s.oid = n.oid
UNION ALL
SELECT 'rel|' || c.relname || '|' || c.relkind::text || '|' || pg_get_userbyid(c.relowner)
       || '|' || c.relrowsecurity || '|' || c.relforcerowsecurity || '|' || coalesce(c.relacl::text, '')
  FROM pg_class c JOIN s ON s.oid = c.relnamespace
UNION ALL
SELECT 'col|' || c.relname || '|' || a.attname || '|' || format_type(a.atttypid, a.atttypmod)
       || '|' || a.attnotnull || '|' || coalesce(pg_get_expr(d.adbin, d.adrelid), '')
       || '|' || coalesce(a.attacl::text, '')
  FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN s ON s.oid = c.relnamespace
  LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
 WHERE a.attnum > 0 AND NOT a.attisdropped
UNION ALL
SELECT 'idx|' || pg_get_indexdef(i.indexrelid) || '|' || i.indisvalid
  FROM pg_index i JOIN pg_class c ON c.oid = i.indrelid JOIN s ON s.oid = c.relnamespace
UNION ALL
SELECT 'con|' || coalesce(c.relname, '') || '|' || k.conname || '|' || pg_get_constraintdef(k.oid)
       || '|' || k.convalidated
  FROM pg_constraint k JOIN s ON s.oid = k.connamespace LEFT JOIN pg_class c ON c.oid = k.conrelid
UNION ALL
SELECT 'trg|' || c.relname || '|' || t.tgname || '|' || pg_get_triggerdef(t.oid) || '|' || t.tgenabled::text
  FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN s ON s.oid = c.relnamespace
 WHERE NOT t.tgisinternal
UNION ALL
SELECT 'fn|' || p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')|'
       || encode(sha256(convert_to(coalesce(p.prosrc, ''), 'UTF8')), 'hex')
       || '|' || p.prosecdef || '|' || pg_get_userbyid(p.proowner) || '|' || coalesce(p.proacl::text, '')
       || '|' || coalesce(array_to_string(p.proconfig, ','), '')
  FROM pg_proc p JOIN s ON s.oid = p.pronamespace
UNION ALL
SELECT 'typ|' || t.typname || '|' || t.typtype::text
  FROM pg_type t JOIN s ON s.oid = t.typnamespace
 WHERE t.typrelid = 0 AND t.typelem = 0
UNION ALL
SELECT 'dacl|' || pg_get_userbyid(d.defaclrole) || '|' || d.defaclobjtype::text || '|'
       || coalesce(d.defaclacl::text, '')
  FROM pg_default_acl d JOIN s ON s.oid = d.defaclnamespace
"""
)


def _conformance_rows(conn: Any, schema: str, owner: str) -> list[str]:
    import re

    own = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(owner)}(?![A-Za-z0-9_])")
    sch = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(schema)}(?![A-Za-z0-9_])")
    return sorted(
        own.sub("<owner>", sch.sub("<schema>", r[0]))
        for r in conn.execute(_CONFORMANCE_SQL, {"schema": schema})
    )


# Migrations that define objects in the authority schema, in order. A
# database's reference schema is built from the ones it has applied.
AUTHORITY_MIGRATIONS = ("0214", "0219")


def authority_conformance(conn: Any, migration_sql: str | Sequence[str]) -> list[str]:
    """Compare an existing (empty) authority schema with a reference built
    from the verified authority migration bytes on the same server (0214, and
    0219 once applied: D8), in a savepoint that is rolled back. Objects, columns, defaults, constraints, indexes, triggers
    (and their enabled state), function bodies and settings, ownership (must
    be the migration identity), grants and default privileges must be
    identical. Returns the sanitized kinds of the differences (empty: OK)."""
    from api.db_migrations import _apply_sql

    sqls = [migration_sql] if isinstance(migration_sql, str) else list(migration_sql)
    owner = str(conn.execute(text("SELECT current_user")).scalar())
    with conn.begin_nested() as sp:
        for sql in sqls:
            # only the authority-schema objects: everything before the
            # migration's public.schema_compatibility declaration
            authority_sql = re.split(
                r"CREATE TABLE IF NOT EXISTS public\.schema_compatibility"
                r"|INSERT INTO public\.schema_compatibility",
                sql,
                maxsplit=1,
            )[0]
            _apply_sql(conn, authority_sql.replace(AUTHORITY_SCHEMA, _REFERENCE_SCHEMA))
        reference = _conformance_rows(conn, _REFERENCE_SCHEMA, owner)
        sp.rollback()
    actual = _conformance_rows(conn, AUTHORITY_SCHEMA, owner)
    diff = set(reference) ^ set(actual)
    return sorted({d.split("|", 1)[0] for d in diff})


@dataclass(frozen=True)
class VerifiedArtifact:
    repository: str
    commit: str
    artifact_digest: str
    method: str


class ArtifactIdentityVerifier(Protocol):
    """Independently established identity of the artifact this process runs
    from (e.g. a deployment controller that verified the OCI digest and its
    build attestation before starting the migrator). Never self-declared."""

    def verified_identity(self) -> VerifiedArtifact: ...


class UnavailableArtifactVerifier:
    def verified_identity(self) -> VerifiedArtifact:
        raise ReleaseAuthorityError("artifact_unverified")


# ---------------------------------------------------------------------------
# Governed execution capability
# ---------------------------------------------------------------------------


class GovernedExecution:
    """Proof, within this process, that an admitted authorization is being
    executed. Only ``governed_scope`` creates live instances."""

    def __init__(self, release_id: str, attempt_id: str) -> None:
        self.release_id = release_id
        self.attempt_id = attempt_id


_LIVE: "weakref.WeakSet[GovernedExecution]" = weakref.WeakSet()


@contextlib.contextmanager
def governed_scope(
    release_id: str, attempt_id: str | None = None
) -> Iterator[GovernedExecution]:
    token = GovernedExecution(release_id, attempt_id or str(uuid.uuid4()))
    _LIVE.add(token)
    try:
        yield token
    finally:
        _LIVE.discard(token)


def is_governed(token: object) -> bool:
    return isinstance(token, GovernedExecution) and token in _LIVE


def require_governance_for_change(conn: Any, token: object, env: Any) -> None:
    """Refuse an ungoverned schema change unless ``ungoverned_change_refusal``
    permits it. A role that cannot read the authority schema is treated as
    governed (fail closed); a production-capable target is governed even
    before bootstrap (001B.1)."""
    if is_governed(token):
        return
    code = ungoverned_change_refusal(conn, env)
    if code is not None:
        raise ReleaseAuthorityError(code)
