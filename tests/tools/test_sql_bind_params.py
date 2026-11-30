"""FG-FA-SCAN-AUTH-PG-BIND-001 — the application SQL bind-parameter guard."""

from __future__ import annotations

import textwrap

import pytest

from tools.ci.check_sql_bind_params import run, scan_source


def _scan(src: str) -> list[str]:
    return scan_source(textwrap.dedent(src), "api/x.py")


@pytest.mark.parametrize(
    "src",
    [
        # the confirmed route pattern, through the alias the routes used
        """
        from sqlalchemy import text as _text
        def route(db):
            db.execute(_text("SELECT 1 FROM t WHERE id = :auth_id::uuid"), {})
        """,
        # implicit string concatenation across lines
        """
        from sqlalchemy import text
        def route(db):
            db.execute(text("INSERT INTO t (a) "
                            "VALUES (:targets::jsonb)"), {})
        """,
        # sqlalchemy module alias
        """
        import sqlalchemy as sa
        def route(db):
            db.execute(sa.text("UPDATE t SET e = :e::timestamptz"), {})
        """,
        # module-level SQL constant handed to text()
        """
        from sqlalchemy import text
        _SQL = "SELECT 1 FROM t WHERE (:tenant_id IS NULL OR tenant_id = :tenant_id)"
        def f(db):
            db.execute(text(_SQL), {})
        """,
        # IS NOT NULL is equally untyped
        """
        from sqlalchemy import text
        def f(db):
            db.execute(text("SELECT 1 WHERE :x IS NOT NULL"), {})
        """,
    ],
)
def test_confirmed_defect_patterns_are_reported(src: str) -> None:
    findings = _scan(src)
    assert len(findings) == 1, findings
    assert findings[0].startswith("api/x.py:")


@pytest.mark.parametrize(
    "src",
    [
        # the repaired forms
        """
        from sqlalchemy import text
        def f(db):
            db.execute(text("SELECT 1 FROM t WHERE id = CAST(:a AS uuid)"
                            " AND (CAST(:t AS TEXT) IS NULL OR t = :t)"), {})
        """,
        # PostgreSQL casts on columns and literals are legitimate
        """
        from sqlalchemy import text
        def f(db):
            db.execute(text("SELECT id::text, '[]'::jsonb, NOW()::date FROM t"
                            " WHERE col IS NULL AND x = :x"), {})
        """,
        # not SQL handed to text(): docstrings, comments, other strings
        '''
        from sqlalchemy import text
        def f(db):
            """Never write :auth_id::uuid or :p IS NULL."""
            # :auth_id::uuid
            message = "use :auth_id::uuid"
            db.execute(text("SELECT 1"), {})
        ''',
        # a file that never imports sqlalchemy.text
        """
        def text(s): return s
        text(":a::uuid")
        """,
    ],
)
def test_legitimate_sql_is_not_reported(src: str) -> None:
    assert _scan(src) == []


def test_findings_name_file_line_and_function() -> None:
    (finding,) = _scan(
        """
        from sqlalchemy import text as _text
        def activate_scan_authorization(db):
            db.execute(_text("SELECT 1 WHERE id = :auth_id::uuid"), {})
        """
    )
    assert (
        "api/x.py:4 activate_scan_authorization: PARAM_CAST ':auth_id::uuid'" in finding
    )
    assert "CAST(:auth_id AS <type>)" in finding


def test_repository_is_clean() -> None:
    assert run() == []


# The defective statements as they were on 36517400f (main before this repair),
# verbatim: the five scan-authorization routes and IdentityResolver.
_PRE_REPAIR_ROUTES = """
from sqlalchemy import text as _text

def create_scan_authorization(db):
    db.execute(_text(
        "VALUES (:tenant_id, :engagement_id::uuid, :auth_ref, :auth_type, "
        "        :targets::jsonb, 'draft', :expires_at::timestamptz, "
        "        :effective_from::timestamptz, "
        "        CAST(:customer_receipt_id AS uuid)) "
    ))

def activate_scan_authorization(db):
    db.execute(_text(
        "WHERE id = :auth_id::uuid AND tenant_id = :tenant_id "
        "  AND engagement_id = :engagement_id::uuid"
    ))
    db.execute(_text(
        "    effective_from = COALESCE(:effective_from::timestamptz, NOW()), "
        "WHERE id = :auth_id::uuid "
        "  AND engagement_id = :engagement_id::uuid "
    ))

def revoke_scan_authorization(db):
    db.execute(_text(
        "WHERE id = :auth_id::uuid "
        "  AND engagement_id = :engagement_id::uuid "
    ))

def list_scan_authorizations(db):
    db.execute(_text(
        "WHERE tenant_id = :tenant_id AND engagement_id = :engagement_id::uuid "
    ))

def get_effective_scan_authorization_status(db):
    db.execute(_text(
        "WHERE tenant_id = :tid AND engagement_id = :eid::uuid "
    ))
"""

_PRE_REPAIR_RESOLVER = """
from sqlalchemy import text

_RESOLVE_SQL = text(
    \"\"\"
    SELECT id FROM tenant_users
    WHERE identity_subject = :subject
      AND (:tenant_id IS NULL OR tenant_id = :tenant_id)
    \"\"\"
)
"""


def test_guard_reports_every_defect_in_the_pre_repair_sources() -> None:
    routes = scan_source(_PRE_REPAIR_ROUTES, "api/field_assessment.py")
    assert len(routes) == 13
    assert {f.split(" ")[1] for f in routes} == {
        "create_scan_authorization:",
        "activate_scan_authorization:",
        "revoke_scan_authorization:",
        "list_scan_authorizations:",
        "get_effective_scan_authorization_status:",
    }
    (resolver,) = scan_source(
        _PRE_REPAIR_RESOLVER, "services/identity_resolver/service.py"
    )
    assert "UNTYPED_NULL_PARAM ':tenant_id IS NULL'" in resolver
