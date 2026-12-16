"""FG-C1-INVITATION-APPROVAL-AUTHORITY-REPAIR-001 — approval routes on PostgreSQL.

Runs on the restricted-role harness (tests/pg_runtime_support.py): the app is
served on a NOSUPERUSER / NOBYPASSRLS / NOINHERIT role that owns no table, so
``tenant_invitations`` FORCE ROW LEVEL SECURITY applies to every request.

Proves:
  * request-approval / approve / reject-approval resolve the invitation under
    forced RLS (tenant-first lookup), and another tenant's invitation is the
    same 404 as a missing one;
  * concurrent approvals on one invitation: exactly one succeeds;
  * a reject racing an accept is serialized by the row lock: never both, and
    no binding after a committed rejection.

Skips without FG_DB_URL (PostgreSQL); fails when FG_EXPECT_PG_MAJOR is set.
All tenants, identities and tokens are synthetic.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any

import pytest

_ADMIN = "/admin/identity/invitations"
EMAIL = "pg-invitee@example.com"


@pytest.fixture(scope="module")
def pg() -> Iterator[SimpleNamespace]:
    from tests.pg_runtime_support import restricted_runtime

    with restricted_runtime("iaa") as ns:
        from api.auth_scopes import mint_key

        ns.admin_key = {
            w: ns.as_owner(
                mint_key,
                "admin:read",
                "admin:write",
                "governance:read",
                tenant_id=t,
                ttl_seconds=3600,
            )
            for w, t in ns.tenants.items()
        }
        yield ns


def _owner_exec(pg: SimpleNamespace, sql: str, **params: Any) -> None:
    """Synthetic seeding on the owner connection (committed)."""
    from sqlalchemy import text

    with pg.su.begin() as conn:
        conn.execute(text(sql), params)


def _seed(pg: SimpleNamespace, w: str, *, state: str = "pending", **over: Any):
    from api.identity.workforce_token import generate

    raw, fp = generate()
    inv_id = str(uuid.uuid4())
    tenant = pg.tenants[w]
    email = over.get("email") or f"{uuid.uuid4().hex[:8]}-{EMAIL}"
    now = datetime.now(timezone.utc)
    _owner_exec(
        pg,
        "INSERT INTO tenant_invitations (id, tenant_id, email, normalized_email, role,"
        " status, identity_mode_at_invite, expires_at, acceptance_token_hash,"
        " approval_required, approval_state, approved_by_user_id, approved_at,"
        " created_by_user_id, created_at, updated_at) VALUES (:id, :t, :e, :e, 'user',"
        " 'pending', 'managed', :exp, :fp, true, :st, :ab, :aa, 'creator-x', :now, :now)",
        id=inv_id,
        t=tenant,
        e=email,
        exp=now + timedelta(hours=72),
        fp=fp,
        st=state,
        ab="approver-1" if state == "approved" else None,
        aa=now if state == "approved" else None,
        now=now,
    )
    _owner_exec(
        pg,
        "INSERT INTO tenant_users (id, tenant_id, email, display_name, role, active,"
        " identity_binding_status, created_at, updated_at) VALUES (:id, :t, :e, :e,"
        " 'user', true, 'unbound', :now, :now)",
        id=str(uuid.uuid4()),
        t=tenant,
        e=email,
        now=now,
    )
    return inv_id, raw, email


def _row(pg: SimpleNamespace, inv_id: str) -> dict[str, Any]:
    rows = pg.owner_sql(
        "SELECT status, approval_state, approved_by_user_id, acceptance_token_hash"
        " FROM tenant_invitations WHERE id = :i",
        i=inv_id,
    )
    return dict(rows[0]._mapping)


def _binding(pg: SimpleNamespace, w: str, email: str) -> str:
    return pg.owner_sql(
        "SELECT identity_binding_status FROM tenant_users WHERE tenant_id=:t AND email=:e",
        t=pg.tenants[w],
        e=email,
    )[0][0]


def _admin(pg: SimpleNamespace, w: str, actor: str | None = None):
    headers = {"X-API-Key": pg.admin_key[w]}
    if actor:
        headers["X-Test-Human-Actor"] = actor
    return pg.client(**headers)


def _accept(pg: SimpleNamespace, raw: str, email: str):
    return pg.client().post(
        f"/identity/invitations/{raw}/accept",
        headers={
            "X-FG-Named-User-Email": email,
            "X-FG-Named-User-Email-Verified": "true",
            "X-FG-Named-User-Sub": f"auth0|syn-{uuid.uuid4().hex[:8]}",
        },
    )


def test_runtime_role_is_restricted(pg: SimpleNamespace) -> None:
    flags = pg.owner_sql(
        "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = :r", r=pg.role
    )
    assert flags == [(False, False)]
    forced = pg.owner_sql(
        "SELECT relrowsecurity, relforcerowsecurity FROM pg_class"
        " WHERE relname = 'tenant_invitations'"
    )
    assert forced == [(True, True)]


def test_approval_routes_resolve_under_forced_rls_restricted_role(
    pg: SimpleNamespace,
) -> None:
    inv_id, raw, email = _seed(pg, "A", state="not_required")
    c = _admin(pg, "A", "auth0|pg-ta-approver|tenant_admin")
    r = c.post(f"{_ADMIN}/{inv_id}/request-approval", json={})
    assert r.status_code == 200, r.text
    r = c.post(f"{_ADMIN}/{inv_id}/approve", json={})
    assert r.status_code == 200, r.text
    assert _row(pg, inv_id)["approved_by_user_id"] == "auth0|pg-ta-approver"
    assert _accept(pg, raw, email).status_code == 200
    assert _binding(pg, "A", email) == "bound"

    rej_id, rej_raw, rej_email = _seed(pg, "A")
    r = c.post(f"{_ADMIN}/{rej_id}/reject-approval", json={})
    assert r.status_code == 200, r.text
    row = _row(pg, rej_id)
    assert (row["status"], row["approval_state"]) == ("revoked", "rejected")
    assert row["acceptance_token_hash"] is None
    assert _accept(pg, rej_raw, rej_email).status_code == 404


@pytest.mark.parametrize("action", ["request-approval", "approve", "reject-approval"])
def test_cross_tenant_is_uniform_404_under_rls(
    pg: SimpleNamespace, action: str
) -> None:
    state = "not_required" if action == "request-approval" else "pending"
    inv_id, _raw, _email = _seed(pg, "B", state=state)
    before = _row(pg, inv_id)
    c = _admin(pg, "A")
    r = c.post(f"{_ADMIN}/{inv_id}/{action}", json={})
    missing = c.post(f"{_ADMIN}/{uuid.uuid4()}/{action}", json={})
    assert r.status_code == 404, r.text
    assert r.json() == missing.json()
    assert _row(pg, inv_id) == before


def _hold_row_lock_then_race(pg: SimpleNamespace, inv_id: str, calls: list) -> list:
    """Block every call on an owner-held row lock, then release them together."""
    from sqlalchemy import text

    results: list[Any] = [None] * len(calls)
    with pg.su.connect() as conn:
        trans = conn.begin()
        conn.execute(
            text("SELECT id FROM tenant_invitations WHERE id = :i FOR UPDATE"),
            {"i": inv_id},
        )

        def _run(i: int) -> None:
            results[i] = calls[i]()

        threads = [threading.Thread(target=_run, args=(i,)) for i in range(len(calls))]
        for th in threads:
            th.start()
        # Let every request reach the lock before releasing it.
        threading.Event().wait(1.5)
        trans.rollback()
        for th in threads:
            th.join(timeout=60)
    return results


def test_concurrent_approvals_exactly_one_wins(pg: SimpleNamespace) -> None:
    inv_id, _raw, _email = _seed(pg, "A")
    c = _admin(pg, "A")
    calls = [lambda: c.post(f"{_ADMIN}/{inv_id}/approve", json={}) for _ in range(4)]
    codes = sorted(r.status_code for r in _hold_row_lock_then_race(pg, inv_id, calls))
    assert codes == [200, 409, 409, 409], codes
    approved = pg.owner_sql(
        "SELECT count(*) FROM tenant_identity_audit_events"
        " WHERE invitation_id = :i AND event_type = 'tenant.invite.approved'",
        i=inv_id,
    )[0][0]
    assert approved == 1


def test_concurrent_reject_and_accept_serialized_no_bind_after_reject(
    pg: SimpleNamespace,
) -> None:
    inv_id, raw, email = _seed(pg, "A", state="approved")
    c = _admin(pg, "A")
    calls = [
        lambda: c.post(f"{_ADMIN}/{inv_id}/reject-approval", json={}),
        lambda: _accept(pg, raw, email),
    ]
    reject, accept = _hold_row_lock_then_race(pg, inv_id, calls)
    assert not (reject.status_code == 200 and accept.status_code == 200)
    row = _row(pg, inv_id)
    bound = _binding(pg, "A", email)
    if reject.status_code == 200:
        assert accept.status_code in {403, 404}, accept.text
        assert (row["status"], row["approval_state"]) == ("revoked", "rejected")
        assert bound == "unbound"
    else:
        assert accept.status_code == 200, accept.text
        assert reject.status_code == 409, reject.text
        assert (row["status"], row["approval_state"]) == ("bound", "approved")
        assert bound == "bound"
