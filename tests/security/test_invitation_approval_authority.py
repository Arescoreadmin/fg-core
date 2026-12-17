"""FG-C1-INVITATION-APPROVAL-AUTHORITY-REPAIR-001 — invitation approval authority.

An invitation that requires approval (``approval_required``, a pending or
rejected ``approval_state``, or a tenant ``require_approval_*`` capability
flag) must not activate until it is approved by an authorised actor.

Contract verified here (synthetic tenants, identities and tokens only):
  * Acceptance is denied, with no side effect, unless the invitation is
    approved with attribution; ``approval_required`` false with no policy flag
    keeps meaning "no approval needed".
  * Acceptance preserves the recorded approver.
  * Approve and reject-approval apply the canonical delegation ceiling
    (``api.tenant_admin_authority``) to the invitation role and to every
    bindable membership row; ``platform.admin`` is exempt.
  * The approver is the authenticated actor; a differing body
    ``approver_user_id`` is refused (422). A tenant creator cannot approve its
    own invitation.
  * Rejection is terminal: the invitation is revoked and its token cleared;
    resend, public request-resend, request-approval and reissue cannot
    re-open it. Reissue carries the approval requirement forward as pending.
  * Approval routes are tenant-first: another tenant's invitation is a
    uniform 404 with no side effect.
  * QA / compliance roles (no ``user.invite``) cannot act on approvals.
  * A state change and its audit event commit together.
  * Pre-ceiling (historical) rows are protected at approval and acceptance.
"""

from __future__ import annotations

import os

os.environ.setdefault("FG_ENV", "test")
os.environ.setdefault("FG_ACKNOWLEDGMENT_KEY", "test-key-32-bytes-exactly-padded!!")
os.environ.setdefault("FG_API_KEY", "ci-test-key-00000000000000000000000000000000")
os.environ.setdefault("FG_KEY_PEPPER", "ci-test-pepper")

import json
import threading
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest
from sqlalchemy import text
from starlette.testclient import TestClient

from api.actor_context import ROLE_PERMISSIONS, ActorContext
from api.auth_scopes import mint_key
from api.tenant_admin_authority import FORBIDDEN_DELEGATION_ROLES, ROLE_NOT_DELEGATABLE

EMAIL = "invitee@example.com"
_ADMIN = "/admin/identity/invitations"


# ---------------------------------------------------------------------------
# Fixtures and helpers
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _reset_singletons() -> None:
    from api.identity_administration.services import reset_admin_services
    from api.identity_governance.services import reset_services

    reset_services()
    reset_admin_services()


@pytest.fixture
def app(build_app, module_app_cache, monkeypatch):
    import api.ratelimit as ratelimit

    monkeypatch.setenv("FG_AUTH0_DOMAIN", "test.auth0.example.com")
    # Hermetic rate limiting (same contract as tests/test_p1139_invitation_resend.py):
    # the public request-resend route is rate limited and fails closed without
    # a reachable backend, so use the in-memory limiter with a fresh authority
    # per test. The production limiter and its fail-closed behaviour are
    # unchanged.
    monkeypatch.setenv("FG_RL_ENABLED", "1")
    monkeypatch.setenv("FG_RL_BACKEND", "memory")
    monkeypatch.setattr(ratelimit, "_memory_limiter", ratelimit.MemoryRateLimiter())
    # One built app per module (#918 opt-in reuse, tests/conftest.py
    # _reuse_or_build_app): the reuse key covers every FG_* variable set above;
    # each test still gets a fresh database, cleared dependency overrides,
    # a rebuilt middleware stack and a restored app.state.
    return build_app(auth_enabled=True, api_key="", reuse_from=module_app_cache)


@pytest.fixture
def engine(app):
    from api.db import get_engine

    return get_engine()


def _tid(tag: str) -> str:
    return f"iaa-{tag}-{uuid.uuid4().hex[:8]}"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _ensure_tenant(engine, tenant_id: str) -> None:
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT OR IGNORE INTO tenants (tenant_id, tenant_kind, lifecycle_state,"
                " display_name) VALUES (:t, 'customer', 'active', :t)"
            ),
            {"t": tenant_id},
        )


def _seed_config(engine, tenant_id: str, flags: dict[str, bool]) -> None:
    now = _now().isoformat()
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO tenant_identity_configs (id, tenant_id, identity_mode,"
                " maturity_level, capability_flags, provider, allowed_email_domains,"
                " sso_enforced, provisioning_status, created_at, updated_at) VALUES"
                " (:id, :t, 'managed', 'level_0', :f, 'auth0', '[]', 0, 'ready',"
                " :now, :now)"
            ),
            {
                "id": str(uuid.uuid4()),
                "t": tenant_id,
                "f": json.dumps(flags),
                "now": now,
            },
        )


def _seed(
    engine,
    tenant_id: str,
    *,
    role: str = "user",
    approval_required: bool = True,
    approval_state: str = "pending",
    status: str = "pending",
    created_by: str | None = "creator-x",
    identity_type: str | None = None,
    expires_in: timedelta = timedelta(hours=72),
    approved_by: str | None = None,
    approved_at: datetime | None = None,
    user_role: str | None = None,
    email: str = EMAIL,
) -> tuple[str, str]:
    """Insert a synthetic token-bearing invitation and its unbound member row."""
    from api.identity.workforce_token import generate

    _ensure_tenant(engine, tenant_id)
    raw, fp = generate()
    inv_id = str(uuid.uuid4())
    now = _now().isoformat()
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO tenant_invitations (id, tenant_id, email, normalized_email,"
                " role, status, identity_mode_at_invite, identity_type, expires_at,"
                " acceptance_token_hash, approval_required, approval_state,"
                " approved_by_user_id, approved_at, created_by_user_id, created_at,"
                " updated_at) VALUES (:id, :t, :e, :e, :r, :s, 'managed', :it, :exp,"
                " :fp, :ar, :as, :ab, :aa, :cb, :now, :now)"
            ),
            {
                "id": inv_id,
                "t": tenant_id,
                "e": email,
                "r": role,
                "s": status,
                "it": identity_type,
                "exp": (_now() + expires_in).isoformat(),
                "fp": fp,
                "ar": 1 if approval_required else 0,
                "as": approval_state,
                "ab": approved_by,
                "aa": approved_at.isoformat() if approved_at else None,
                "cb": created_by,
                "now": now,
            },
        )
        conn.execute(
            text(
                "INSERT INTO tenant_users (id, tenant_id, email, display_name, role,"
                " active, identity_binding_status, created_at, updated_at) VALUES"
                " (:id, :t, :e, :e, :r, 1, 'unbound', :now, :now)"
            ),
            {
                "id": str(uuid.uuid4()),
                "t": tenant_id,
                "e": email,
                "r": user_role or role,
                "now": now,
            },
        )
    return inv_id, raw


def _row(engine, inv_id: str) -> dict[str, Any]:
    with engine.connect() as conn:
        return dict(
            conn.execute(
                text(
                    "SELECT status, approval_required, approval_state,"
                    " approved_by_user_id, approved_at, acceptance_token_hash,"
                    " revoked_by_user_id, role FROM tenant_invitations WHERE id=:id"
                ),
                {"id": inv_id},
            )
            .mappings()
            .one()
        )


def _binding(engine, tenant_id: str, email: str = EMAIL) -> str:
    with engine.connect() as conn:
        return conn.execute(
            text(
                "SELECT identity_binding_status FROM tenant_users"
                " WHERE tenant_id=:t AND email=:e"
            ),
            {"t": tenant_id, "e": email},
        ).scalar_one()


def _events(engine, inv_id: str) -> list[dict[str, Any]]:
    with engine.connect() as conn:
        return [
            dict(r)
            for r in conn.execute(
                text(
                    "SELECT event_type, actor_user_id, details_json FROM"
                    " tenant_identity_audit_events WHERE invitation_id=:id"
                    " ORDER BY created_at, id"
                ),
                {"id": inv_id},
            ).mappings()
        ]


def _principal_count(engine) -> int:
    with engine.connect() as conn:
        return conn.execute(text("SELECT COUNT(*) FROM fg_principals")).scalar_one()


def _accept(client: TestClient, raw: str, email: str = EMAIL):
    return client.post(
        f"/identity/invitations/{raw}/accept",
        headers={
            "X-FG-Named-User-Email": email,
            "X-FG-Named-User-Email-Verified": "true",
            "X-FG-Named-User-Sub": f"auth0|syn-{uuid.uuid4().hex[:8]}",
        },
    )


def _install_actor(app, tenant_id: str, role: str, subject: str | None = None) -> str:
    from api.auth_dispatch import get_actor_context

    subj = subject or f"{role}-actor-{tenant_id}"

    def _override() -> ActorContext:
        return ActorContext(
            subject=subj,
            email=f"{role}@example.com",
            name=role,
            permissions=ROLE_PERMISSIONS.get(role, frozenset()),
            roles=[role],
            auth_source="dev_bypass",
            tenant_id=tenant_id,
        )

    app.dependency_overrides[get_actor_context] = _override
    return subj


def _key(tenant_id: str) -> str:
    return mint_key(
        "admin:read",
        "admin:write",
        "governance:read",
        "governance:write",
        tenant_id=tenant_id,
        ttl_seconds=3600,
    )


def _client(app, tenant_id: str) -> TestClient:
    return TestClient(
        app, headers={"x-api-key": _key(tenant_id)}, raise_server_exceptions=False
    )


def _code(resp) -> str | None:
    try:
        detail = resp.json().get("detail")
    except Exception:
        return None
    return detail.get("code") if isinstance(detail, dict) else None


def _plain_client(app) -> TestClient:
    return TestClient(app, raise_server_exceptions=False)


# ---------------------------------------------------------------------------
# Acceptance gate
# ---------------------------------------------------------------------------


class TestAcceptanceGate:
    def test_accept_denied_when_approval_pending(self, app, engine) -> None:
        t = _tid("acc-pend")
        inv_id, raw = _seed(engine, t, approval_state="pending")
        with _plain_client(app) as c:
            r = _accept(c, raw)
        assert r.status_code == 403, r.text
        assert _code(r) == "INVITATION_APPROVAL_REQUIRED"
        assert _row(engine, inv_id)["status"] == "pending"
        assert _binding(engine, t) == "unbound"

    def test_accept_denied_when_approval_rejected(self, app, engine) -> None:
        t = _tid("acc-rej")
        inv_id, raw = _seed(engine, t, approval_state="rejected")
        with _plain_client(app) as c:
            r = _accept(c, raw)
        assert r.status_code == 403, r.text
        assert _code(r) == "INVITATION_APPROVAL_REJECTED"
        assert _row(engine, inv_id)["status"] == "pending"
        assert _binding(engine, t) == "unbound"

    @pytest.mark.parametrize(
        ("flag", "identity_type", "role"),
        [
            ("require_approval_non_human", "agent", "user"),
            ("require_approval_non_human", "workload", "user"),
            ("require_approval_service", "service", "user"),
            ("require_approval_admin", None, "admin"),
        ],
    )
    def test_accept_denied_when_policy_flag_requires_approval_but_state_not_required(
        self, app, engine, flag: str, identity_type: str | None, role: str
    ) -> None:
        t = _tid("acc-flag")
        _ensure_tenant(engine, t)
        _seed_config(engine, t, {flag: True})
        inv_id, raw = _seed(
            engine,
            t,
            role=role,
            identity_type=identity_type,
            approval_required=False,
            approval_state="not_required",
        )
        with _plain_client(app) as c:
            r = _accept(c, raw)
        assert r.status_code == 403, r.text
        assert _code(r) == "INVITATION_APPROVAL_REQUIRED"
        assert _binding(engine, t) == "unbound"

    def test_accept_denied_when_approval_required_flag_but_state_not_required(
        self, app, engine
    ) -> None:
        """Inconsistent row (required, state not_required) fails closed."""
        t = _tid("acc-inc")
        _inv_id, raw = _seed(
            engine, t, approval_required=True, approval_state="not_required"
        )
        with _plain_client(app) as c:
            r = _accept(c, raw)
        assert r.status_code == 403, r.text
        assert _binding(engine, t) == "unbound"

    def test_accept_denied_when_approved_without_attribution(self, app, engine) -> None:
        """Historical approval with no recorded approver is not an approval."""
        t = _tid("acc-noattr")
        _inv_id, raw = _seed(engine, t, approval_state="approved", approved_by=None)
        with _plain_client(app) as c:
            r = _accept(c, raw)
        assert r.status_code == 403, r.text
        assert _code(r) == "INVITATION_APPROVAL_REQUIRED"
        assert _binding(engine, t) == "unbound"

    @pytest.mark.parametrize("state", ["pending", "rejected"])
    def test_accept_denied_when_decision_open_even_if_required_flag_false(
        self, app, engine, state: str
    ) -> None:
        """Historical row: approval_required false but a pending/rejected decision."""
        t = _tid("acc-open")
        _inv_id, raw = _seed(engine, t, approval_required=False, approval_state=state)
        with _plain_client(app) as c:
            r = _accept(c, raw)
        assert r.status_code == 403, r.text
        assert _binding(engine, t) == "unbound"

    def test_accept_denied_when_approved_at_set_but_no_approver(
        self, app, engine
    ) -> None:
        t = _tid("acc-noappr")
        _inv_id, raw = _seed(
            engine, t, approval_state="approved", approved_by=None, approved_at=_now()
        )
        with _plain_client(app) as c:
            r = _accept(c, raw)
        assert r.status_code == 403, r.text
        assert _code(r) == "INVITATION_APPROVAL_REQUIRED"
        assert _binding(engine, t) == "unbound"

    def test_accept_allowed_when_approved_with_attribution(self, app, engine) -> None:
        t = _tid("acc-ok")
        inv_id, raw = _seed(
            engine,
            t,
            approval_state="approved",
            approved_by="approver-1",
            approved_at=_now(),
        )
        with _plain_client(app) as c:
            r = _accept(c, raw)
        assert r.status_code == 200, r.text
        assert _row(engine, inv_id)["status"] == "bound"
        assert _binding(engine, t) == "bound"

    def test_accept_allowed_when_no_approval_required(self, app, engine) -> None:
        t = _tid("acc-none")
        inv_id, raw = _seed(
            engine, t, approval_required=False, approval_state="not_required"
        )
        with _plain_client(app) as c:
            r = _accept(c, raw)
        assert r.status_code == 200, r.text
        assert _row(engine, inv_id)["status"] == "bound"

    def test_accept_allowed_when_flags_do_not_match_invitation(
        self, app, engine
    ) -> None:
        """A flag for another identity type does not gate a human user invite."""
        t = _tid("acc-otherflag")
        _ensure_tenant(engine, t)
        _seed_config(
            engine,
            t,
            {"require_approval_non_human": True, "require_approval_admin": True},
        )
        _inv_id, raw = _seed(
            engine, t, approval_required=False, approval_state="not_required"
        )
        with _plain_client(app) as c:
            assert _accept(c, raw).status_code == 200

    def test_accept_denial_has_no_side_effects(self, app, engine) -> None:
        t = _tid("acc-nse")
        inv_id, raw = _seed(engine, t, approval_state="pending")
        before = _row(engine, inv_id)
        events_before = _events(engine, inv_id)
        principals_before = _principal_count(engine)
        with _plain_client(app) as c:
            assert _accept(c, raw).status_code == 403
        after = _row(engine, inv_id)
        assert after == before
        assert _events(engine, inv_id) == events_before
        assert _principal_count(engine) == principals_before
        assert _binding(engine, t) == "unbound"

    def test_accept_preserves_approver_fields(self, app, engine) -> None:
        t = _tid("acc-keep")
        approved_at = _now() - timedelta(minutes=5)
        inv_id, raw = _seed(
            engine,
            t,
            approval_state="approved",
            approved_by="approver-1",
            approved_at=approved_at,
        )
        before = _row(engine, inv_id)
        with _plain_client(app) as c:
            assert _accept(c, raw).status_code == 200
        after = _row(engine, inv_id)
        assert after["approved_by_user_id"] == "approver-1"
        assert after["approved_at"] == before["approved_at"]
        assert after["approval_state"] == "approved"

    def test_replayed_token_after_accept_is_not_found(self, app, engine) -> None:
        t = _tid("acc-replay")
        _inv_id, raw = _seed(
            engine,
            t,
            approval_state="approved",
            approved_by="approver-1",
            approved_at=_now(),
        )
        with _plain_client(app) as c:
            assert _accept(c, raw).status_code == 200
            r = _accept(c, raw)
        assert r.status_code == 404


# ---------------------------------------------------------------------------
# Approve / reject authority
# ---------------------------------------------------------------------------

_NON_DELEGATABLE = sorted(FORBIDDEN_DELEGATION_ROLES) + ["admin", "superuser"]


class TestApprovalAuthority:
    @pytest.mark.parametrize("role", _NON_DELEGATABLE)
    def test_tenant_admin_cannot_approve_non_delegatable_role(
        self, app, engine, role: str
    ) -> None:
        t = _tid("ceil")
        inv_id, _raw = _seed(engine, t, role=role)
        _install_actor(app, t, "tenant_admin")
        with _client(app, t) as c:
            r = c.post(f"{_ADMIN}/{inv_id}/approve", json={})
        assert r.status_code == 403, r.text
        assert _code(r) == ROLE_NOT_DELEGATABLE
        row = _row(engine, inv_id)
        assert row["approval_state"] == "pending"
        assert row["approved_by_user_id"] is None
        assert all(
            e["event_type"] != "tenant.invite.approved" for e in _events(engine, inv_id)
        )

    @pytest.mark.parametrize("role", ["tenant_admin", "admin"])
    def test_tenant_admin_cannot_reject_non_delegatable_role(
        self, app, engine, role: str
    ) -> None:
        t = _tid("ceil-rej")
        inv_id, _raw = _seed(engine, t, role=role)
        _install_actor(app, t, "tenant_admin")
        with _client(app, t) as c:
            r = c.post(f"{_ADMIN}/{inv_id}/reject-approval", json={})
        assert r.status_code == 403, r.text
        assert _code(r) == ROLE_NOT_DELEGATABLE
        row = _row(engine, inv_id)
        assert row["approval_state"] == "pending"
        assert row["status"] == "pending"

    @pytest.mark.parametrize("role", ["tenant_admin", "admin"])
    def test_tenant_admin_cannot_approve_forbidden_invitation_role_with_user_row(
        self, app, engine, role: str
    ) -> None:
        """The invitation role itself is ceiling-checked, not only the member row."""
        t = _tid("ceil-inv")
        inv_id, _raw = _seed(engine, t, role=role, user_role="user")
        _install_actor(app, t, "tenant_admin")
        with _client(app, t) as c:
            r = c.post(f"{_ADMIN}/{inv_id}/approve", json={})
        assert r.status_code == 403, r.text
        assert _code(r) == ROLE_NOT_DELEGATABLE
        assert _row(engine, inv_id)["approval_state"] == "pending"

    def test_tenant_admin_cannot_approve_when_bindable_membership_row_above_ceiling(
        self, app, engine
    ) -> None:
        """Historical row: label 'user' but the bindable member row is tenant_admin."""
        t = _tid("ceil-row")
        inv_id, raw = _seed(engine, t, role="user", user_role="tenant_admin")
        _install_actor(app, t, "tenant_admin")
        with _client(app, t) as c:
            r = c.post(f"{_ADMIN}/{inv_id}/approve", json={})
        assert r.status_code == 403, r.text
        assert _code(r) == ROLE_NOT_DELEGATABLE
        assert _row(engine, inv_id)["approval_state"] == "pending"
        app.dependency_overrides.clear()
        with _plain_client(app) as c:
            assert _accept(c, raw).status_code == 403
        assert _binding(engine, t) == "unbound"

    def test_tenant_admin_can_approve_delegatable_role(self, app, engine) -> None:
        t = _tid("ceil-ok")
        inv_id, raw = _seed(engine, t, role="user")
        subj = _install_actor(app, t, "tenant_admin")
        with _client(app, t) as c:
            r = c.post(f"{_ADMIN}/{inv_id}/approve", json={})
        assert r.status_code == 200, r.text
        assert r.json()["approved_by_user_id"] == subj
        app.dependency_overrides.clear()
        with _plain_client(app) as c:
            assert _accept(c, raw).status_code == 200
        assert _row(engine, inv_id)["approved_by_user_id"] == subj

    def test_platform_admin_can_approve_above_ceiling(self, app, engine) -> None:
        t = _tid("plat")
        inv_id, raw = _seed(engine, t, role="tenant_admin")
        with _client(app, t) as c:
            r = c.post(f"{_ADMIN}/{inv_id}/approve", json={})
            assert r.status_code == 200, r.text
            assert _accept(c, raw).status_code == 200
        row = _row(engine, inv_id)
        assert row["status"] == "bound"
        assert row["approved_by_user_id"] == r.json()["approved_by_user_id"]
        assert row["approved_by_user_id"]

    def test_creator_cannot_self_approve(self, app, engine) -> None:
        t = _tid("sod")
        inv_id, _raw = _seed(engine, t, created_by="ta-self")
        _install_actor(app, t, "tenant_admin", subject="ta-self")
        with _client(app, t) as c:
            r = c.post(f"{_ADMIN}/{inv_id}/approve", json={})
        assert r.status_code == 403, r.text
        assert _code(r) == "APPROVAL_SOD_VIOLATION"
        assert _row(engine, inv_id)["approval_state"] == "pending"

    def test_platform_admin_self_approval_allowed_and_audited(
        self, app, engine
    ) -> None:
        t = _tid("sod-plat")
        _install_actor(app, t, "platform_admin", subject="pa-self")
        inv_id, _raw = _seed(engine, t, created_by="pa-self")
        with _client(app, t) as c:
            r = c.post(f"{_ADMIN}/{inv_id}/approve", json={})
        assert r.status_code == 200, r.text
        approved = [
            e
            for e in _events(engine, inv_id)
            if e["event_type"] == "tenant.invite.approved"
        ]
        assert len(approved) == 1 and approved[0]["actor_user_id"] == "pa-self"

    def test_approver_is_actor_subject_and_body_mismatch_rejected(
        self, app, engine
    ) -> None:
        t = _tid("attr")
        inv_id, _raw = _seed(engine, t)
        subj = _install_actor(app, t, "tenant_admin")
        with _client(app, t) as c:
            r = c.post(
                f"{_ADMIN}/{inv_id}/approve",
                json={"approver_user_id": "platform-admin-ceo"},
            )
            assert r.status_code == 422, r.text
            assert _code(r) == "APPROVER_MISMATCH"
            assert _row(engine, inv_id)["approval_state"] == "pending"
            r = c.post(f"{_ADMIN}/{inv_id}/approve", json={"approver_user_id": subj})
        assert r.status_code == 200, r.text
        row = _row(engine, inv_id)
        assert row["approved_by_user_id"] == subj
        approved = [
            e
            for e in _events(engine, inv_id)
            if e["event_type"] == "tenant.invite.approved"
        ]
        assert [e["actor_user_id"] for e in approved] == [subj]

    @pytest.mark.parametrize("action", ["reject-approval", "request-approval"])
    def test_body_approver_mismatch_rejected_on_other_decisions(
        self, app, engine, action: str
    ) -> None:
        t = _tid("attr2")
        state = "not_required" if action == "request-approval" else "pending"
        inv_id, _raw = _seed(engine, t, approval_state=state)
        _install_actor(app, t, "tenant_admin")
        with _client(app, t) as c:
            r = c.post(f"{_ADMIN}/{inv_id}/{action}", json={"approver_user_id": "x"})
        assert r.status_code == 422, r.text
        assert _row(engine, inv_id)["approval_state"] == state

    @pytest.mark.parametrize("role", ["qa_reviewer", "compliance_reviewer", "assessor"])
    @pytest.mark.parametrize(
        "action", ["request-approval", "approve", "reject-approval"]
    )
    def test_qa_and_compliance_reviewer_cannot_request_approve_or_reject(
        self, app, engine, role: str, action: str
    ) -> None:
        assert "user.invite" not in ROLE_PERMISSIONS[role]
        t = _tid("qa")
        inv_id, _raw = _seed(engine, t)
        before = _row(engine, inv_id)
        _install_actor(app, t, role)
        with _client(app, t) as c:
            r = c.post(f"{_ADMIN}/{inv_id}/{action}", json={})
        assert r.status_code == 403, r.text
        assert _row(engine, inv_id) == before


# ---------------------------------------------------------------------------
# Tenant isolation
# ---------------------------------------------------------------------------


class TestTenantIsolation:
    @pytest.mark.parametrize(
        "action", ["request-approval", "approve", "reject-approval"]
    )
    @pytest.mark.parametrize("actor", ["tenant_admin", "platform_admin"])
    def test_cross_tenant_request_approve_reject_uniform_404_no_side_effects(
        self, app, engine, action: str, actor: str
    ) -> None:
        tb = _tid("iso-b")
        ta = _tid("iso-a")
        _ensure_tenant(engine, ta)
        state = "not_required" if action == "request-approval" else "pending"
        inv_id, _raw = _seed(engine, tb, role="user", approval_state=state)
        before = _row(engine, inv_id)
        events_before = _events(engine, inv_id)
        _install_actor(app, ta, actor)
        with _client(app, ta) as c:
            r = c.post(f"{_ADMIN}/{inv_id}/{action}", json={})
            missing = c.post(f"{_ADMIN}/{uuid.uuid4()}/{action}", json={})
        assert r.status_code == 404, r.text
        assert missing.status_code == 404
        assert r.json() == missing.json()
        assert _row(engine, inv_id) == before
        assert _events(engine, inv_id) == events_before


# ---------------------------------------------------------------------------
# State machine
# ---------------------------------------------------------------------------


class TestStateMachine:
    @pytest.mark.parametrize(
        "status", ["bound", "auth_started", "failed", "revoked", "expired"]
    )
    def test_approve_only_from_pending_live_invitation(
        self, app, engine, status: str
    ) -> None:
        t = _tid("sm")
        inv_id, _raw = _seed(engine, t, status=status)
        before = _row(engine, inv_id)
        with _client(app, t) as c:
            r = c.post(f"{_ADMIN}/{inv_id}/approve", json={})
        assert r.status_code == 409, r.text
        # The explicit status guard answers, not the concurrency fallback.
        assert "invitation status" in r.json()["detail"]["message"]
        assert _row(engine, inv_id) == before

    def test_approve_refuses_time_expired_invitation(self, app, engine) -> None:
        t = _tid("sm-exp")
        inv_id, _raw = _seed(engine, t, expires_in=timedelta(hours=-1))
        with _client(app, t) as c:
            r = c.post(f"{_ADMIN}/{inv_id}/approve", json={})
        assert r.status_code == 409, r.text
        assert _row(engine, inv_id)["approval_state"] == "pending"

    @pytest.mark.parametrize("state", ["not_required", "approved", "rejected"])
    def test_approve_requires_pending_approval_state(
        self, app, engine, state: str
    ) -> None:
        t = _tid("sm-st")
        inv_id, _raw = _seed(
            engine,
            t,
            approval_state=state,
            approved_by="approver-1" if state == "approved" else None,
        )
        before = _row(engine, inv_id)
        with _client(app, t) as c:
            r = c.post(f"{_ADMIN}/{inv_id}/approve", json={})
        assert r.status_code == 409, r.text
        # The explicit approval-state guard answers, not the concurrency fallback.
        assert "approval_state" in r.json()["detail"]["message"]
        assert _row(engine, inv_id) == before

    def test_reject_is_terminal_revokes_and_clears_token(self, app, engine) -> None:
        t = _tid("rej")
        inv_id, raw = _seed(engine, t)
        subj = _install_actor(app, t, "tenant_admin")
        with _client(app, t) as c:
            r = c.post(f"{_ADMIN}/{inv_id}/reject-approval", json={"reason": "no"})
            assert r.status_code == 200, r.text
            again = c.post(f"{_ADMIN}/{inv_id}/reject-approval", json={})
            assert again.status_code == 409
            approve = c.post(f"{_ADMIN}/{inv_id}/approve", json={})
            assert approve.status_code == 409
        row = _row(engine, inv_id)
        assert row["approval_state"] == "rejected"
        assert row["status"] == "revoked"
        assert row["acceptance_token_hash"] is None
        assert row["revoked_by_user_id"] == subj
        types = [e["event_type"] for e in _events(engine, inv_id)]
        assert "tenant.invite.approval_rejected" in types
        assert "tenant.invite.revoked" in types
        app.dependency_overrides.clear()
        with _plain_client(app) as c:
            assert _accept(c, raw).status_code == 404
        assert _binding(engine, t) == "unbound"

    def test_reject_after_approve_is_terminal(self, app, engine) -> None:
        t = _tid("rej-appr")
        inv_id, raw = _seed(engine, t)
        with _client(app, t) as c:
            assert c.post(f"{_ADMIN}/{inv_id}/approve", json={}).status_code == 200
            r = c.post(f"{_ADMIN}/{inv_id}/reject-approval", json={})
            assert r.status_code == 200, r.text
            assert _accept(c, raw).status_code == 404
        assert _row(engine, inv_id)["status"] == "revoked"

    def test_request_approval_cannot_reopen_rejected_or_lower_requirement(
        self, app, engine
    ) -> None:
        t = _tid("req")
        rejected_id, _ = _seed(engine, t, approval_state="rejected")
        approved_id, _ = _seed(
            engine,
            t,
            approval_state="approved",
            approved_by="approver-1",
            email="approved@example.com",
        )
        fresh_id, fresh_raw = _seed(
            engine,
            t,
            approval_required=False,
            approval_state="not_required",
            email="fresh@example.com",
        )
        with _client(app, t) as c:
            r = c.post(f"{_ADMIN}/{rejected_id}/request-approval", json={})
            assert r.status_code == 409, r.text
            r = c.post(f"{_ADMIN}/{approved_id}/request-approval", json={})
            assert r.status_code == 409, r.text
            r = c.post(f"{_ADMIN}/{fresh_id}/request-approval", json={"reason": "x"})
            assert r.status_code == 200, r.text
            assert _accept(c, fresh_raw, "fresh@example.com").status_code == 403
        assert _row(engine, rejected_id)["approval_state"] == "rejected"
        assert _row(engine, approved_id)["approval_state"] == "approved"
        fresh = _row(engine, fresh_id)
        assert fresh["approval_state"] == "pending"
        assert bool(fresh["approval_required"]) is True

    def test_admin_resend_refuses_rejected(self, app, engine) -> None:
        t = _tid("resend")
        inv_id, _raw = _seed(engine, t, approval_state="rejected", status="expired")
        before = _row(engine, inv_id)
        with _client(app, t) as c:
            r = c.post(f"{_ADMIN}/{inv_id}/resend", json={})
        assert r.status_code == 409, r.text
        assert _code(r) == "INVITE_APPROVAL_REJECTED"
        assert "invitation_url" not in r.text
        assert _row(engine, inv_id) == before

    def test_public_request_resend_refuses_rejected(self, app, engine) -> None:
        t = _tid("pubresend")
        inv_id, raw = _seed(engine, t, approval_state="rejected", status="expired")
        before = _row(engine, inv_id)
        with _plain_client(app) as c:
            r = c.post(f"/identity/invitations/{raw}/request-resend")
        assert r.status_code == 404, r.text
        assert _row(engine, inv_id) == before

    def test_public_request_resend_keeps_pending_approval(self, app, engine) -> None:
        """Revival of an expired pending-approval invitation stays gated."""
        t = _tid("pubresend-pend")
        inv_id, raw = _seed(engine, t, approval_state="pending", status="expired")
        with _plain_client(app) as c:
            r = c.post(f"/identity/invitations/{raw}/request-resend")
        assert r.status_code == 200, r.text
        row = _row(engine, inv_id)
        assert row["status"] == "pending"
        assert row["approval_state"] == "pending"

    def test_reissue_refuses_rejected(self, app, engine) -> None:
        t = _tid("reissue-rej")
        inv_id, _raw = _seed(engine, t, approval_state="rejected")
        before = _row(engine, inv_id)
        _install_actor(app, t, "tenant_admin")
        with _client(app, t) as c:
            r = c.post(f"/identity/admin/invitations/{inv_id}/reissue", json={})
        assert r.status_code == 409, r.text
        assert _code(r) == "INVITE_APPROVAL_REJECTED"
        assert _row(engine, inv_id) == before

    def test_reissue_carries_approval_requirement_as_pending(self, app, engine) -> None:
        t = _tid("reissue-carry")
        inv_id, _raw = _seed(
            engine,
            t,
            approval_state="approved",
            approved_by="approver-1",
            approved_at=_now(),
        )
        _install_actor(app, t, "tenant_admin")
        with _client(app, t) as c:
            r = c.post(f"/identity/admin/invitations/{inv_id}/reissue", json={})
            assert r.status_code == 201, r.text
            new_id, new_tok = r.json()["invitation_id"], r.json()["invitation_token"]
            app.dependency_overrides.clear()
            acc = _accept(c, new_tok)
        new = _row(engine, new_id)
        assert bool(new["approval_required"]) is True
        assert new["approval_state"] == "pending"
        assert new["approved_by_user_id"] is None
        assert acc.status_code == 403, acc.text
        assert _binding(engine, t) == "unbound"

    def test_reissue_of_not_required_invitation_stays_not_required(
        self, app, engine
    ) -> None:
        t = _tid("reissue-none")
        inv_id, _raw = _seed(
            engine, t, approval_required=False, approval_state="not_required"
        )
        _install_actor(app, t, "tenant_admin")
        with _client(app, t) as c:
            r = c.post(f"/identity/admin/invitations/{inv_id}/reissue", json={})
            assert r.status_code == 201, r.text
            app.dependency_overrides.clear()
            acc = _accept(c, r.json()["invitation_token"])
        assert acc.status_code == 200, acc.text

    def test_identity_admin_invite_sets_pending_under_require_approval_flags(
        self, app, engine
    ) -> None:
        t = _tid("invite-flag")
        _ensure_tenant(engine, t)
        _seed_config(engine, t, {"require_approval_admin": True})
        _install_actor(app, t, "platform_admin")
        email = "flagged-admin@example.com"
        with _client(app, t) as c:
            r = c.post(
                "/identity/admin/users/invite",
                json={"email": email, "assigned_roles": ["admin"]},
            )
            assert r.status_code == 201, r.text
            inv_id, tok = r.json()["invitation_id"], r.json()["invitation_token"]
            app.dependency_overrides.clear()
            acc = _accept(c, tok, email)
        row = _row(engine, inv_id)
        assert bool(row["approval_required"]) is True
        assert row["approval_state"] == "pending"
        assert acc.status_code == 403, acc.text

    def test_admin_create_invitation_records_actor_as_creator(
        self, app, engine
    ) -> None:
        """Creator attribution is the actor, so SoD cannot be sidestepped."""
        t = _tid("create-attr")
        _ensure_tenant(engine, t)
        _seed_config(engine, t, {"require_approval_non_human": True})
        subj = _install_actor(app, t, "tenant_admin")
        with _client(app, t) as c:
            r = c.post(
                f"/admin/identity/tenants/{t}/invitations",
                json={
                    "email": "agent@example.com",
                    "role": "user",
                    "identity_type": "agent",
                    "configured_by_user_id": "someone-else",
                },
            )
            assert r.status_code == 200, r.text
            inv_id = r.json()["id"]
            assert r.json()["approval_state"] == "pending"
            r = c.post(f"{_ADMIN}/{inv_id}/approve", json={})
        assert r.status_code == 403, r.text
        assert _code(r) == "APPROVAL_SOD_VIOLATION"
        with engine.connect() as conn:
            creator = conn.execute(
                text("SELECT created_by_user_id FROM tenant_invitations WHERE id=:i"),
                {"i": inv_id},
            ).scalar_one()
        assert creator == subj


# ---------------------------------------------------------------------------
# Atomicity and concurrency
# ---------------------------------------------------------------------------


class TestAtomicity:
    @pytest.mark.parametrize(
        "action", ["approve", "reject-approval", "request-approval"]
    )
    def test_approval_transition_and_audit_single_commit(
        self, app, engine, monkeypatch, action: str
    ) -> None:
        import api.admin_identity as admin_identity

        def _boom(*_a: Any, **_k: Any) -> None:
            raise RuntimeError("synthetic audit failure")

        monkeypatch.setattr(admin_identity, "emit_identity_audit_event", _boom)
        t = _tid("atomic")
        state = "not_required" if action == "request-approval" else "pending"
        inv_id, _raw = _seed(engine, t, approval_state=state)
        before = _row(engine, inv_id)
        with _client(app, t) as c:
            r = c.post(f"{_ADMIN}/{inv_id}/{action}", json={})
        assert r.status_code == 500, r.text
        assert _row(engine, inv_id) == before

    def test_decision_events_are_attributed_with_transition_details(
        self, app, engine
    ) -> None:
        t = _tid("details")
        inv_id, _raw = _seed(engine, t, role="user")
        subj = _install_actor(app, t, "tenant_admin")
        with _client(app, t) as c:
            assert c.post(f"{_ADMIN}/{inv_id}/approve", json={}).status_code == 200
        ev = [
            e
            for e in _events(engine, inv_id)
            if e["event_type"] == "tenant.invite.approved"
        ][0]
        details = ev["details_json"]
        if isinstance(details, str):
            details = json.loads(details)
        assert ev["actor_user_id"] == subj
        assert details["previous_state"] == "pending"
        assert details["new_state"] == "approved"
        assert details["decision"] == "approved"
        assert details["role"] == "user"

    def test_concurrent_approvals_exactly_one_wins(self, app, engine) -> None:
        t = _tid("race")
        inv_id, _raw = _seed(engine, t)
        results: list[int] = []
        barrier = threading.Barrier(4)

        def _go() -> None:
            with _client(app, t) as c:
                barrier.wait()
                results.append(
                    c.post(f"{_ADMIN}/{inv_id}/approve", json={}).status_code
                )

        threads = [threading.Thread(target=_go) for _ in range(4)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        assert sorted(results).count(200) == 1, results
        assert all(code in {200, 409} for code in results), results
        approved = [
            e
            for e in _events(engine, inv_id)
            if e["event_type"] == "tenant.invite.approved"
        ]
        assert len(approved) == 1

    @staticmethod
    def _assert_serial_outcome(
        app, engine, t: str, inv_id: str, raw: str, results: dict[str, int]
    ) -> str:
        """Exactly one legitimate serial order occurred, with a consistent end state.

        (A) reject wins: reject 200; the invitation is rejected, revoked and
            unusable. Approve is 409, or 200 only if it committed before the
            reject (reject is allowed from ``approved``).
        (B) approve wins and reject loses: approve 200, reject 409; the
            invitation stays approved, pending and live.
        """
        assert all(code in {200, 409} for code in results.values()), results
        row = _row(engine, inv_id)
        types = [e["event_type"] for e in _events(engine, inv_id)]
        n_approved = types.count("tenant.invite.approved")
        n_rejected = types.count("tenant.invite.approval_rejected")
        n_revoked = types.count("tenant.invite.revoked")
        if results["reject-approval"] == 200:
            assert row["approval_state"] == "rejected"
            assert row["status"] == "revoked"
            assert row["acceptance_token_hash"] is None
            assert (n_rejected, n_revoked) == (1, 1), types
            assert n_approved == (1 if results["approve"] == 200 else 0), types
            with _plain_client(app) as c:
                assert _accept(c, raw).status_code == 404
            assert _binding(engine, t) == "unbound"
            return "A"
        assert results == {"approve": 200, "reject-approval": 409}, results
        assert row["approval_state"] == "approved"
        assert row["status"] == "pending"
        assert row["acceptance_token_hash"] is not None
        assert row["revoked_by_user_id"] is None
        assert (n_approved, n_rejected, n_revoked) == (1, 0, 0), types
        assert _binding(engine, t) == "unbound"
        return "B"

    def test_concurrent_approve_and_reject_end_consistent(self, app, engine) -> None:
        t = _tid("race2")
        inv_id, raw = _seed(engine, t)
        results: dict[str, int] = {}
        barrier = threading.Barrier(2)

        def _go(action: str) -> None:
            with _client(app, t) as c:
                barrier.wait()
                results[action] = c.post(
                    f"{_ADMIN}/{inv_id}/{action}", json={}
                ).status_code

        threads = [
            threading.Thread(target=_go, args=(a,))
            for a in ("approve", "reject-approval")
        ]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        assert set(results) == {"approve", "reject-approval"}, results
        assert self._assert_serial_outcome(app, engine, t, inv_id, raw, results) in {
            "A",
            "B",
        }

    def test_approve_then_reject_sequential_is_rejected_and_revoked(
        self, app, engine
    ) -> None:
        t = _tid("seq-ar")
        inv_id, raw = _seed(engine, t)
        with _client(app, t) as c:
            results = {
                "approve": c.post(f"{_ADMIN}/{inv_id}/approve", json={}).status_code
            }
            results["reject-approval"] = c.post(
                f"{_ADMIN}/{inv_id}/reject-approval", json={}
            ).status_code
        assert results == {"approve": 200, "reject-approval": 200}
        assert self._assert_serial_outcome(app, engine, t, inv_id, raw, results) == "A"

    def test_reject_then_approve_sequential_approve_is_refused(
        self, app, engine
    ) -> None:
        t = _tid("seq-ra")
        inv_id, raw = _seed(engine, t)
        with _client(app, t) as c:
            results = {
                "reject-approval": c.post(
                    f"{_ADMIN}/{inv_id}/reject-approval", json={}
                ).status_code
            }
            results["approve"] = c.post(
                f"{_ADMIN}/{inv_id}/approve", json={}
            ).status_code
        assert results == {"reject-approval": 200, "approve": 409}
        assert self._assert_serial_outcome(app, engine, t, inv_id, raw, results) == "A"

    def test_approve_wins_branch_end_state(self, app, engine, monkeypatch) -> None:
        """Deterministic (B): reject read the row before approve committed."""
        import api.admin_identity as admin_identity

        t = _tid("seq-b")
        inv_id, raw = _seed(engine, t)
        real_ceiling = admin_identity.assert_within_decision_ceiling

        def _approve_lands_first(actor, db, inv) -> None:
            # Runs inside reject after its state check, before its write:
            # a concurrent approve commits now, so reject's conditional
            # transition must lose with 409 and write nothing.
            with _client(app, t) as other:
                assert (
                    other.post(f"{_ADMIN}/{inv_id}/approve", json={}).status_code == 200
                )
            real_ceiling(actor, db, inv)

        monkeypatch.setattr(
            admin_identity, "assert_within_decision_ceiling", _approve_lands_first
        )
        with _client(app, t) as c:
            rej = c.post(f"{_ADMIN}/{inv_id}/reject-approval", json={}).status_code
        results = {"approve": 200, "reject-approval": rej}
        assert self._assert_serial_outcome(app, engine, t, inv_id, raw, results) == "B"


# ---------------------------------------------------------------------------
# Reuse isolation (#918): nothing set in one test is visible in the next
# ---------------------------------------------------------------------------

_LEAK: dict[str, Any] = {}


class TestReuseIsolation:
    def test_a_leaves_override_state_and_limiter_bucket(self, app) -> None:
        from api.auth_dispatch import get_actor_context
        from api.ratelimit import check_rate_limit_key

        def _sentinel() -> ActorContext:  # pragma: no cover - never resolved
            raise AssertionError("leaked override")

        _LEAK["app_id"] = id(app)
        _LEAK["override"] = _sentinel
        app.dependency_overrides[get_actor_context] = _sentinel
        app.state.iaa_leak_probe = True
        assert check_rate_limit_key("iaa-leak-probe", 1.0 / 60, 1.0)[0] is True
        assert check_rate_limit_key("iaa-leak-probe", 1.0 / 60, 1.0)[0] is False

    def test_b_sees_no_override_state_or_limiter_bucket(self, app) -> None:
        from api.auth_dispatch import get_actor_context
        from api.ratelimit import check_rate_limit_key

        if "app_id" in _LEAK:
            # Same app object (reuse is active), yet nothing carried over.
            assert id(app) == _LEAK["app_id"]
            assert (
                app.dependency_overrides.get(get_actor_context) is not _LEAK["override"]
            )
        assert not hasattr(app.state, "iaa_leak_probe")
        assert app.middleware_stack is None
        assert check_rate_limit_key("iaa-leak-probe", 1.0 / 60, 1.0)[0] is True
