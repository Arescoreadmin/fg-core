"""FG-C1-TENANT-INVITE-DELEGATION-REPAIR-001 — delegation ceiling on identity admin invite.

``POST /identity/admin/users/invite`` is gated by ``user.invite``, which the
customer ``tenant_admin`` role holds. The route assigns ``assigned_roles`` to
the invited identity (``assigned_roles[0]`` becomes ``tenant_users.role`` and
the canonical invitation role). A tenant_admin must therefore be bound by the
same canonical delegation ceiling (``api.tenant_admin_authority``) that the
TENANT-ADMIN-001 invite path enforces.

Contract verified here:
  * Every entry of ``assigned_roles`` is checked, not just the first.
  * Rejection happens before ANY side effect: no tenant_users row, no
    tenant_invitations row, no in-memory identity/invitation/audit record.
  * Delegatable roles and the default role path keep working.
  * Writes stay bound to the actor's own tenant.
  * ``platform.admin`` actors are unchanged (not subject to the tenant ceiling).

Synthetic tenants and identities only.
"""

from __future__ import annotations

import os

os.environ.setdefault("FG_ENV", "test")
os.environ.setdefault("FG_ACKNOWLEDGMENT_KEY", "test-key-32-bytes-exactly-padded!!")
os.environ.setdefault("FG_API_KEY", "ci-test-key-00000000000000000000000000000000")
os.environ.setdefault("FG_KEY_PEPPER", "ci-test-pepper")

from typing import Iterator

import pytest
from sqlalchemy import text
from starlette.testclient import TestClient

from api.actor_context import ROLE_PERMISSIONS, ActorContext
from api.auth_scopes import mint_key
from api.identity_administration.services import (
    get_admin_services,
    reset_admin_services,
)
from api.identity_governance.services import reset_services
from api.tenant_admin_authority import (
    DELEGATABLE_ROLES,
    FORBIDDEN_DELEGATION_ROLES,
    ROLE_NOT_DELEGATABLE,
)

_TENANT_A = "tenant-invite-ceiling-a"
_TENANT_B = "tenant-invite-ceiling-b"
_INVITE = "/identity/admin/users/invite"

# Representative non-delegatable inputs: every forbidden role, plus unknown /
# case-variant strings that are not on the allowlist.
_REJECTED_ROLES = sorted(FORBIDDEN_DELEGATION_ROLES) + [
    "superuser",
    "Platform_Admin",
    "TENANT_ADMIN",
    "viewer",
]


@pytest.fixture(autouse=True)
def _reset_singletons() -> None:
    reset_services()
    reset_admin_services()


@pytest.fixture
def app(build_app):
    return build_app(auth_enabled=True, api_key="")


@pytest.fixture
def engine(app):
    from api.db import get_engine

    return get_engine()


def _install_actor(app, *, tenant_id: str, role: str) -> None:
    from api.auth_dispatch import get_actor_context

    def _override() -> ActorContext:
        return ActorContext(
            subject=f"{role}-actor-{tenant_id}",
            email=f"{role}@example.com",
            name=role,
            permissions=ROLE_PERMISSIONS.get(role, frozenset()),
            roles=[role],
            auth_source="dev_bypass",
            tenant_id=tenant_id,
        )

    app.dependency_overrides[get_actor_context] = _override


@pytest.fixture
def tenant_admin_client(app) -> Iterator[TestClient]:
    """Client whose resolved actor is a customer tenant_admin of tenant A."""
    _install_actor(app, tenant_id=_TENANT_A, role="tenant_admin")
    key = mint_key("governance:read", tenant_id=_TENANT_A, ttl_seconds=3600)
    with TestClient(app, headers={"x-api-key": key}) as c:
        yield c
    from api.auth_dispatch import get_actor_context

    app.dependency_overrides.pop(get_actor_context, None)


@pytest.fixture
def platform_client(app) -> Iterator[TestClient]:
    """admin:write key → platform_admin via legacy-scope fallback."""
    key = mint_key(
        "governance:read",
        "governance:write",
        "admin:read",
        "admin:write",
        tenant_id=_TENANT_A,
        ttl_seconds=3600,
    )
    with TestClient(app, headers={"x-api-key": key}) as c:
        yield c


def _db_rows(engine, tenant_id: str, email: str) -> tuple[list, list]:
    with engine.connect() as conn:
        users = conn.execute(
            text("SELECT role FROM tenant_users WHERE tenant_id = :t AND email = :e"),
            {"t": tenant_id, "e": email},
        ).fetchall()
        invites = conn.execute(
            text(
                "SELECT role FROM tenant_invitations "
                "WHERE tenant_id = :t AND email = :e"
            ),
            {"t": tenant_id, "e": email},
        ).fetchall()
    return list(users), list(invites)


def _assert_no_side_effects(engine, tenant_id: str, email: str) -> None:
    users, invites = _db_rows(engine, tenant_id, email)
    assert users == [], f"tenant_users row persisted: {users}"
    assert invites == [], f"tenant_invitations row persisted: {invites}"
    svc = get_admin_services()
    assert svc.identity_repo.get_by_email(tenant_id, email) is None
    assert svc.invitation_repo.list_for_tenant(tenant_id, 500, 0) == []
    assert svc.audit_repo.list_for_tenant(tenant_id, 500, 0) == []


class TestTenantAdminDelegationCeiling:
    def test_ceiling_sets_are_disjoint(self) -> None:
        assert not (DELEGATABLE_ROLES & FORBIDDEN_DELEGATION_ROLES)
        assert "user" in DELEGATABLE_ROLES

    @pytest.mark.parametrize("role", _REJECTED_ROLES)
    def test_non_delegatable_role_rejected_without_side_effects(
        self, tenant_admin_client: TestClient, engine, role: str
    ) -> None:
        email = f"ceiling-{role.lower()}@example.com"
        resp = tenant_admin_client.post(
            _INVITE, json={"email": email, "assigned_roles": [role]}
        )
        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"]["code"] == ROLE_NOT_DELEGATABLE
        _assert_no_side_effects(engine, _TENANT_A, email)

    def test_forbidden_role_in_non_first_position_rejected(
        self, tenant_admin_client: TestClient, engine
    ) -> None:
        email = "ceiling-second-slot@example.com"
        resp = tenant_admin_client.post(
            _INVITE,
            json={"email": email, "assigned_roles": ["user", "platform_admin"]},
        )
        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"]["code"] == ROLE_NOT_DELEGATABLE
        _assert_no_side_effects(engine, _TENANT_A, email)

    def test_empty_role_entry_rejected(
        self, tenant_admin_client: TestClient, engine
    ) -> None:
        email = "ceiling-empty@example.com"
        resp = tenant_admin_client.post(
            _INVITE, json={"email": email, "assigned_roles": [""]}
        )
        assert resp.status_code == 422, resp.text
        assert resp.json()["detail"]["code"] == ROLE_NOT_DELEGATABLE
        _assert_no_side_effects(engine, _TENANT_A, email)

    @pytest.mark.parametrize("role", sorted(DELEGATABLE_ROLES))
    def test_delegatable_role_accepted(
        self, tenant_admin_client: TestClient, engine, role: str
    ) -> None:
        email = f"ok-{role}@example.com"
        resp = tenant_admin_client.post(
            _INVITE, json={"email": email, "assigned_roles": [role]}
        )
        assert resp.status_code == 201, resp.text
        users, invites = _db_rows(engine, _TENANT_A, email)
        assert [r.role for r in users] == [role]
        assert [r.role for r in invites] == [role]

    def test_default_role_path_accepted(
        self, tenant_admin_client: TestClient, engine
    ) -> None:
        email = "ok-default@example.com"
        resp = tenant_admin_client.post(_INVITE, json={"email": email})
        assert resp.status_code == 201, resp.text
        users, invites = _db_rows(engine, _TENANT_A, email)
        assert [r.role for r in users] == ["user"]
        assert [r.role for r in invites] == ["user"]

    def test_invite_bound_to_actor_tenant_only(
        self, tenant_admin_client: TestClient, engine
    ) -> None:
        email = "ok-tenant-bound@example.com"
        resp = tenant_admin_client.post(
            _INVITE, json={"email": email, "assigned_roles": ["client_read_only"]}
        )
        assert resp.status_code == 201, resp.text
        assert _db_rows(engine, _TENANT_B, email) == ([], [])
        users, _ = _db_rows(engine, _TENANT_A, email)
        assert len(users) == 1


class TestPlatformAdminUnchanged:
    def test_platform_admin_not_subject_to_tenant_ceiling(
        self, platform_client: TestClient, engine
    ) -> None:
        email = "platform-assigned@example.com"
        resp = platform_client.post(
            _INVITE, json={"email": email, "assigned_roles": ["qa_reviewer"]}
        )
        assert resp.status_code == 201, resp.text
        users, invites = _db_rows(engine, _TENANT_A, email)
        assert [r.role for r in users] == ["qa_reviewer"]
        assert [r.role for r in invites] == ["qa_reviewer"]

    def test_platform_admin_default_invite(self, platform_client: TestClient) -> None:
        resp = platform_client.post(
            _INVITE, json={"email": "platform-default@example.com"}
        )
        assert resp.status_code == 201, resp.text


# ---------------------------------------------------------------------------
# Correction 01 — reissue path (F1) and role normalization (F3)
# ---------------------------------------------------------------------------


def _reissue(invitation_id: str) -> str:
    return f"/identity/admin/invitations/{invitation_id}/reissue"


def _invitation_rows(engine, tenant_id: str, email: str) -> list:
    with engine.connect() as conn:
        return list(
            conn.execute(
                text(
                    "SELECT id, role, status FROM tenant_invitations "
                    "WHERE tenant_id = :t AND email = :e ORDER BY created_at"
                ),
                {"t": tenant_id, "e": email},
            ).fetchall()
        )


def _as_tenant_admin(app) -> None:
    _install_actor(app, tenant_id=_TENANT_A, role="tenant_admin")


def _clear_actor(app) -> None:
    from api.auth_dispatch import get_actor_context

    app.dependency_overrides.pop(get_actor_context, None)


class TestReissueDelegationCeiling:
    @pytest.mark.parametrize("role", ["qa_reviewer", "platform_admin", "unknown_x"])
    def test_tenant_admin_cannot_reissue_non_delegatable_stored_role(
        self, app, platform_client: TestClient, engine, role: str
    ) -> None:
        email = f"reissue-forbidden-{role.lower()}@example.com"
        # Seed an invitation carrying a non-delegatable role (platform path,
        # equivalent to a row written before the ceiling was enforced).
        created = platform_client.post(
            _INVITE, json={"email": email, "assigned_roles": [role]}
        )
        assert created.status_code == 201, created.text
        invitation_id = created.json()["invitation_id"]
        before = _invitation_rows(engine, _TENANT_A, email)
        assert [(r.role, r.status) for r in before] == [(role, "pending")]

        _as_tenant_admin(app)
        try:
            resp = platform_client.post(_reissue(invitation_id), json={})
        finally:
            _clear_actor(app)
        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"]["code"] == ROLE_NOT_DELEGATABLE
        assert "invitation_token" not in resp.text
        # No new invitation, old invitation untouched (not revoked).
        after = _invitation_rows(engine, _TENANT_A, email)
        assert [(r.id, r.role, r.status) for r in after] == [
            (r.id, r.role, r.status) for r in before
        ]

    def test_platform_admin_reissue_unchanged(
        self, platform_client: TestClient, engine
    ) -> None:
        email = "reissue-platform@example.com"
        created = platform_client.post(
            _INVITE, json={"email": email, "assigned_roles": ["qa_reviewer"]}
        )
        assert created.status_code == 201, created.text
        resp = platform_client.post(_reissue(created.json()["invitation_id"]), json={})
        assert resp.status_code == 201, resp.text
        rows = _invitation_rows(engine, _TENANT_A, email)
        assert sorted((r.role, r.status) for r in rows) == [
            ("qa_reviewer", "pending"),
            ("qa_reviewer", "revoked"),
        ]

    def test_tenant_admin_reissue_delegatable_role(
        self, tenant_admin_client: TestClient, engine
    ) -> None:
        email = "reissue-ok@example.com"
        created = tenant_admin_client.post(
            _INVITE, json={"email": email, "assigned_roles": ["client_read_only"]}
        )
        assert created.status_code == 201, created.text
        resp = tenant_admin_client.post(
            _reissue(created.json()["invitation_id"]), json={}
        )
        assert resp.status_code == 201, resp.text
        rows = _invitation_rows(engine, _TENANT_A, email)
        assert sorted((r.role, r.status) for r in rows) == [
            ("client_read_only", "pending"),
            ("client_read_only", "revoked"),
        ]

    def test_reissue_of_padded_stored_role_persists_normalized(
        self, tenant_admin_client: TestClient, engine
    ) -> None:
        email = "reissue-padded@example.com"
        created = tenant_admin_client.post(
            _INVITE, json={"email": email, "assigned_roles": ["client_auditor"]}
        )
        assert created.status_code == 201, created.text
        invitation_id = created.json()["invitation_id"]
        # Simulate a pre-normalization row with surrounding whitespace.
        with engine.begin() as conn:
            conn.execute(
                text("UPDATE tenant_invitations SET role = :r WHERE id = :i"),
                {"r": "  client_auditor  ", "i": invitation_id},
            )
        resp = tenant_admin_client.post(_reissue(invitation_id), json={})
        assert resp.status_code == 201, resp.text
        rows = _invitation_rows(engine, _TENANT_A, email)
        new = [r for r in rows if r.status == "pending"]
        assert [r.role for r in new] == ["client_auditor"]


class TestRoleNormalization:
    def test_padded_delegatable_role_persisted_normalized(
        self, tenant_admin_client: TestClient, engine
    ) -> None:
        email = "padded-ok@example.com"
        resp = tenant_admin_client.post(
            _INVITE,
            json={"email": email, "assigned_roles": ["  client_read_only\t"]},
        )
        assert resp.status_code == 201, resp.text
        users, invites = _db_rows(engine, _TENANT_A, email)
        assert [r.role for r in users] == ["client_read_only"]
        assert [r.role for r in invites] == ["client_read_only"]
        svc_invites = get_admin_services().invitation_repo.list_for_tenant(
            _TENANT_A, 500, 0
        )
        assert [i.assigned_roles for i in svc_invites if i.email == email] == [
            ("client_read_only",)
        ]

    def test_padded_forbidden_role_rejected(
        self, tenant_admin_client: TestClient, engine
    ) -> None:
        email = "padded-forbidden@example.com"
        resp = tenant_admin_client.post(
            _INVITE,
            json={"email": email, "assigned_roles": ["user", " platform_admin "]},
        )
        assert resp.status_code == 403, resp.text
        _assert_no_side_effects(engine, _TENANT_A, email)

    def test_whitespace_only_role_rejected(
        self, tenant_admin_client: TestClient, engine
    ) -> None:
        email = "padded-blank@example.com"
        resp = tenant_admin_client.post(
            _INVITE, json={"email": email, "assigned_roles": ["   "]}
        )
        assert resp.status_code == 422, resp.text
        _assert_no_side_effects(engine, _TENANT_A, email)


# ---------------------------------------------------------------------------
# Correction 02 — G1: acceptance binds the existing unbound tenant_users row,
# so the row's role (not the invitation label) is the effective authority.
# ---------------------------------------------------------------------------


def _user_roles(engine, tenant_id: str, email: str) -> list[str]:
    users, _ = _db_rows(engine, tenant_id, email)
    return [r.role for r in users]


def _seed_platform_membership(platform_client: TestClient, email: str, role: str):
    resp = platform_client.post(
        _INVITE, json={"email": email, "assigned_roles": [role]}
    )
    assert resp.status_code == 201, resp.text
    # Simulate another worker / restart: the administration service is
    # in-memory and per-process, so it must not act as the control.
    reset_admin_services()
    return resp.json()["invitation_id"]


class TestExistingMembershipCeiling:
    @pytest.mark.parametrize("stored", ["qa_reviewer", "platform_admin", "unknown_x"])
    def test_tenant_admin_reinvite_of_non_delegatable_unbound_row_rejected(
        self, app, platform_client: TestClient, engine, stored: str
    ) -> None:
        email = f"reinvite-{stored.lower()}@example.com"
        _seed_platform_membership(platform_client, email, stored)
        before = _invitation_rows(engine, _TENANT_A, email)

        _as_tenant_admin(app)
        try:
            resp = platform_client.post(
                _INVITE, json={"email": email, "assigned_roles": ["user"]}
            )
        finally:
            _clear_actor(app)
        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"]["code"] == ROLE_NOT_DELEGATABLE
        assert "invitation_token" not in resp.text
        # Row unchanged, no new invitation, no in-memory side effects.
        assert _user_roles(engine, _TENANT_A, email) == [stored]
        after = _invitation_rows(engine, _TENANT_A, email)
        assert [(r.id, r.role, r.status) for r in after] == [
            (r.id, r.role, r.status) for r in before
        ]
        svc = get_admin_services()
        assert svc.identity_repo.get_by_email(_TENANT_A, email) is None
        assert svc.invitation_repo.list_for_tenant(_TENANT_A, 500, 0) == []
        assert svc.audit_repo.list_for_tenant(_TENANT_A, 500, 0) == []

    def test_platform_admin_reinvite_unaffected(
        self, platform_client: TestClient, engine
    ) -> None:
        email = "reinvite-platform@example.com"
        _seed_platform_membership(platform_client, email, "qa_reviewer")
        resp = platform_client.post(
            _INVITE, json={"email": email, "assigned_roles": ["user"]}
        )
        assert resp.status_code == 201, resp.text
        assert len(_invitation_rows(engine, _TENANT_A, email)) == 2

    def test_tenant_admin_reinvite_of_delegatable_unbound_row_allowed(
        self, tenant_admin_client: TestClient, engine
    ) -> None:
        email = "reinvite-ok@example.com"
        first = tenant_admin_client.post(
            _INVITE, json={"email": email, "assigned_roles": ["client_read_only"]}
        )
        assert first.status_code == 201, first.text
        reset_admin_services()
        resp = tenant_admin_client.post(
            _INVITE, json={"email": email, "assigned_roles": ["client_read_only"]}
        )
        assert resp.status_code == 201, resp.text
        assert "invitation_token" in resp.json()
        assert _user_roles(engine, _TENANT_A, email) == ["client_read_only"]

    def test_tenant_admin_reissue_blocked_when_unbound_row_non_delegatable(
        self, app, platform_client: TestClient, engine
    ) -> None:
        email = "reissue-row-forbidden@example.com"
        _seed_platform_membership(platform_client, email, "qa_reviewer")
        # Platform re-invite yields a delegatable invitation label while the
        # row that acceptance binds still carries the non-delegatable role.
        relabel = platform_client.post(
            _INVITE, json={"email": email, "assigned_roles": ["user"]}
        )
        assert relabel.status_code == 201, relabel.text
        invitation_id = relabel.json()["invitation_id"]
        before = _invitation_rows(engine, _TENANT_A, email)

        _as_tenant_admin(app)
        try:
            resp = platform_client.post(_reissue(invitation_id), json={})
        finally:
            _clear_actor(app)
        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"]["code"] == ROLE_NOT_DELEGATABLE
        assert "invitation_token" not in resp.text
        after = _invitation_rows(engine, _TENANT_A, email)
        assert [(r.id, r.role, r.status) for r in after] == [
            (r.id, r.role, r.status) for r in before
        ]
        assert _user_roles(engine, _TENANT_A, email) == ["qa_reviewer"]

    def test_platform_admin_reissue_with_non_delegatable_row_unaffected(
        self, platform_client: TestClient, engine
    ) -> None:
        email = "reissue-row-platform@example.com"
        invitation_id = _seed_platform_membership(platform_client, email, "qa_reviewer")
        resp = platform_client.post(_reissue(invitation_id), json={})
        assert resp.status_code == 201, resp.text


# ---------------------------------------------------------------------------
# FG-C1-INVITE-CEILING-COMPLETION-001 — H1: acceptance binds the unbound row
# whose email equals the invitation email stripped and lower-cased, while the
# (tenant_id, email) uniqueness is case-sensitive. The existing-membership
# ceiling must evaluate every unbound row in the tenant that matches the
# acceptance-normalized email, not only an exact-case match.
# ---------------------------------------------------------------------------


def _all_user_rows(engine, tenant_id: str, normalized: str) -> list:
    with engine.connect() as conn:
        return sorted(
            (r.email, r.role, r.identity_binding_status)
            for r in conn.execute(
                text(
                    "SELECT email, role, identity_binding_status FROM tenant_users "
                    "WHERE tenant_id = :t AND lower(trim(email)) = :e"
                ),
                {"t": tenant_id, "e": normalized},
            ).fetchall()
        )


def _all_invitation_rows(engine, tenant_id: str, normalized: str) -> list:
    with engine.connect() as conn:
        return sorted(
            (r.id, r.email, r.role, r.status, r.acceptance_token_hash, r.expires_at)
            for r in conn.execute(
                text(
                    "SELECT id, email, role, status, acceptance_token_hash, "
                    "expires_at FROM tenant_invitations "
                    "WHERE tenant_id = :t AND lower(trim(email)) = :e"
                ),
                {"t": tenant_id, "e": normalized},
            ).fetchall()
        )


def _assert_no_in_memory_side_effects() -> None:
    svc = get_admin_services()
    assert svc.invitation_repo.list_for_tenant(_TENANT_A, 500, 0) == []
    assert svc.audit_repo.list_for_tenant(_TENANT_A, 500, 0) == []


def _insert_unbound_row(engine, tenant_id: str, email: str, role: str) -> None:
    import uuid as _uuid

    from api.db import get_sessionmaker, set_tenant_context
    from api.db_models import TenantUser

    db = get_sessionmaker()()
    try:
        set_tenant_context(db, tenant_id)
        db.add(
            TenantUser(
                id=str(_uuid.uuid4()),
                tenant_id=tenant_id,
                email=email,
                display_name=email,
                role=role,
                identity_type="human",
                identity_binding_status="unbound",
                active=True,
            )
        )
        db.commit()
    finally:
        db.close()


class TestCaseVariantMembershipCeiling:
    @pytest.mark.parametrize(
        "variant",
        [
            "Victim-H1@Example.com",
            "VICTIM-H1@EXAMPLE.COM",
            "  victim-h1@example.com  ",
            "\tVictim-H1@example.COM ",
        ],
    )
    def test_case_variant_reinvite_of_non_delegatable_row_rejected(
        self, app, platform_client: TestClient, engine, variant: str
    ) -> None:
        email = "victim-h1@example.com"
        _seed_platform_membership(platform_client, email, "qa_reviewer")
        users_before = _all_user_rows(engine, _TENANT_A, email)
        invites_before = _all_invitation_rows(engine, _TENANT_A, email)

        _as_tenant_admin(app)
        try:
            resp = platform_client.post(
                _INVITE, json={"email": variant, "assigned_roles": ["user"]}
            )
        finally:
            _clear_actor(app)
        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"]["code"] == ROLE_NOT_DELEGATABLE
        assert "invitation_token" not in resp.text
        assert _all_user_rows(engine, _TENANT_A, email) == users_before
        assert _all_invitation_rows(engine, _TENANT_A, email) == invites_before
        _assert_no_in_memory_side_effects()

    def test_any_non_delegatable_case_variant_row_rejects(
        self, app, platform_client: TestClient, engine
    ) -> None:
        email = "multi-h1@example.com"
        # Delegatable exact row first, non-delegatable case variant second.
        _insert_unbound_row(engine, _TENANT_A, email, "user")
        _insert_unbound_row(engine, _TENANT_A, "Multi-H1@example.com", "qa_reviewer")
        users_before = _all_user_rows(engine, _TENANT_A, email)

        _as_tenant_admin(app)
        try:
            resp = platform_client.post(
                _INVITE, json={"email": email, "assigned_roles": ["user"]}
            )
        finally:
            _clear_actor(app)
        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"]["code"] == ROLE_NOT_DELEGATABLE
        assert _all_user_rows(engine, _TENANT_A, email) == users_before
        assert _all_invitation_rows(engine, _TENANT_A, email) == []
        _assert_no_in_memory_side_effects()

    def test_variant_exact_row_delegatable_but_bindable_row_forbidden(
        self, app, platform_client: TestClient, engine
    ) -> None:
        email = "bindable-h1@example.com"
        _insert_unbound_row(engine, _TENANT_A, email, "qa_reviewer")
        _insert_unbound_row(engine, _TENANT_A, "Bindable-H1@example.com", "user")

        _as_tenant_admin(app)
        try:
            resp = platform_client.post(
                _INVITE,
                json={"email": "Bindable-H1@example.com", "assigned_roles": ["user"]},
            )
        finally:
            _clear_actor(app)
        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"]["code"] == ROLE_NOT_DELEGATABLE
        assert _all_invitation_rows(engine, _TENANT_A, email) == []

    def test_case_variant_reissue_rejected(
        self, app, platform_client: TestClient, engine
    ) -> None:
        email = "reissue-h1@example.com"
        _seed_platform_membership(platform_client, email, "qa_reviewer")
        # Platform invite to a case variant inserts a second, delegatable row
        # and an invitation whose acceptance still binds the original row.
        variant = platform_client.post(
            _INVITE,
            json={"email": "Reissue-H1@Example.com", "assigned_roles": ["user"]},
        )
        assert variant.status_code == 201, variant.text
        invitation_id = variant.json()["invitation_id"]
        users_before = _all_user_rows(engine, _TENANT_A, email)
        invites_before = _all_invitation_rows(engine, _TENANT_A, email)

        _as_tenant_admin(app)
        try:
            resp = platform_client.post(_reissue(invitation_id), json={})
        finally:
            _clear_actor(app)
        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"]["code"] == ROLE_NOT_DELEGATABLE
        assert "invitation_token" not in resp.text
        assert _all_user_rows(engine, _TENANT_A, email) == users_before
        assert _all_invitation_rows(engine, _TENANT_A, email) == invites_before

    def test_case_variant_reinvite_of_delegatable_row_allowed(
        self, app, platform_client: TestClient, engine
    ) -> None:
        email = "ok-h1@example.com"
        _seed_platform_membership(platform_client, email, "client_read_only")
        _as_tenant_admin(app)
        try:
            resp = platform_client.post(
                _INVITE,
                json={"email": " OK-H1@Example.com ", "assigned_roles": ["user"]},
            )
        finally:
            _clear_actor(app)
        assert resp.status_code == 201, resp.text
        assert "invitation_token" in resp.json()

    def test_platform_admin_case_variant_reinvite_unaffected(
        self, platform_client: TestClient, engine
    ) -> None:
        email = "platform-h1@example.com"
        _seed_platform_membership(platform_client, email, "qa_reviewer")
        resp = platform_client.post(
            _INVITE,
            json={"email": "Platform-H1@Example.com", "assigned_roles": ["user"]},
        )
        assert resp.status_code == 201, resp.text

    def test_other_tenant_rows_do_not_affect_ceiling(
        self, app, platform_client: TestClient, engine
    ) -> None:
        email = "isolated-h1@example.com"
        _insert_unbound_row(engine, _TENANT_B, email, "qa_reviewer")
        b_before = _all_user_rows(engine, _TENANT_B, email)
        _as_tenant_admin(app)
        try:
            resp = platform_client.post(
                _INVITE,
                json={"email": "Isolated-H1@example.com", "assigned_roles": ["user"]},
            )
        finally:
            _clear_actor(app)
        assert resp.status_code == 201, resp.text
        assert _all_user_rows(engine, _TENANT_B, email) == b_before
        assert _all_invitation_rows(engine, _TENANT_B, email) == []


# ---------------------------------------------------------------------------
# FG-C1-INVITE-CEILING-COMPLETION-001 — G2: api/admin_identity.py create and
# resend invitation routes (scope admin:write + permission user.invite) are
# reachable by a delegated customer tenant_admin through the console BFF and
# must apply the same delegation ceiling. platform.admin stays exempt.
# ---------------------------------------------------------------------------


def _g2_create(tenant_id: str) -> str:
    return f"/admin/identity/tenants/{tenant_id}/invitations"


def _g2_resend(invitation_id: str) -> str:
    return f"/admin/identity/invitations/{invitation_id}/resend"


def _ready_identity_config(platform_client: TestClient, tenant_id: str) -> None:
    resp = platform_client.put(
        f"/admin/identity/tenants/{tenant_id}/config",
        json={
            "identity_mode": "managed",
            "provider": "auth0",
            "provisioning_status": "ready",
        },
    )
    assert resp.status_code == 200, resp.text


def _identity_audit_rows(engine, tenant_id: str, normalized: str) -> list:
    with engine.connect() as conn:
        return sorted(
            (r.event_type, r.affected_email)
            for r in conn.execute(
                text(
                    "SELECT event_type, affected_email FROM "
                    "tenant_identity_audit_events WHERE tenant_id = :t "
                    "AND lower(trim(affected_email)) = :e"
                ),
                {"t": tenant_id, "e": normalized},
            ).fetchall()
        )


# Acceptance binds normalize_invite_email (casefold) of the invitation
# email: "STRAßE-x@..." binds the row stored as "strasse-x@...".
_CASEFOLD_ROW = "strasse-x@example.com"
_CASEFOLD_INVITE = "STRAßE-x@example.com"


def _casefold_invitations(engine) -> list:
    with engine.connect() as conn:
        return list(
            conn.execute(
                text(
                    "SELECT id FROM tenant_invitations WHERE tenant_id = :t "
                    "AND (normalized_email = :n OR email = :e)"
                ),
                {"t": _TENANT_A, "n": _CASEFOLD_ROW, "e": _CASEFOLD_INVITE},
            ).fetchall()
        )


class TestCasefoldMembershipCeiling:
    def test_casefold_bindable_row_blocks_identity_admin_invite(
        self, app, platform_client: TestClient, engine
    ) -> None:
        _insert_unbound_row(engine, _TENANT_A, _CASEFOLD_ROW, "qa_reviewer")
        _as_tenant_admin(app)
        try:
            resp = platform_client.post(
                _INVITE,
                json={"email": _CASEFOLD_INVITE, "assigned_roles": ["user"]},
            )
        finally:
            _clear_actor(app)
        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"]["code"] == ROLE_NOT_DELEGATABLE
        assert _casefold_invitations(engine) == []
        assert _all_user_rows(engine, _TENANT_A, _CASEFOLD_ROW) == [
            (_CASEFOLD_ROW, "qa_reviewer", "unbound")
        ]
        _assert_no_in_memory_side_effects()


class TestAdminIdentityCreateCeiling:
    @pytest.mark.parametrize(
        "role",
        ["qa_reviewer", "platform_admin", "tenant_admin", "admin", " qa_reviewer "],
    )
    def test_tenant_admin_create_non_delegatable_role_rejected(
        self, app, platform_client: TestClient, engine, role: str
    ) -> None:
        _ready_identity_config(platform_client, _TENANT_A)
        email = f"g2-create-{role.strip()}@example.com"
        _as_tenant_admin(app)
        try:
            resp = platform_client.post(
                _g2_create(_TENANT_A), json={"email": email, "role": role}
            )
        finally:
            _clear_actor(app)
        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"]["code"] == ROLE_NOT_DELEGATABLE
        assert _all_invitation_rows(engine, _TENANT_A, email) == []
        assert _identity_audit_rows(engine, _TENANT_A, email) == []

    def test_tenant_admin_create_blocked_by_non_delegatable_unbound_row(
        self, app, platform_client: TestClient, engine
    ) -> None:
        _ready_identity_config(platform_client, _TENANT_A)
        email = "g2-create-row@example.com"
        _insert_unbound_row(engine, _TENANT_A, email, "qa_reviewer")
        _as_tenant_admin(app)
        try:
            resp = platform_client.post(
                _g2_create(_TENANT_A),
                json={"email": "G2-Create-Row@Example.com", "role": "user"},
            )
        finally:
            _clear_actor(app)
        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"]["code"] == ROLE_NOT_DELEGATABLE
        assert _all_invitation_rows(engine, _TENANT_A, email) == []

    def test_tenant_admin_create_delegatable_role_allowed(
        self, app, platform_client: TestClient, engine
    ) -> None:
        _ready_identity_config(platform_client, _TENANT_A)
        email = "g2-create-ok@example.com"
        _as_tenant_admin(app)
        try:
            resp = platform_client.post(
                _g2_create(_TENANT_A),
                json={"email": email, "role": "client_read_only"},
            )
        finally:
            _clear_actor(app)
        assert resp.status_code == 200, resp.text
        assert [r[2] for r in _all_invitation_rows(engine, _TENANT_A, email)] == [
            "client_read_only"
        ]

    def test_platform_admin_create_unaffected(
        self, platform_client: TestClient, engine
    ) -> None:
        _ready_identity_config(platform_client, _TENANT_A)
        email = "g2-create-platform@example.com"
        resp = platform_client.post(
            _g2_create(_TENANT_A), json={"email": email, "role": "qa_reviewer"}
        )
        assert resp.status_code == 200, resp.text

    def test_tenant_admin_cannot_create_in_other_tenant(
        self, app, platform_client: TestClient, engine
    ) -> None:
        email = "g2-create-cross@example.com"
        _as_tenant_admin(app)
        try:
            resp = platform_client.post(
                _g2_create(_TENANT_B), json={"email": email, "role": "user"}
            )
        finally:
            _clear_actor(app)
        assert resp.status_code in (401, 403, 404), resp.text
        assert _all_invitation_rows(engine, _TENANT_B, email) == []

    def test_ceiling_precedes_identity_config_check(
        self, app, platform_client: TestClient, engine
    ) -> None:
        # No identity config: the ceiling must reject (403) before the
        # configuration check, so no blocked-configuration audit event.
        email = "g2-create-noconfig@example.com"
        _as_tenant_admin(app)
        try:
            resp = platform_client.post(
                _g2_create(_TENANT_A), json={"email": email, "role": "tenant_admin"}
            )
        finally:
            _clear_actor(app)
        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"]["code"] == ROLE_NOT_DELEGATABLE
        assert _all_invitation_rows(engine, _TENANT_A, email) == []
        assert _identity_audit_rows(engine, _TENANT_A, email) == []

    def test_casefold_bindable_row_blocks_create(
        self, app, platform_client: TestClient, engine
    ) -> None:
        _ready_identity_config(platform_client, _TENANT_A)
        _insert_unbound_row(engine, _TENANT_A, _CASEFOLD_ROW, "qa_reviewer")
        _as_tenant_admin(app)
        try:
            resp = platform_client.post(
                _g2_create(_TENANT_A),
                json={"email": _CASEFOLD_INVITE, "role": "user"},
            )
        finally:
            _clear_actor(app)
        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"]["code"] == ROLE_NOT_DELEGATABLE
        assert _casefold_invitations(engine) == []

    def test_tenant_admin_create_padded_delegatable_role_persisted_normalized(
        self, app, platform_client: TestClient, engine
    ) -> None:
        _ready_identity_config(platform_client, _TENANT_A)
        email = "g2-create-padded@example.com"
        _as_tenant_admin(app)
        try:
            resp = platform_client.post(
                _g2_create(_TENANT_A), json={"email": email, "role": " user "}
            )
        finally:
            _clear_actor(app)
        assert resp.status_code == 200, resp.text
        assert resp.json()["role"] == "user"
        assert [r[2] for r in _all_invitation_rows(engine, _TENANT_A, email)] == [
            "user"
        ]

    def test_tenant_admin_cross_tenant_create_denied_by_tenant_boundary(
        self, app, platform_client: TestClient, engine
    ) -> None:
        # The tenant boundary must be decided before the role ceiling, so a
        # foreign tenant's request never yields ROLE_NOT_DELEGATABLE.
        email = "g2-create-cross-forbidden@example.com"
        _as_tenant_admin(app)
        try:
            resp = platform_client.post(
                _g2_create(_TENANT_B), json={"email": email, "role": "qa_reviewer"}
            )
        finally:
            _clear_actor(app)
        assert resp.status_code in (401, 403, 404), resp.text
        assert _error_code(resp) != ROLE_NOT_DELEGATABLE
        assert _all_invitation_rows(engine, _TENANT_B, email) == []
        assert _identity_audit_rows(engine, _TENANT_B, email) == []

    def test_platform_admin_padded_admin_role_requires_approval(
        self, app, platform_client: TestClient, engine
    ) -> None:
        resp = platform_client.put(
            f"/admin/identity/tenants/{_TENANT_A}/config",
            json={
                "identity_mode": "managed",
                "provider": "auth0",
                "provisioning_status": "ready",
                "capability_flags": {"require_approval_admin": True},
            },
        )
        assert resp.status_code == 200, resp.text
        email = "g2-create-approval@example.com"
        resp = platform_client.post(
            _g2_create(_TENANT_A), json={"email": email, "role": " admin "}
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["role"] == "admin"
        assert body["approval_required"] is True


def _platform_client_for(app, tenant_id: str) -> TestClient:
    key = mint_key(
        "governance:read",
        "governance:write",
        "admin:read",
        "admin:write",
        tenant_id=tenant_id,
        ttl_seconds=3600,
    )
    return TestClient(app, headers={"x-api-key": key})


def _error_code(resp) -> object:
    detail = resp.json().get("detail")
    return detail.get("code") if isinstance(detail, dict) else detail


class TestAdminIdentityResendCeiling:
    @pytest.mark.parametrize("stored", ["qa_reviewer", "platform_admin"])
    def test_tenant_admin_resend_non_delegatable_invitation_rejected(
        self, app, platform_client: TestClient, engine, stored: str
    ) -> None:
        email = f"g2-resend-{stored}@example.com"
        invitation_id = _seed_platform_membership(platform_client, email, stored)
        invites_before = _all_invitation_rows(engine, _TENANT_A, email)
        audit_before = _identity_audit_rows(engine, _TENANT_A, email)
        _as_tenant_admin(app)
        try:
            resp = platform_client.post(_g2_resend(invitation_id))
        finally:
            _clear_actor(app)
        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"]["code"] == ROLE_NOT_DELEGATABLE
        assert "invitation_url" not in resp.text
        assert _all_invitation_rows(engine, _TENANT_A, email) == invites_before
        assert _identity_audit_rows(engine, _TENANT_A, email) == audit_before

    def test_tenant_admin_resend_blocked_by_bindable_row_role(
        self, app, platform_client: TestClient, engine
    ) -> None:
        email = "g2-resend-row@example.com"
        _seed_platform_membership(platform_client, email, "qa_reviewer")
        # Delegatable invitation label; the row acceptance binds is not.
        relabel = platform_client.post(
            _INVITE, json={"email": email, "assigned_roles": ["user"]}
        )
        assert relabel.status_code == 201, relabel.text
        invitation_id = relabel.json()["invitation_id"]
        invites_before = _all_invitation_rows(engine, _TENANT_A, email)
        _as_tenant_admin(app)
        try:
            resp = platform_client.post(_g2_resend(invitation_id))
        finally:
            _clear_actor(app)
        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"]["code"] == ROLE_NOT_DELEGATABLE
        assert "invitation_url" not in resp.text
        assert _all_invitation_rows(engine, _TENANT_A, email) == invites_before

    def test_tenant_admin_resend_case_variant_invitation_rejected(
        self, app, platform_client: TestClient, engine
    ) -> None:
        email = "g2-resend-variant@example.com"
        _seed_platform_membership(platform_client, email, "qa_reviewer")
        variant = platform_client.post(
            _INVITE,
            json={"email": "G2-Resend-Variant@Example.com", "assigned_roles": ["user"]},
        )
        assert variant.status_code == 201, variant.text
        invitation_id = variant.json()["invitation_id"]
        invites_before = _all_invitation_rows(engine, _TENANT_A, email)
        _as_tenant_admin(app)
        try:
            resp = platform_client.post(_g2_resend(invitation_id))
        finally:
            _clear_actor(app)
        assert resp.status_code == 403, resp.text
        assert "invitation_url" not in resp.text
        assert _all_invitation_rows(engine, _TENANT_A, email) == invites_before

    def test_tenant_admin_resend_delegatable_invitation_allowed(
        self, app, platform_client: TestClient, engine
    ) -> None:
        email = "g2-resend-ok@example.com"
        _as_tenant_admin(app)
        try:
            created = platform_client.post(
                _INVITE, json={"email": email, "assigned_roles": ["client_read_only"]}
            )
            assert created.status_code == 201, created.text
            resp = platform_client.post(_g2_resend(created.json()["invitation_id"]))
        finally:
            _clear_actor(app)
        assert resp.status_code == 200, resp.text
        assert resp.json()["resent"] is True
        assert "invitation_url" in resp.json()

    def test_platform_admin_resend_unaffected(
        self, platform_client: TestClient, engine
    ) -> None:
        email = "g2-resend-platform@example.com"
        invitation_id = _seed_platform_membership(platform_client, email, "qa_reviewer")
        resp = platform_client.post(_g2_resend(invitation_id))
        assert resp.status_code == 200, resp.text
        assert "invitation_url" in resp.json()

    def test_tenant_admin_resend_non_delegatable_role_without_membership(
        self, app, platform_client: TestClient, engine
    ) -> None:
        # No tenant_users row: only the stored-role check can reject.
        _ready_identity_config(platform_client, _TENANT_A)
        email = "g2-resend-role-only@example.com"
        created = platform_client.post(
            _g2_create(_TENANT_A), json={"email": email, "role": "qa_reviewer"}
        )
        assert created.status_code == 200, created.text
        invitation_id = created.json()["id"]
        assert _all_user_rows(engine, _TENANT_A, email) == []
        invites_before = _all_invitation_rows(engine, _TENANT_A, email)
        audit_before = _identity_audit_rows(engine, _TENANT_A, email)
        _as_tenant_admin(app)
        try:
            resp = platform_client.post(_g2_resend(invitation_id))
        finally:
            _clear_actor(app)
        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"]["code"] == ROLE_NOT_DELEGATABLE
        assert _all_invitation_rows(engine, _TENANT_A, email) == invites_before
        assert _identity_audit_rows(engine, _TENANT_A, email) == audit_before

    def test_tenant_admin_cannot_resend_other_tenant_invitation(
        self, app, platform_client: TestClient, engine
    ) -> None:
        email = "g2-resend-cross@example.com"
        with _platform_client_for(app, _TENANT_B) as platform_b:
            _ready_identity_config(platform_b, _TENANT_B)
            created = platform_b.post(
                _g2_create(_TENANT_B), json={"email": email, "role": "qa_reviewer"}
            )
        assert created.status_code == 200, created.text
        invitation_id = created.json()["id"]
        invites_before = _all_invitation_rows(engine, _TENANT_B, email)
        audit_before = _identity_audit_rows(engine, _TENANT_B, email)
        _as_tenant_admin(app)
        try:
            resp = platform_client.post(_g2_resend(invitation_id))
        finally:
            _clear_actor(app)
        assert resp.status_code in (401, 403, 404), resp.text
        assert _error_code(resp) != ROLE_NOT_DELEGATABLE
        assert _all_invitation_rows(engine, _TENANT_B, email) == invites_before
        assert _identity_audit_rows(engine, _TENANT_B, email) == audit_before


# ---------------------------------------------------------------------------
# Correction 02 (R4): a stored invitation normalized_email written by a legacy
# writer as strip().lower() can diverge from normalize_invite_email (casefold).
# Reissue writes the new invitation with the casefold value, so the casefold
# target must always be checked, not only when normalized_email is absent.
# ---------------------------------------------------------------------------

_R4_INVITE = "STRAßE-r4@example.com"
_R4_LEGACY_NORMALIZED = "straße-r4@example.com"
_R4_CASEFOLD_ROW = "strasse-r4@example.com"


class TestDivergentStoredNormalizedEmail:
    def test_tenant_admin_reissue_checks_casefold_target(
        self, app, platform_client: TestClient, engine
    ) -> None:
        created = platform_client.post(
            _INVITE, json={"email": _R4_INVITE, "assigned_roles": ["user"]}
        )
        assert created.status_code == 201, created.text
        invitation_id = created.json()["invitation_id"]
        reset_admin_services()
        with engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE tenant_invitations SET normalized_email = :n WHERE id = :i"
                ),
                {"n": _R4_LEGACY_NORMALIZED, "i": invitation_id},
            )
        _insert_unbound_row(engine, _TENANT_A, _R4_CASEFOLD_ROW, "qa_reviewer")
        users_before = _all_user_rows(engine, _TENANT_A, _R4_CASEFOLD_ROW)
        invites_before = _all_invitation_rows(engine, _TENANT_A, _R4_CASEFOLD_ROW)
        legacy_before = _all_invitation_rows(engine, _TENANT_A, _R4_LEGACY_NORMALIZED)
        _as_tenant_admin(app)
        try:
            resp = platform_client.post(_reissue(invitation_id), json={})
        finally:
            _clear_actor(app)
        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"]["code"] == ROLE_NOT_DELEGATABLE
        assert "invitation_token" not in resp.text
        assert _all_user_rows(engine, _TENANT_A, _R4_CASEFOLD_ROW) == users_before
        assert (
            _all_invitation_rows(engine, _TENANT_A, _R4_CASEFOLD_ROW) == invites_before
        )
        assert (
            _all_invitation_rows(engine, _TENANT_A, _R4_LEGACY_NORMALIZED)
            == legacy_before
        )

    def test_tenant_admin_resend_checks_casefold_target(
        self, app, platform_client: TestClient, engine
    ) -> None:
        created = platform_client.post(
            _INVITE, json={"email": _R4_INVITE, "assigned_roles": ["user"]}
        )
        assert created.status_code == 201, created.text
        invitation_id = created.json()["invitation_id"]
        with engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE tenant_invitations SET normalized_email = :n WHERE id = :i"
                ),
                {"n": _R4_LEGACY_NORMALIZED, "i": invitation_id},
            )
        _insert_unbound_row(engine, _TENANT_A, _R4_CASEFOLD_ROW, "qa_reviewer")
        legacy_before = _all_invitation_rows(engine, _TENANT_A, _R4_LEGACY_NORMALIZED)
        _as_tenant_admin(app)
        try:
            resp = platform_client.post(_g2_resend(invitation_id))
        finally:
            _clear_actor(app)
        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"]["code"] == ROLE_NOT_DELEGATABLE
        assert "invitation_url" not in resp.text
        assert (
            _all_invitation_rows(engine, _TENANT_A, _R4_LEGACY_NORMALIZED)
            == legacy_before
        )
