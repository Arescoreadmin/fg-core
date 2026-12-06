"""FG-FA-SCAN-AUTH-PG-BIND-001 — scan authorization on PostgreSQL, consent to evidence.

The production identity split (as in FG-FA-RLS-DRIFT-001 / FG-AUDIT-COVERAGE-
REPAIR-001): FG_DB_URL is a fresh LOGIN role that is NOSUPERUSER, NOBYPASSRLS,
NOINHERIT and owns nothing; FG_DB_MIGRATION_URL owns the schema and the real
api.db.init_db applies DDL (through 0211) there. The full FastAPI app runs on the
runtime role with canonical API keys; customer approvers are Auth0 humans whose
membership the real IdentityResolver binds (only the JWT signature check is
stubbed). Committed state is read back through the owner connection.

On unchanged main every statement with a ``:param::type`` placeholder failed
(SQLAlchemy text() does not treat ``:name::type`` as a bind parameter, so the
literal reached PostgreSQL: SyntaxError at ":"), the activate route always
answered 403 (the auth gate's public "/activate" suffix skipped key
authentication), customer approval answered 503 (IdentityResolver's untyped
``:tenant_id IS NULL``: AmbiguousParameter), and an approval denial answered 500
(its audit row was written after a rollback cleared the tenant binding). So no
active scan authorization could be created and no network, DNS/email or
web-headers scan could be admitted. These tests prove the repaired chain:
consent receipt -> approval -> scope bound to it -> activation -> dispatch-time
admission -> worker-start revalidation -> per-target checkpoints -> evidence
stamped with the authorization -> revocation and expiry fail closed.

External I/O is replaced only at the network boundary (DNS resolution of the
validators, the HTTP client, sockets, DNS queries) with deterministic local
fixtures; the authorization authority, guard and validators are real. Nothing
leaves the host. Skips without FG_DB_URL (PostgreSQL); fails when
FG_EXPECT_PG_MAJOR is set. All tenants, keys, identities and targets are
synthetic.
"""

from __future__ import annotations

import contextlib
import json
import threading
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, cast
from unittest.mock import patch

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import CursorResult, Engine, make_url

# A public, non-reserved address the synthetic hostnames resolve to. It is never
# contacted: every outbound call is replaced by a local fixture below.
SYN_IP = "93.184.216.34"
SYN_HOSTS = {
    "app.syn-scan.test": [SYN_IP],
    "other.syn-scan.test": [SYN_IP],
    "mail.syn-scan.test": [SYN_IP],
}


def _pg_url() -> str:
    from tests.test_rls_fail_closed_postgres import _db_url

    return _db_url()


@dataclass
class H:
    owner: Engine
    client: Any
    tenants: dict[str, str]
    keys: dict[str, str]
    role: str
    outbound: list[tuple[str, str]] = field(default_factory=list)
    on_http: list[Any] = field(default_factory=list)

    def call(self, method: str, path: str, who: str | None, **kw):
        headers = dict(kw.pop("headers", {}))
        if who is not None:
            headers.setdefault("X-API-Key", self.keys[who])
        return self.client.request(method, path, headers=headers, **kw)

    def fa(self, method: str, path: str, who: str | None, **kw):
        return self.call(method, "/field-assessment" + path, who, **kw)

    def sql(self, query: str, **params: Any) -> list[Any]:
        with self.owner.connect() as conn:
            return list(conn.execute(text(query), params).fetchall())

    def run(self, query: str, **params: Any) -> None:
        with self.owner.begin() as conn:
            conn.execute(text(query), params)

    def scan_events(self, eng: str, event_type: str | None = None) -> list[Any]:
        q = "SELECT * FROM fa_scan_audit_events WHERE engagement_id = :e"
        if event_type:
            q += " AND event_type = :t"
        return self.sql(q + " ORDER BY created_at", e=eng, t=event_type)


@pytest.fixture(scope="module")
def h() -> Iterator[H]:
    su = create_engine(_pg_url(), future=True)
    from tests.test_rls_fail_closed_postgres import assert_expected_pg_major

    assert_expected_pg_major(su)
    role, password = f"fg_app_sa_{uuid.uuid4().hex[:8]}", uuid.uuid4().hex
    with su.begin() as conn:
        conn.execute(
            text(
                f"CREATE ROLE {role} LOGIN PASSWORD '{password}' NOSUPERUSER"
                " NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT"
            )
        )
    runtime_url = (
        make_url(su.url.render_as_string(hide_password=False))
        .set(username=role, password=password)
        .render_as_string(hide_password=False)
    )
    mp = pytest.MonkeyPatch()
    mp.setenv("FG_ENV", "test")
    mp.setenv("FG_DB_BACKEND", "postgres")
    mp.setenv("FG_AUTH_ENABLED", "1")
    mp.setenv("FG_API_KEY", "")
    mp.setenv("FG_DB_URL", runtime_url)
    mp.setenv("FG_DB_MIGRATION_URL", su.url.render_as_string(hide_password=False))
    mp.setenv("FG_KEY_PEPPER", f"synthetic-test-pepper-{uuid.uuid4().hex}")
    mp.setenv("FG_AUTH0_DOMAIN", "test.auth0.com")
    from api.db import init_db, reset_engine_cache

    reset_engine_cache()
    harness: H | None = None
    try:
        init_db()
        tenants = {w: f"syn-sa-{w.lower()}-{uuid.uuid4().hex[:8]}" for w in "AB"}
        with su.begin() as conn:
            for t in tenants.values():
                conn.execute(
                    text(
                        "INSERT INTO tenants (tenant_id, display_name, lifecycle_state)"
                        " VALUES (:t, :dn, 'active') ON CONFLICT DO NOTHING"
                    ),
                    {"t": t, "dn": f"Synthetic {t}"},
                )
        from fastapi.testclient import TestClient

        from api.auth_scopes import mint_key
        from api.main import build_app

        scopes = ("governance:read", "governance:write")
        keys = {w: mint_key(*scopes, tenant_id=t) for w, t in tenants.items()}
        client = TestClient(build_app(auth_enabled=True), raise_server_exceptions=False)
        harness = H(su, client, tenants, keys, role)
        with _local_network(harness):
            yield harness
    finally:
        reset_engine_cache()
        mp.undo()
        reset_engine_cache()
        with su.begin() as conn:
            conn.execute(text(f"DROP OWNED BY {role}"))
            conn.execute(text(f"DROP ROLE {role}"))
        su.dispose()


# ─────────────────────────────────────────────────────────────────────────────
# Local network fixtures (the only replaced boundary)
# ─────────────────────────────────────────────────────────────────────────────


@contextlib.contextmanager
def _local_network(hx: H) -> Iterator[None]:
    import httpx

    import api.field_assessment as fa
    from services.connectors.dns_email import runner as dns_runner
    from services.connectors.collection_status import DnsQueryStatus
    from services.connectors.network_scan import runner as net_runner
    from services.connectors.web_headers import runner as web_runner

    def _resolve(host: str) -> list[str]:
        if host in SYN_HOSTS:
            return list(SYN_HOSTS[host])
        raise OSError(f"synthetic resolver: unknown host {host!r}")

    real_client = httpx.Client

    def _handler(request: httpx.Request) -> httpx.Response:
        hx.outbound.append(("http", request.url.host or ""))
        for hook in list(hx.on_http):
            hook(request)
        return httpx.Response(
            200,
            headers={"content-type": "text/html", "x-content-type-options": "nosniff"},
            request=request,
        )

    def _client(*a: Any, **kw: Any) -> httpx.Client:
        kw["transport"] = httpx.MockTransport(_handler)
        return real_client(*a, **kw)

    def _probe(host: str, port: int) -> bool:
        hx.outbound.append(("tcp", f"{host}:{port}"))
        return port == 443

    def _tls(host: str) -> dict[str, Any]:
        hx.outbound.append(("tls", host))
        return {"tls_version": "TLSv1.3", "cert_expires_at": None, "error": None}

    def _dns(name: str, rdtype: str):
        hx.outbound.append(("dns", f"{name}/{rdtype}"))
        return dns_runner.DnsQueryOutcome(records=[], status=DnsQueryStatus.NO_DATA)

    with contextlib.ExitStack() as stack:
        for validator in (
            fa._safe_validator,
            web_runner._validator,
            net_runner._validator,
        ):
            stack.enter_context(patch.object(validator, "_resolve", _resolve))
        stack.enter_context(patch.object(web_runner.httpx, "Client", _client))
        stack.enter_context(patch.object(net_runner, "_probe_port", _probe))
        stack.enter_context(patch.object(net_runner, "_check_tls", _tls))
        stack.enter_context(patch.object(dns_runner, "_dns_query", _dns))
        yield


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────


def _engagement(hx: H, who: str) -> str:
    r = hx.fa(
        "POST",
        "/engagements",
        who,
        json={
            "client_name": "Syn Scan Co",
            "assessor_id": "syn-assessor",
            "assessment_type": "ai_governance",
        },
    )
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _iso(delta: timedelta) -> str:
    return (datetime.now(timezone.utc) + delta).isoformat().replace("+00:00", "Z")


def _targets(host: str = "app.syn-scan.test", ops=("web_headers",)) -> list[dict]:
    return [{"target": host, "type": "fqdn", "operations": list(ops)}]


def _create(hx: H, who: str | None, eng: str, **over: Any):
    body = {
        "authorization_ref": "ROE-SYN-1",
        "approved_targets": _targets(),
        "expires_at": _iso(timedelta(days=30)),
        **over,
    }
    return hx.fa("POST", f"/engagements/{eng}/scan-authorizations", who, json=body)


def _activate(hx: H, who: str | None, eng: str, aid: str, **body: Any):
    return hx.fa(
        "POST", f"/engagements/{eng}/scan-authorizations/{aid}/activate", who, json=body
    )


def _revoke(hx: H, who: str, eng: str, aid: str):
    return hx.fa(
        "POST",
        f"/engagements/{eng}/scan-authorizations/{aid}/revoke",
        who,
        json={"revocation_reason": "synthetic revocation"},
    )


def _active_scope(hx: H, who: str, eng: str, targets: list[dict] | None = None) -> str:
    r = _create(hx, who, eng, **({"approved_targets": targets} if targets else {}))
    assert r.status_code == 201, r.text
    aid = r.json()["authorization_id"]
    a = _activate(hx, who, eng, aid)
    assert a.status_code == 200, a.text
    return aid


def _scope_row(hx: H, aid: str) -> Any:
    return hx.sql(
        "SELECT tenant_id, engagement_id, status, version, customer_receipt_id,"
        " revoked_at, approved_by FROM fa_scan_authorizations WHERE id = CAST(:i AS uuid)",
        i=aid,
    )[0]


@contextlib.contextmanager
def _human(
    hx: H, who: str, role: str = "client_security_owner", active: bool = True
) -> Iterator[dict[str, str]]:
    """An Auth0 human bound to tenant *who* with *role*; yields request headers."""
    from api.actor_context import ActorContext
    from api.db import tenant_session
    from tests.security.test_membership_versioning import _user

    sub = f"auth0|syn-{uuid.uuid4().hex[:10]}"
    with tenant_session(hx.tenants[who]) as db:
        _user(
            db,
            tenant_id=hx.tenants[who],
            email=f"{uuid.uuid4().hex[:8]}@example.com",
            subject=sub,
            issuer="https://test.auth0.com/",
            role=role,
            active=active,
        )
    actor = ActorContext(
        subject=sub,
        email="customer@example.com",
        name="Syn Customer",
        permissions=frozenset(),
        roles=[],
        auth_source="oidc_auth0",
        tenant_id=hx.tenants[who],
        email_verified=True,
    )
    with patch("api.identity_providers.auth0.validate_auth0_token", return_value=actor):
        yield {"Authorization": "Bearer syn-jwt", "X-API-Key": hx.keys[who]}


def _receipt(
    hx: H, who: str, eng: str, targets: list[dict] | None = None, ops=("web_headers",)
) -> str:
    r = hx.fa(
        "POST",
        f"/engagements/{eng}/customer-authorizations",
        who,
        json={
            "customer_org_name": "Syn Scan Co",
            "assessment_purpose": "synthetic assessment",
            "rules_of_engagement_ref": "ROE-SYN-1",
            "approved_targets": targets or _targets(ops=ops),
            "authorized_operations": list(ops),
            "window_start": _iso(-timedelta(days=1)),
            "window_end": _iso(timedelta(days=60)),
        },
    )
    assert r.status_code == 201, r.text
    return r.json()["receipt_id"]


def _approve(hx: H, who: str, eng: str, rid: str, version: str | None = None):
    from services.field_assessment.customer_authorization import (
        CONSENT_STATEMENT_VERSION,
    )

    with _human(hx, who) as headers:
        return hx.fa(
            "POST",
            f"/engagements/{eng}/customer-authorizations/{rid}/approve",
            None,
            headers=headers,
            json={
                "acknowledge_consent_statement_version": version
                or CONSENT_STATEMENT_VERSION
            },
        )


def _web_scan(hx: H, who: str, eng: str, targets=("https://app.syn-scan.test",)):
    return hx.fa(
        "POST",
        f"/engagements/{eng}/connector-runs/web-headers/initiate",
        who,
        json={"targets": list(targets)},
    )


def _jobs(hx: H, eng: str) -> list[Any]:
    return hx.sql(
        "SELECT id, status, scanner_type FROM fa_scan_jobs WHERE engagement_id = :e",
        e=eng,
    )


# ─────────────────────────────────────────────────────────────────────────────
# Environment
# ─────────────────────────────────────────────────────────────────────────────


def test_runtime_role_is_the_restricted_production_shape(h: H) -> None:
    su, bypass, owns = h.sql(
        "SELECT rolsuper, rolbypassrls, (SELECT count(*) FROM pg_class"
        " WHERE relowner = r.oid) FROM pg_roles r WHERE rolname = :r",
        r=h.role,
    )[0]
    assert (su, bypass, owns) == (False, False, 0)
    from api.db import get_engine

    assert get_engine().url.username == h.role
    forced = h.sql(
        "SELECT bool_and(relrowsecurity AND relforcerowsecurity) FROM pg_class WHERE"
        " relname IN ('fa_scan_authorizations','fa_customer_authorization_receipts',"
        " 'fa_scan_evidence_envelopes','fa_evidence_custody_events','fa_scan_audit_events')"
    )[0][0]
    assert forced is True


# ─────────────────────────────────────────────────────────────────────────────
# A–E, L, M, Z: the five REST routes
# ─────────────────────────────────────────────────────────────────────────────


def test_route_lifecycle_create_list_activate_status_revoke(h: H) -> None:
    eng = _engagement(h, "A")
    r = _create(h, "A", eng)
    assert r.status_code == 201, r.text
    aid = r.json()["authorization_id"]
    assert r.json()["status"] == "draft"
    row = _scope_row(h, aid)
    assert (row[0], row[1], row[2], row[3]) == (h.tenants["A"], eng, "draft", 1)

    # B/C: the legitimate tenant sees the record (positive control, not an empty 200)
    listed = h.fa("GET", f"/engagements/{eng}/scan-authorizations", "A")
    assert listed.status_code == 200
    assert [x["authorization_id"] for x in listed.json()["authorizations"]] == [aid]

    status = h.fa(
        "GET", f"/engagements/{eng}/scan-authorizations/effective-status", "A"
    )
    assert status.status_code == 200
    assert status.json()["effective"] is False
    assert status.json()["reason_code"] == "NO_ACTIVE_AUTHORIZATION"

    # D: activation (the route authenticates its key; see require_scopes)
    a = _activate(h, "A", eng, aid)
    assert a.status_code == 200, a.text
    assert a.json()["status"] == "active"
    row = _scope_row(h, aid)
    assert row[2] == "active" and row[3] == 2 and row[6]  # approved_by attributed
    eff = h.fa("GET", f"/engagements/{eng}/scan-authorizations/effective-status", "A")
    assert eff.json()["effective"] is True
    assert eff.json()["scope_authorization_id"] == aid

    # D': a second activation is a lost CAS, not a second transition
    again = _activate(h, "A", eng, aid)
    assert again.status_code == 404
    assert _scope_row(h, aid)[3] == 2

    # E: revocation; revoked cannot be re-activated
    rv = _revoke(h, "A", eng, aid)
    assert rv.status_code == 200 and rv.json()["status"] == "revoked"
    assert _scope_row(h, aid)[5] is not None
    assert _revoke(h, "A", eng, aid).status_code == 404
    assert _activate(h, "A", eng, aid).status_code == 404
    assert _scope_row(h, aid)[2] == "revoked"
    eff = h.fa("GET", f"/engagements/{eng}/scan-authorizations/effective-status", "A")
    assert eff.json()["effective"] is False

    # U: each transition wrote exactly one attributable audit event
    types = [e._mapping["event_type"] for e in h.scan_events(eng)]
    assert types.count("scan.authorization.created") == 1
    assert types.count("scan.authorization.activated") == 1
    assert types.count("scan.authorization.revoked") == 1
    for e in h.scan_events(eng):
        m = e._mapping
        assert m["tenant_id"] == h.tenants["A"] and m["actor"]
        summary = json.loads(m["payload_summary"] or "{}")
        if m["event_type"] in (
            "scan.authorization.created",
            "scan.authorization.activated",
        ):
            assert summary["authorization_id"] == aid
            assert len(summary["scope_sha256"]) == 64
            assert "app.syn-scan.test" not in m["payload_summary"]


def test_malformed_input_is_deterministic_and_never_reaches_sql(h: H) -> None:
    eng = _engagement(h, "A")
    for bad in ("not-a-uuid", "1' OR '1'='1", "00000000-0000-0000-0000-00000000000g"):
        assert _activate(h, "A", eng, bad).status_code == 404
        assert _revoke(h, "A", eng, bad).status_code == 404
    assert _activate(h, "A", eng, str(uuid.uuid4())).status_code == 404
    assert _create(h, "A", eng, expires_at="next tuesday").status_code == 422
    assert _create(h, "A", eng, effective_from="2026-13-45").status_code == 422
    r = _create(h, "A", eng, customer_receipt_id="not-a-uuid")
    assert r.status_code == 409
    assert (
        h.sql("SELECT id FROM fa_scan_authorizations WHERE engagement_id = :e", e=eng)
        == []
    )


def test_sql_injection_payloads_stay_data(h: H) -> None:
    eng = _engagement(h, "A")
    evil = "ROE'); DELETE FROM fa_scan_authorizations; --"
    r = _create(h, "A", eng, authorization_ref=evil)
    assert r.status_code == 201
    aid = r.json()["authorization_id"]
    stored = h.sql(
        "SELECT authorization_ref FROM fa_scan_authorizations WHERE id = CAST(:i AS uuid)",
        i=aid,
    )
    assert stored == [(evil,)]
    listed = h.fa("GET", f"/engagements/{eng}/scan-authorizations", "A").json()
    assert [x["authorization_ref"] for x in listed["authorizations"]] == [evil]


# ─────────────────────────────────────────────────────────────────────────────
# F–K, X: isolation
# ─────────────────────────────────────────────────────────────────────────────


def test_cross_tenant_and_cross_engagement_are_denied(h: H) -> None:
    eng_a, eng_b, eng_a2 = _engagement(h, "A"), _engagement(h, "B"), _engagement(h, "A")
    aid = _create(h, "A", eng_a).json()["authorization_id"]
    before = [tuple(_scope_row(h, aid))]

    # F/G: tenant B, on A's engagement or its own, cannot see or touch A's record
    assert _create(h, "B", eng_a).status_code == 404
    assert (
        h.fa("GET", f"/engagements/{eng_a}/scan-authorizations", "B").status_code == 404
    )
    assert _activate(h, "B", eng_a, aid).status_code == 404
    assert _activate(h, "B", eng_b, aid).status_code == 404
    assert _revoke(h, "B", eng_b, aid).status_code == 404
    listed_b = h.fa("GET", f"/engagements/{eng_b}/scan-authorizations", "B")
    assert listed_b.status_code == 200 and listed_b.json()["authorizations"] == []
    # I: same tenant, another engagement: the id does not cross engagements
    assert _activate(h, "A", eng_a2, aid).status_code == 404
    assert [tuple(_scope_row(h, aid))] == before

    # J/K/X: with no or empty tenant context the runtime role sees no row and
    # cannot write one; with B bound it sees none of A's
    from api.db import get_engine, tenant_session

    with get_engine().connect() as conn:
        assert (
            conn.execute(text("SELECT count(*) FROM fa_scan_authorizations")).scalar()
            == 0
        )
        conn.execute(text("SELECT set_config('app.tenant_id', '', true)"))
        assert (
            conn.execute(text("SELECT count(*) FROM fa_scan_authorizations")).scalar()
            == 0
        )
    with tenant_session(h.tenants["B"]) as db:
        assert (
            db.execute(
                text(
                    "SELECT count(*) FROM fa_scan_authorizations WHERE id = CAST(:i AS uuid)"
                ),
                {"i": aid},
            ).scalar()
            == 0
        )
        updated = cast(
            "CursorResult[Any]",
            db.execute(
                text(
                    "UPDATE fa_scan_authorizations SET status = 'active'"
                    " WHERE id = CAST(:i AS uuid)"
                ),
                {"i": aid},
            ),
        ).rowcount
        assert updated == 0
        db.rollback()

    # missing credential
    assert _create(h, None, eng_a).status_code == 401
    assert _activate(h, None, eng_a, aid).status_code == 401


def test_pooled_connections_keep_tenants_apart(h: H) -> None:
    from api.db import get_engine

    eng_a, eng_b = _engagement(h, "A"), _engagement(h, "B")
    for _ in range(3):
        for who, eng in (("A", eng_a), ("B", eng_b)):
            assert _create(h, who, eng).status_code == 201
            with get_engine().connect() as conn:
                ctx = conn.execute(
                    text("SELECT current_setting('app.tenant_id', true)")
                ).scalar()
                assert (ctx or "") == ""
    for who, eng in (("A", eng_a), ("B", eng_b)):
        rows = h.fa("GET", f"/engagements/{eng}/scan-authorizations", who).json()
        assert len(rows["authorizations"]) == 3
    tenants = {
        r[0]
        for r in h.sql(
            "SELECT tenant_id FROM fa_scan_authorizations WHERE engagement_id IN (:a, :b)",
            a=eng_a,
            b=eng_b,
        )
    }
    assert tenants == {h.tenants["A"], h.tenants["B"]}


# ─────────────────────────────────────────────────────────────────────────────
# S, U: atomicity
# ─────────────────────────────────────────────────────────────────────────────


def test_audit_failure_rolls_back_each_transition(h: H) -> None:
    import api.field_assessment as fa

    eng = _engagement(h, "A")
    boom = RuntimeError("synthetic audit store failure")
    with patch.object(fa, "_c6_write_audit_event", side_effect=boom):
        assert _create(h, "A", eng).status_code == 500
    assert (
        h.sql("SELECT id FROM fa_scan_authorizations WHERE engagement_id = :e", e=eng)
        == []
    )

    aid = _create(h, "A", eng).json()["authorization_id"]
    with patch.object(fa, "_c6_write_audit_event", side_effect=boom):
        assert _activate(h, "A", eng, aid).status_code == 500
    assert _scope_row(h, aid)[2:4] == ("draft", 1)
    assert _activate(h, "A", eng, aid).status_code == 200
    with patch.object(fa, "_c6_write_audit_event", side_effect=boom):
        assert _revoke(h, "A", eng, aid).status_code == 500
    assert _scope_row(h, aid)[2] == "active" and _scope_row(h, aid)[5] is None
    types = [e._mapping["event_type"] for e in h.scan_events(eng)]
    assert types == ["scan.authorization.created", "scan.authorization.activated"]


# ─────────────────────────────────────────────────────────────────────────────
# V: concurrency
# ─────────────────────────────────────────────────────────────────────────────


def _parallel(n: int, fn) -> list[Any]:
    barrier = threading.Barrier(n)
    out: list[Any] = [None] * n

    def _run(i: int) -> None:
        barrier.wait()
        out[i] = fn()

    threads = [threading.Thread(target=_run, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    return out


def test_concurrent_activation_and_revocation_are_single_transitions(h: H) -> None:
    eng = _engagement(h, "A")
    aid = _create(h, "A", eng).json()["authorization_id"]
    codes = sorted(
        r.status_code for r in _parallel(6, lambda: _activate(h, "A", eng, aid))
    )
    assert codes == [200] + [404] * 5
    assert _scope_row(h, aid)[3] == 2
    codes = sorted(
        r.status_code for r in _parallel(6, lambda: _revoke(h, "A", eng, aid))
    )
    assert codes == [200] + [404] * 5
    types = [e._mapping["event_type"] for e in h.scan_events(eng)]
    assert types.count("scan.authorization.activated") == 1
    assert types.count("scan.authorization.revoked") == 1


# ─────────────────────────────────────────────────────────────────────────────
# Consent: H, receipt ownership, identity resolution
# ─────────────────────────────────────────────────────────────────────────────


def test_customer_consent_chain_binds_scope_to_an_approved_receipt(
    h: H, monkeypatch
) -> None:
    monkeypatch.setenv("FG_SCAN_REQUIRE_CUSTOMER_CONSENT", "1")
    eng = _engagement(h, "A")

    # consent required: an unbound scope cannot be activated
    unbound = _create(h, "A", eng).json()["authorization_id"]
    r = _activate(h, "A", eng, unbound)
    assert r.status_code == 409
    assert r.json()["detail"]["code"] == "CUSTOMER_AUTHORIZATION_REQUIRED"
    assert _scope_row(h, unbound)[2] == "draft"

    rid = _receipt(h, "A", eng)
    # pending receipt cannot back a scope
    assert _create(h, "A", eng, customer_receipt_id=rid).status_code == 409
    # wrong consent statement: clean 409 with an audit record (was 500)
    bad = _approve(h, "A", eng, rid, version="syn-wrong-version")
    assert bad.status_code == 409, bad.text
    assert h.scan_events(eng, "scan.consent.approval_denied")
    # the verified customer approves (Auth0 membership bound by IdentityResolver)
    ok = _approve(h, "A", eng, rid)
    assert ok.status_code == 200, ok.text
    assert ok.json()["status"] == "approved"

    # scope wider than the receipt is refused
    wide = _create(
        h,
        "A",
        eng,
        customer_receipt_id=rid,
        approved_targets=_targets("other.syn-scan.test"),
    )
    assert wide.status_code == 409
    # an API key (not a human customer) cannot approve consent
    rid2 = _receipt(h, "A", eng)
    from services.field_assessment.customer_authorization import (
        CONSENT_STATEMENT_VERSION,
    )

    k = h.fa(
        "POST",
        f"/engagements/{eng}/customer-authorizations/{rid2}/approve",
        "A",
        json={"acknowledge_consent_statement_version": CONSENT_STATEMENT_VERSION},
    )
    assert k.status_code == 403

    bound = _create(h, "A", eng, customer_receipt_id=rid)
    assert bound.status_code == 201, bound.text
    aid = bound.json()["authorization_id"]
    assert _activate(h, "A", eng, aid).status_code == 200
    eff = h.fa(
        "GET", f"/engagements/{eng}/scan-authorizations/effective-status", "A"
    ).json()
    assert eff["effective"] is True and eff["consent_status"] == "CUSTOMER_APPROVED"
    assert eff["customer_receipt_id"] == rid
    assert str(_scope_row(h, aid)[4]) == rid

    # the consent-bound scope admits the scan, and the evidence carries the
    # customer receipt that authorized it (consent -> execution -> evidence)
    h.outbound.clear()
    scan = _web_scan(h, "A", eng)
    assert scan.status_code in (200, 202), scan.text
    assert ("http", "app.syn-scan.test") in h.outbound
    env = h.sql(
        "SELECT authorization_ref, customer_receipt_id FROM fa_scan_evidence_envelopes"
        " WHERE engagement_id = :e",
        e=eng,
    )
    assert env and {(str(a), str(r)) for a, r in env} == {(aid, rid)}


def test_foreign_receipts_cannot_back_a_scope(h: H, monkeypatch) -> None:
    monkeypatch.setenv("FG_SCAN_REQUIRE_CUSTOMER_CONSENT", "1")
    eng_a, eng_a2, eng_b = _engagement(h, "A"), _engagement(h, "A"), _engagement(h, "B")
    rid_b = _receipt(h, "B", eng_b)
    assert _approve(h, "B", eng_b, rid_b).status_code == 200
    rid_a2 = _receipt(h, "A", eng_a2)
    assert _approve(h, "A", eng_a2, rid_a2).status_code == 200
    # H: another tenant's approved receipt
    assert _create(h, "A", eng_a, customer_receipt_id=rid_b).status_code == 409
    # another engagement's approved receipt, same tenant
    assert _create(h, "A", eng_a, customer_receipt_id=rid_a2).status_code == 409
    # B's customer cannot approve A's receipt
    rid_a = _receipt(h, "A", eng_a)
    with _human(h, "B") as headers:
        from services.field_assessment.customer_authorization import (
            CONSENT_STATEMENT_VERSION,
        )

        x = h.fa(
            "POST",
            f"/engagements/{eng_a}/customer-authorizations/{rid_a}/approve",
            None,
            headers=headers,
            json={"acknowledge_consent_statement_version": CONSENT_STATEMENT_VERSION},
        )
    assert x.status_code in (403, 404)
    status = h.sql(
        "SELECT status FROM fa_customer_authorization_receipts WHERE id = CAST(:i AS uuid)",
        i=rid_a,
    )[0][0]
    assert status != "approved", status
    assert (
        h.sql("SELECT id FROM fa_scan_authorizations WHERE engagement_id = :e", e=eng_a)
        == []
    )


def test_identity_resolution_on_postgres(h: H) -> None:
    """FG-IDENTITY-RESOLVER-PG-BIND-001: bound, active members resolve; unbound,
    inactive and foreign-tenant identities are still denied."""
    from api.db import tenant_session
    from services.identity_resolver import IdentityResolutionError, IdentityResolver

    sub = f"auth0|syn-{uuid.uuid4().hex[:8]}"
    from tests.security.test_membership_versioning import _user

    with tenant_session(h.tenants["A"]) as db:
        _user(
            db,
            tenant_id=h.tenants["A"],
            email=f"{uuid.uuid4().hex[:8]}@example.com",
            subject=sub,
            issuer="https://test.auth0.com/",
        )
        resolver = IdentityResolver()
        p = resolver.resolve_or_deny(
            db,
            provider="auth0",
            issuer="https://test.auth0.com/",
            subject=sub,
            tenant_id=h.tenants["A"],
        )
        assert p.tenant_id == h.tenants["A"]
        assert (
            resolver.resolve(
                db, provider="auth0", issuer="https://test.auth0.com/", subject=sub
            )
            is not None
        )
        with pytest.raises(IdentityResolutionError):
            resolver.resolve_or_deny(
                db,
                provider="auth0",
                issuer="https://test.auth0.com/",
                subject="auth0|nobody",
                tenant_id=h.tenants["A"],
            )
        with pytest.raises(IdentityResolutionError):
            resolver.resolve_or_deny(
                db,
                provider="auth0",
                issuer="https://test.auth0.com/",
                subject=sub,
                tenant_id=h.tenants["B"],
            )
    sub2 = f"auth0|syn-{uuid.uuid4().hex[:8]}"
    with tenant_session(h.tenants["A"]) as db:
        _user(
            db,
            tenant_id=h.tenants["A"],
            email=f"{uuid.uuid4().hex[:8]}@example.com",
            subject=sub2,
            issuer="https://test.auth0.com/",
            active=False,
        )
        with pytest.raises(IdentityResolutionError, match="inactive"):
            IdentityResolver().resolve_or_deny(
                db,
                provider="auth0",
                issuer="https://test.auth0.com/",
                subject=sub2,
                tenant_id=h.tenants["A"],
            )
    # the portal identity login route now answers instead of 500
    from api.actor_context import ActorContext

    actor = ActorContext(
        subject=sub,
        email="c@example.com",
        name="",
        permissions=frozenset(),
        roles=[],
        auth_source="oidc_auth0",
        tenant_id=h.tenants["A"],
    )
    with patch("api.portal.validate_auth0_token", return_value=actor):
        r = h.call("POST", "/portal/identity/login", "A", json={"access_token": "syn"})
        assert r.status_code == 200, r.text
        assert r.json()["tenant_id"] == h.tenants["A"]
        assert (
            h.call(
                "POST", "/portal/identity/login", "B", json={"access_token": "syn"}
            ).status_code
            == 404
        )


# ─────────────────────────────────────────────────────────────────────────────
# N–R, Q, Y: connector admission, execution guard, evidence
# ─────────────────────────────────────────────────────────────────────────────


def test_web_headers_admission_execution_and_evidence(h: H) -> None:
    eng = _engagement(h, "A")
    h.outbound.clear()
    # R: no authorization -> 403, no job, no outbound call
    denied = _web_scan(h, "A", eng)
    assert denied.status_code == 403, denied.text
    assert _jobs(h, eng) == [] and h.outbound == []
    assert h.scan_events(eng, "scan.authorization.denied")

    aid = _active_scope(h, "A", eng)
    # Q: admitted; the worker revalidates and runs through the local fixture
    ok = _web_scan(h, "A", eng)
    assert ok.status_code in (200, 202), ok.text
    jobs = _jobs(h, eng)
    assert len(jobs) == 1 and jobs[0][1] == "complete", jobs
    assert ("http", "app.syn-scan.test") in h.outbound
    types = [e._mapping["event_type"] for e in h.scan_events(eng)]
    for t in (
        "scan.authorization.dispatch_authorized",
        "scan.authorization.worker_start_authorized",
    ):
        assert t in types, types

    # Y: evidence is stamped with this authorization and stays in the tenant
    env = h.sql(
        "SELECT tenant_id, engagement_id, authorization_ref FROM fa_scan_evidence_envelopes"
        " WHERE engagement_id = :e",
        e=eng,
    )
    assert env and all(r[0] == h.tenants["A"] and r[1] == eng for r in env)
    assert {str(r[2]) for r in env} == {aid}
    custody = h.sql(
        "SELECT c.tenant_id FROM fa_evidence_custody_events c JOIN"
        " fa_scan_evidence_envelopes e ON e.id = c.evidence_id WHERE e.engagement_id = :e",
        e=eng,
    )
    assert custody and {r[0] for r in custody} == {h.tenants["A"]}

    # P: out-of-scope target and wrong operation
    h.outbound.clear()
    n_jobs = len(_jobs(h, eng))
    assert _web_scan(h, "A", eng, ("https://other.syn-scan.test",)).status_code == 403
    assert len(_jobs(h, eng)) == n_jobs and h.outbound == []

    # O: revoked
    assert _revoke(h, "A", eng, aid).status_code == 200
    assert _web_scan(h, "A", eng).status_code == 403
    assert len(_jobs(h, eng)) == n_jobs and h.outbound == []

    # foreign tenant: B's active scope does not admit B's key on A's engagement
    eng_b = _engagement(h, "B")
    _active_scope(h, "B", eng_b)
    assert _web_scan(h, "B", eng).status_code == 404
    assert len(_jobs(h, eng)) == n_jobs and h.outbound == []


def test_expired_and_not_yet_effective_scopes_do_not_admit(h: H) -> None:
    eng = _engagement(h, "A")
    aid = _active_scope(h, "A", eng)
    h.run(
        "UPDATE fa_scan_authorizations SET expires_at = NOW() - interval '1 minute'"
        " WHERE id = CAST(:i AS uuid)",
        i=aid,
    )
    h.outbound.clear()
    assert _web_scan(h, "A", eng).status_code == 403
    assert _jobs(h, eng) == [] and h.outbound == []
    codes = {
        e._mapping["rejection_reason"]
        for e in h.scan_events(eng, "scan.authorization.denied")
    }
    assert "AUTHORIZATION_EXPIRED" in codes

    eng2 = _engagement(h, "A")
    aid2 = _create(h, "A", eng2).json()["authorization_id"]
    assert (
        _activate(
            h, "A", eng2, aid2, effective_from=_iso(timedelta(days=2))
        ).status_code
        == 200
    )
    assert _web_scan(h, "A", eng2).status_code == 403
    eff = h.fa(
        "GET", f"/engagements/{eng2}/scan-authorizations/effective-status", "A"
    ).json()
    assert eff["reason_code"] == "AUTHORIZATION_NOT_YET_EFFECTIVE"


def test_revocation_between_admission_and_worker_start_halts_the_job(h: H) -> None:
    """Admission alone is not authority: the worker re-reads it before any I/O."""
    import api.field_assessment as fa

    eng = _engagement(h, "A")
    aid = _active_scope(h, "A", eng)
    real_bg = fa._web_headers_scan_background

    def _revoke_then_run(**kw: Any) -> None:
        assert _revoke(h, "A", eng, aid).status_code == 200
        real_bg(**kw)

    h.outbound.clear()
    with patch.object(fa, "_web_headers_scan_background", _revoke_then_run):
        r = _web_scan(h, "A", eng)
    assert r.status_code in (200, 202), r.text
    jobs = _jobs(h, eng)
    assert len(jobs) == 1 and jobs[0][1] == "cancelled", jobs
    assert h.outbound == []
    assert h.scan_events(eng, "scan.authorization.worker_start_denied")
    assert (
        h.sql(
            "SELECT id FROM fa_scan_evidence_envelopes WHERE engagement_id = :e", e=eng
        )
        == []
    )


def test_network_and_dns_email_admission(h: H) -> None:
    eng = _engagement(h, "A")
    h.outbound.clear()
    net = h.fa(
        "POST",
        f"/engagements/{eng}/connector-runs/network-scan/initiate",
        "A",
        json={"target_hosts": ["app.syn-scan.test"]},
    )
    assert net.status_code == 403, net.text
    dns = h.fa(
        "POST",
        f"/engagements/{eng}/connector-runs/dns-email/initiate",
        "A",
        json={"domains": ["mail.syn-scan.test"]},
    )
    assert dns.status_code == 403, dns.text
    assert _jobs(h, eng) == [] and h.outbound == []

    _active_scope(
        h,
        "A",
        eng,
        targets=[
            {
                "target": "app.syn-scan.test",
                "type": "fqdn",
                "operations": ["network_scan"],
            },
            {
                "target": "mail.syn-scan.test",
                "type": "fqdn",
                "operations": ["dns_email"],
            },
        ],
    )
    net = h.fa(
        "POST",
        f"/engagements/{eng}/connector-runs/network-scan/initiate",
        "A",
        json={"target_hosts": ["app.syn-scan.test"]},
    )
    assert net.status_code in (200, 202), net.text
    assert any(k == "tcp" for k, _ in h.outbound)
    dns = h.fa(
        "POST",
        f"/engagements/{eng}/connector-runs/dns-email/initiate",
        "A",
        json={"domains": ["mail.syn-scan.test"]},
    )
    assert dns.status_code in (200, 202), dns.text
    assert any(k == "dns" for k, _ in h.outbound)
    statuses = {r[2]: r[1] for r in _jobs(h, eng)}
    assert statuses == {"network_scan": "complete", "dns_email": "complete"}, statuses
    assert {k for k, _ in h.outbound} >= {"tcp", "tls", "dns"}
    # operation is part of the scope: the network-only target is not a DNS target
    h.outbound.clear()
    wrong_op = h.fa(
        "POST",
        f"/engagements/{eng}/connector-runs/dns-email/initiate",
        "A",
        json={"domains": ["app.syn-scan.test"]},
    )
    assert wrong_op.status_code == 403 and h.outbound == []


def test_query_plans_use_the_scope_indexes(h: H) -> None:
    """The repaired statements compare engagement_id as VARCHAR and id as UUID:
    no cast on the indexed column, so the composite indexes stay usable."""
    eng = _engagement(h, "A")
    others = [_engagement(h, "B") for _ in range(20)]
    with h.owner.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO fa_scan_authorizations (tenant_id, engagement_id,"
                " authorization_ref, approved_targets, status, expires_at)"
                " SELECT :t, e, 'ROE', '[]'::jsonb, 'draft', NOW() + interval '1 day'"
                " FROM unnest(CAST(:es AS text[])) e, generate_series(1, 250)"
            ),
            {"t": h.tenants["B"], "es": others},
        )
        conn.execute(text("ANALYZE fa_scan_authorizations"))
        plan = "\n".join(
            r[0]
            for r in conn.execute(
                text(
                    "EXPLAIN SELECT id FROM fa_scan_authorizations"
                    " WHERE tenant_id = :t AND engagement_id = :e"
                    " ORDER BY created_at DESC LIMIT 50"
                ),
                {"t": h.tenants["A"], "e": eng},
            )
        )
    assert "Index" in plan, plan


# ─────────────────────────────────────────────────────────────────────────────
# Final security acceptance amendment
# ─────────────────────────────────────────────────────────────────────────────


def test_activation_authenticates_the_api_key_itself(h: H) -> None:
    """The activate route is under the gate's public "/activate" suffix, so it
    must authenticate the key itself (require_scopes -> canonical
    verify_api_key_detailed). Negative controls for every credential state."""
    from api.auth_scopes import mint_key
    from api.credential_authority import revoke_credential, validate_credential
    from api.db import get_engine

    eng, eng_b = _engagement(h, "A"), _engagement(h, "B")
    aid = _create(h, "A", eng).json()["authorization_id"]
    path = f"/engagements/{eng}/scan-authorizations/{aid}/activate"

    def _state() -> tuple:
        return tuple(_scope_row(h, aid)[2:4])

    # the gate marks the request public; the route still authenticates
    r = h.fa("POST", path, None, json={})
    assert r.status_code == 401 and r.headers.get("x-fg-gate") == "public"
    assert (
        h.fa(
            "POST", path, None, headers={"X-API-Key": "fgk.bogus.key"}, json={}
        ).status_code
        == 401
    )
    assert (
        h.fa("POST", path, None, headers={"X-API-Key": ""}, json={}).status_code == 401
    )

    # revoked credential
    revoked = mint_key("governance:read", "governance:write", tenant_id=h.tenants["A"])
    cred = validate_credential(get_engine(), revoked, credential_type="tenant_api_key")
    revoke_credential(
        get_engine(),
        credential_id=cred.credential_id,
        tenant_id=h.tenants["A"],
        actor_id="syn-test",
        reason="synthetic revocation",
    )
    assert (
        h.fa("POST", path, None, headers={"X-API-Key": revoked}, json={}).status_code
        == 401
    )

    # insufficient scope
    read_only = mint_key("governance:read", tenant_id=h.tenants["A"])
    assert (
        h.fa("POST", path, None, headers={"X-API-Key": read_only}, json={}).status_code
        == 403
    )

    # foreign tenant credential, foreign engagement
    assert h.fa("POST", path, "B", json={}).status_code == 404
    assert (
        h.fa(
            "POST",
            f"/engagements/{eng_b}/scan-authorizations/{aid}/activate",
            "B",
            json={},
        ).status_code
        == 404
    )
    # caller-selected tenant: A's key with a tenant header naming B never acts
    # on B, and does not unlock B's engagement
    r = h.fa(
        "POST",
        f"/engagements/{eng_b}/scan-authorizations/{aid}/activate",
        "A",
        headers={"X-Tenant-Id": h.tenants["B"]},
        json={},
    )
    assert r.status_code in (403, 404)
    assert _state() == ("draft", 1)

    # path variants are not the route and do not reach it unauthenticated
    for variant in (path + "/", path.replace("/activate", "/ACTIVATE"), path + "x"):
        r = h.fa("POST", variant, None, json={}, follow_redirects=False)
        assert r.status_code in (307, 401, 404, 405), (variant, r.status_code)
    r = h.fa("POST", path + "/", None, json={}, follow_redirects=True)
    assert r.status_code == 401
    assert _state() == ("draft", 1)

    # positive control: the legitimate key activates
    ok = _activate(h, "A", eng, aid)
    assert ok.status_code == 200 and _state() == ("active", 2)
    # lifecycle restrictions are kept: no second activation, no re-activation
    assert _activate(h, "A", eng, aid).status_code == 404
    assert _revoke(h, "A", eng, aid).status_code == 200
    assert _activate(h, "A", eng, aid).status_code == 404


def test_public_ingest_activation_is_unchanged(h: H) -> None:
    """The intended public "/activate" endpoint (HMAC activation token + OIDC
    token in the body) is still reachable without an API key and still rejects
    an invalid activation by its own rules."""
    r = h.call(
        "POST",
        f"/ingest/assessment/{uuid.uuid4()}/activate",
        None,
        json={"access_token": "syn", "activation_token": "syn"},
    )
    assert r.headers.get("x-fg-gate") == "public"
    assert r.status_code in (400, 401, 403, 404, 409, 422), r.text
    assert r.json() != {"detail": "Invalid or missing API key"}


def test_identity_resolver_tenant_filter_matrix(h: H) -> None:
    """FG-IDENTITY-RESOLVER-PG-BIND-001: the typed tenant filter on PostgreSQL."""
    from sqlalchemy.exc import IntegrityError
    from sqlalchemy.orm import Session

    from api.db import get_engine, tenant_session
    from services.identity_resolver import IdentityResolutionError, IdentityResolver
    from tests.security.test_membership_versioning import _user

    sub = f"auth0|syn-{uuid.uuid4().hex[:8]}"
    iss = "https://test.auth0.com/"

    def _bind(who: str) -> None:
        with tenant_session(h.tenants[who]) as db:
            _user(
                db,
                tenant_id=h.tenants[who],
                email=f"{uuid.uuid4().hex[:8]}@example.com",
                subject=sub,
                issuer=iss,
                role="assessor",
            )

    _bind("A")
    # Multiple memberships / ambiguous identity: a bound identity cannot be
    # bound in a second tenant (uq_tenant_users_bound_identity, migration 0099),
    # so a NULL tenant filter can never choose between tenants.
    with pytest.raises(IntegrityError):
        _bind("B")

    resolver = IdentityResolver()

    def _resolve(db: Any, tenant_id: str | None, subject: str = sub, issuer: str = iss):
        return resolver.resolve(
            db, provider="auth0", issuer=issuer, subject=subject, tenant_id=tenant_id
        )

    with tenant_session(h.tenants["A"]) as db:
        assert _resolve(db, h.tenants["A"]).tenant_id == h.tenants["A"]  # explicit
        assert _resolve(db, None).tenant_id == h.tenants["A"]  # NULL filter, typed
        assert _resolve(db, h.tenants["B"]) is None  # foreign tenant
        for bad in ("syn-unknown-tenant", "x' OR '1'='1", "", "a" * 300):
            assert _resolve(db, bad) is None  # unknown / malformed
        with pytest.raises(IdentityResolutionError):
            resolver.resolve_or_deny(
                db,
                provider="auth0",
                issuer=iss,
                subject="auth0|nobody",
                tenant_id=h.tenants["A"],
            )  # missing membership
        with pytest.raises(IdentityResolutionError):
            resolver.resolve_or_deny(
                db,
                provider="auth0",
                issuer="https://evil.example/",
                subject=sub,
                tenant_id=h.tenants["A"],
            )  # same subject, another issuer
    with tenant_session(h.tenants["B"]) as db:
        # bound to B: A's membership is invisible with or without a filter
        assert _resolve(db, h.tenants["A"]) is None
        assert _resolve(db, None) is None
    with Session(get_engine()) as db:
        # no tenant binding at all: the fail-closed policies show nothing
        assert _resolve(db, None) is None


def test_auth0_membership_binding_on_a_governed_route(h: H) -> None:
    """auth_dispatch._bind_membership (the consumer that answered 503 on main)
    on an ordinary governed route: member admitted with its role's permissions,
    inactive member and foreign-tenant member denied."""
    eng = _engagement(h, "A")
    with _human(h, "A", role="assessor") as headers:
        r = h.fa("GET", f"/engagements/{eng}", None, headers=headers)
        assert r.status_code == 200, r.text
        assert r.json()["id"] == eng
    with _human(h, "A", role="assessor", active=False) as headers:
        r = h.fa("GET", f"/engagements/{eng}", None, headers=headers)
        assert r.status_code == 403
        assert r.json()["detail"]["code"] == "MEMBERSHIP_INACTIVE"
    with _human(h, "B", role="assessor") as headers:
        assert h.fa(
            "GET", f"/engagements/{eng}", None, headers=headers
        ).status_code in (403, 404)


def test_refused_consent_is_audited_and_grants_nothing(h: H, monkeypatch) -> None:
    monkeypatch.setenv("FG_SCAN_REQUIRE_CUSTOMER_CONSENT", "1")
    eng = _engagement(h, "A")
    rid = _receipt(h, "A", eng)

    def _receipt_status() -> str:
        return h.sql(
            "SELECT status FROM fa_customer_authorization_receipts WHERE id = CAST(:i AS uuid)",
            i=rid,
        )[0][0]

    before_status = _receipt_status()
    with _human(h, "A") as headers:
        r = h.fa(
            "POST",
            f"/engagements/{eng}/customer-authorizations/{rid}/approve",
            None,
            headers=headers,
            json={"acknowledge_consent_statement_version": "syn-wrong-version"},
        )
        approver = headers  # noqa: F841
    assert r.status_code == 409
    assert r.json()["detail"]["code"] == "CONSENT_STATEMENT_VERSION_MISMATCH"
    assert _receipt_status() == before_status != "approved"
    # nothing executable: the receipt cannot back a scope, no consent event
    assert _create(h, "A", eng, customer_receipt_id=rid).status_code == 409
    assert h.scan_events(eng, "scan.consent.approved") == []
    (denial,) = h.scan_events(eng, "scan.consent.approval_denied")
    m = denial._mapping
    assert m["tenant_id"] == h.tenants["A"]
    assert m["actor"].startswith("auth0|syn-")
    assert m["rejection_reason"] == "CONSENT_STATEMENT_VERSION_MISMATCH"
    assert json.loads(m["payload_summary"]) == {"customer_receipt_id": rid}
    # no consent contents, keys or tokens in the refusal record
    flat = json.dumps({k: str(v) for k, v in m.items()})
    for secret in ("syn-jwt", h.keys["A"], "ROE-SYN-1", "synthetic assessment"):
        assert secret not in flat
    eff = h.fa(
        "GET", f"/engagements/{eng}/scan-authorizations/effective-status", "A"
    ).json()
    assert eff["effective"] is False


def test_failure_after_the_audit_write_leaves_neither_row(h: H) -> None:
    """The audit event is written, then the request fails before commit: the
    transaction rolls back both (no false successful event)."""
    import api.field_assessment as fa

    eng = _engagement(h, "A")
    real = fa._c6_write_audit_event

    def _audit_then_fail(*a: Any, **kw: Any) -> None:
        real(*a, **kw)
        raise RuntimeError("synthetic failure after the audit flush")

    with patch.object(fa, "_c6_write_audit_event", side_effect=_audit_then_fail):
        assert _create(h, "A", eng).status_code == 500
    assert (
        h.sql("SELECT id FROM fa_scan_authorizations WHERE engagement_id = :e", e=eng)
        == []
    )
    assert h.scan_events(eng) == []
    aid = _create(h, "A", eng).json()["authorization_id"]
    with patch.object(fa, "_c6_write_audit_event", side_effect=_audit_then_fail):
        assert _activate(h, "A", eng, aid).status_code == 500
        assert _scope_row(h, aid)[2:4] == ("draft", 1)
    assert [e._mapping["event_type"] for e in h.scan_events(eng)] == [
        "scan.authorization.created"
    ]
    # no credential material anywhere in this engagement's audit trail
    for e in h.scan_events(eng):
        assert h.keys["A"] not in json.dumps({k: str(v) for k, v in e._mapping.items()})


def test_revocation_while_a_scan_runs_stops_the_next_target(h: H) -> None:
    """Already-running work: the revocation is observed at the next checkpoint;
    the target in flight completes, no further target is contacted, and the
    job ends cancelled (not complete). Cancellation is not instantaneous."""
    eng = _engagement(h, "A")
    aid = _active_scope(
        h,
        "A",
        eng,
        targets=[
            {
                "target": "app.syn-scan.test",
                "type": "fqdn",
                "operations": ["web_headers"],
            },
            {
                "target": "other.syn-scan.test",
                "type": "fqdn",
                "operations": ["web_headers"],
            },
        ],
    )

    def _revoke_on_first_request(request: Any) -> None:
        h.on_http.clear()
        h.run(
            "UPDATE fa_scan_authorizations SET status = 'revoked', revoked_at = NOW()"
            " WHERE id = CAST(:i AS uuid)",
            i=aid,
        )

    h.outbound.clear()
    h.on_http.append(_revoke_on_first_request)
    try:
        r = _web_scan(
            h, "A", eng, ("https://app.syn-scan.test", "https://other.syn-scan.test")
        )
    finally:
        h.on_http.clear()
    assert r.status_code in (200, 202), r.text
    hosts = [v for k, v in h.outbound if k == "http"]
    assert hosts == ["app.syn-scan.test"], hosts
    jobs = _jobs(h, eng)
    assert len(jobs) == 1 and jobs[0][1] == "cancelled", jobs
