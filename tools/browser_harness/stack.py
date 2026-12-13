"""Local synthetic core stack for the browser harness (FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001).

This subsystem is NOT standalone. It is a tenant-scoped component of the Field
Assessment Engagement Substrate.

Development tooling only; never deployed. Against a DISPOSABLE PostgreSQL
(``FG_DB_URL``, owner credentials of a throwaway database) it:

1. constructs the canonical schema and serves core on a restricted runtime
   role (NOSUPERUSER, NOBYPASSRLS, owns no table) via
   ``tests.pg_runtime_support.restricted_runtime``;
2. seeds one synthetic engagement and releases its report through the real
   lifecycle (independent QA/version approvals and FINAL/RELEASED), using the
   existing synthetic qualification fixture rather than production qualification;
3. creates the synthetic identities a lifecycle needs:
   * a named portal member (portal_role evidence_submitter) with a real pnu1
     session issued by ``api.portal_user_authority`` (the browser presents it
     as the portal session cookie, exactly as after OIDC sign-in);
   * named humans for the console (bound ``tenant_users`` rows with a canonical
     principal; roles from ``--operator-role``), resolved by core from the
     console's signed delegation like any operator;
4. serves a fresh ``build_app(auth_enabled=True)`` (no test overrides) on
   ``--port`` and writes a manifest (mode 0600, outside the repository) with
   the synthetic identifiers and keys the portal/console dev servers need.

Every tenant, user, key and file is synthetic and is dropped with the role on
exit. Reusable by V-2 (named-user OIDC browser acceptance), which it does not
perform: OIDC sign-in itself is replaced by session issuance.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


def _portal_member(pg: Any, tenant: str, eid: str, role: str) -> dict[str, str]:
    from api import portal_user_authority as pua
    from api.db import get_sessionmaker

    tag = uuid.uuid4().hex[:8]
    db = get_sessionmaker()()
    try:
        user = pua.find_or_create_portal_user(
            db,
            tenant_id=tenant,
            oidc_provider="auth0",
            oidc_issuer="https://synthetic-idp.example.test/",
            oidc_subject=f"auth0|harness-{tag}",
            email=f"harness-{tag}@example.test",
        )
        pua._set_tenant_rls(db, tenant)
        membership = pua._create_membership(
            db,
            portal_user_id=user.id,
            tenant_id=tenant,
            portal_role=role,
            engagement_id=eid,
        )
        session = pua.create_session(
            db,
            portal_user_id=user.id,
            tenant_id=tenant,
            auth_version_snapshot=membership.auth_version,
            portal_membership_id=membership.id,
        )
        db.commit()
        return {
            "portal_user_id": str(user.id),
            "membership_id": str(membership.id),
            "session_token": session.raw_token or "",
        }
    finally:
        db.close()


def _operator_human(pg: Any, tenant: str, subject: str, role: str) -> None:
    """A bound console identity (canonical principal + tenant_users row)."""
    from sqlalchemy import text

    pid = str(uuid.uuid4())
    with pg.su.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO fg_principals (id, display_name, primary_email,"
                " principal_type, lifecycle_state) VALUES (CAST(:id AS uuid), :n, :e,"
                " 'human', 'active')"
            ),
            {"id": pid, "n": subject, "e": f"{subject.split('|')[-1]}@example.test"},
        )
        conn.execute(
            text(
                "INSERT INTO tenant_users (id, tenant_id, email, display_name, role,"
                " active, identity_type, identity_provider, identity_subject,"
                " identity_binding_status, identity_email_verified, principal_id,"
                " created_at, updated_at) VALUES (:id, :t, :e, :n, :r, true, 'human',"
                " 'auth0', :s, 'bound', true, CAST(:p AS uuid), now(), now())"
            ),
            {
                "id": str(uuid.uuid4()),
                "t": tenant,
                "e": f"{subject.split('|')[-1]}@example.test",
                "n": subject,
                "r": role,
                "s": subject,
                "p": pid,
            },
        )


def _platform_gateway_key(pg: Any, tenant: str) -> str:
    """Issue a disposable canonical platform credential; never use a raw secret as an API key."""
    from api.credential_authority import issue_credential
    from api.tenant_rbac import assign_role

    issued = issue_credential(
        pg.su,
        tenant_id=tenant,
        credential_type="tenant_api_key",
        credential_slot="platform-admin-credential:v1",
        actor_id="synthetic-browser-harness",
    )
    with pg.su.begin() as conn:
        assign_role(
            conn,
            tenant_id=tenant,
            actor_key_prefix="synthetic-browser-harness",
            credential_id=issued.record.credential_id,
            role_name="platform_admin",
        )
    if not issued.plaintext_secret:
        raise RuntimeError("synthetic gateway credential was not issued")
    return issued.plaintext_secret


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--port", type=int, default=8191)
    ap.add_argument("--manifest", required=True, help="output path (outside the repo)")
    ap.add_argument("--operator", action="append", default=[], help="console subject")
    ap.add_argument("--operator-role", default="qa_reviewer")
    ap.add_argument("--member-role", default="evidence_submitter")
    args = ap.parse_args()
    manifest = Path(args.manifest).resolve()
    if REPO in manifest.parents:
        raise SystemExit("the manifest holds synthetic keys: write it outside the repo")

    gateway = os.environ.get("FG_INTERNAL_GATEWAY_SECRET") or uuid.uuid4().hex * 2
    delegation = (
        os.environ.get("FG_GATEWAY_DELEGATION_SECRET_CURRENT") or uuid.uuid4().hex * 2
    )
    artifacts = Path(tempfile.mkdtemp(prefix="fg-harness-artifacts-"))

    import uvicorn

    from tests.pg_runtime_support import released_engagement, restricted_runtime
    from tests.test_portal_governed_delivery_postgres import _final

    with restricted_runtime(
        "bh",
        extra_env={
            "FG_ARTIFACTS_DIR": str(artifacts),
            "FG_INTERNAL_GATEWAY_SECRET": gateway,
            "FG_GATEWAY_DELEGATION_SECRET_CURRENT": delegation,
            "FG_ALLOWED_CONTENT_TYPES": "application/json,multipart/form-data",
            "PLATFORM_AUTH_MODE": "CANONICAL",
        },
    ) as pg:
        from api.platform_auth_mode import is_canonical_mode

        if not is_canonical_mode():
            raise RuntimeError(
                "synthetic browser core must use canonical platform authentication"
            )
        tenant = pg.tenants["A"]
        e = _final(pg, released_engagement(pg, "A"))
        eid = e["eid"]
        (row,) = pg.owner_sql(
            "SELECT report_json FROM governance_reports WHERE id = :r",
            r=e["rep"]["report_id"],
        )
        doc = row[0] if isinstance(row[0], dict) else json.loads(row[0])
        findings = [
            {"id": f["id"], "title": f.get("title")}
            for f in doc.get("normalized_findings") or []
        ]
        member = _portal_member(pg, tenant, eid, args.member_role)
        platform_key = _platform_gateway_key(pg, tenant)
        # Only this disposable child process receives the freshly issued key;
        # canonical startup validation sees the same distinct credential as the BFF.
        os.environ["FG_PLATFORM_ADMIN_KEY"] = platform_key
        operators = args.operator or ["auth0|harness-verifier", "auth0|harness-closer"]
        for subject in operators:
            _operator_human(pg, tenant, subject, args.operator_role)

        from api.main import build_app

        app = build_app(auth_enabled=True)
        manifest.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(manifest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(
                {
                    "schema": "fg.browser_harness.stack/v1",
                    "core_url": f"http://127.0.0.1:{args.port}",
                    "tenant_id": tenant,
                    "engagement_id": eid,
                    "report_id": e["rep"]["report_id"],
                    "findings": findings,
                    "member": member,
                    "operators": operators,
                    "bff_key": pg.bff["A"],
                    "operator_key": pg.author["A"],
                    "platform_admin_key": platform_key,
                    "gateway_secret": gateway,
                    "delegation_secret": delegation,
                    "artifacts_dir": str(artifacts),
                    "runtime_role": pg.role,
                },
                fh,
                indent=2,
            )
        server = uvicorn.Server(
            uvicorn.Config(
                app,
                host="127.0.0.1",
                port=args.port,
                log_level="warning",
                timeout_graceful_shutdown=5,
            )
        )
        signal.signal(signal.SIGTERM, lambda *_: setattr(server, "should_exit", True))
        server.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
