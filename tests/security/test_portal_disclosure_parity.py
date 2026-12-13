"""FG-C1-PORTAL-RELEASE-BOUNDARY-001 — core/BFF disclosure allowlist parity.

This subsystem is NOT standalone. It is a tenant-scoped component of the Field Assessment Engagement Substrate.

The portal BFF's engagement allowlist (apps/portal/lib/coreDisclosureAllowlist.ts)
must equal the core customer disclosure registry, and every registry entry
must name a real application route.  Any drift fails the build.
"""

from __future__ import annotations

import re
from pathlib import Path
import pytest

from services.field_assessment import customer_disclosure as CD

ROOT = Path(__file__).resolve().parents[2]
BFF_ALLOWLIST = ROOT / "apps/portal/lib/coreDisclosureAllowlist.ts"
BFF_PROXY = ROOT / "apps/portal/app/api/core/[...path]/route.ts"
_ENTRY = re.compile(r"\{\s*method:\s*'([A-Z]+)',\s*template:\s*'([^']+)'\s*\}")


def _bff_entries() -> set[tuple[str, str]]:
    src = BFF_ALLOWLIST.read_text(encoding="utf-8")
    out = {(m, t) for m, t in _ENTRY.findall(src)}
    assert out, "no allowlist entries parsed"
    return out


def _core_entries() -> set[tuple[str, str]]:
    prefix = CD.ENGAGEMENT_PREFIX.lstrip("/")
    return {
        (m, prefix + e.template)
        for e in CD.CUSTOMER_ROUTE_REGISTRY
        for m in e.methods
        if m != "HEAD"
    }


def test_bff_allowlist_equals_core_customer_registry():
    assert _bff_entries() == _core_entries()


def test_bff_allowlist_contains_no_operator_or_denied_route():
    for method, template in _bff_entries():
        cls = CD.classify_route_template(method, "/" + template)
        assert cls in CD.CUSTOMER_VISIBLE_CLASSES, (method, template, cls)


def test_bff_never_prefix_forwards_engagement_routes():
    src = BFF_PROXY.read_text(encoding="utf-8")
    assert "prefix: 'field-assessment/engagements'" not in src
    assert "isEngagementRouteAllowed(path, method)" in src


def test_core_registry_templates_are_real_routes():
    from api.main import build_app

    app = build_app(auth_enabled=True)
    real = set()
    for r in app.routes:
        p = getattr(r, "path", "")
        if p.startswith(CD.ENGAGEMENT_PREFIX):
            for m in getattr(r, "methods", None) or ():
                real.add((m, CD._normalize_template(p[len(CD.ENGAGEMENT_PREFIX) :])))
    for e in CD.CUSTOMER_ROUTE_REGISTRY + CD.CUSTOMER_DENIED_ACTIONS:
        for m in e.methods - {"HEAD"}:
            assert (m, CD._normalize_template(e.template)) in real, (m, e.template)


def test_inventory_classifies_every_engagement_route():
    from api.main import build_app

    rows = CD.route_inventory(build_app(auth_enabled=True).routes)
    assert len(rows) > 150
    classes = {r["classification"] for r in rows}
    assert classes <= {
        CD.CUSTOMER_SAFE_PRE_RELEASE,
        CD.RELEASED_SNAPSHOT_ONLY,
        CD.AUTHORIZED_DRAFT_REVIEW_ONLY,
        CD.OPERATOR_ONLY,
        CD.DENIED,
    }
    visible = [r for r in rows if r["classification"] in CD.CUSTOMER_VISIBLE_CLASSES]
    assert len(visible) == len(_core_entries())


def _bff_non_engagement_rules() -> set[tuple[str, str]]:
    """(method, core regex) pairs the BFF forwards outside engagement routes."""
    route = (
        Path(__file__).resolve().parents[2]
        / "apps/portal/app/api/core/[...path]/route.ts"
    ).read_text(encoding="utf-8")
    rules: set[tuple[str, str]] = set()
    prefix_get: set[str] = set()
    for prefix, methods in re.findall(
        r"\{\s*prefix:\s*'([^']+)',\s*methods:\s*new Set\(\[([^\]]*)\]\)", route
    ):
        for m in re.findall(r"'([A-Z]+)'", methods):
            if m == "HEAD":
                continue
            rules.add((m, f"^/{prefix}(/.*)?$"))
            if m == "GET":
                prefix_get.add(prefix)
    for pattern, methods in re.findall(
        r"pattern:\s*/\^(.+?)\$/,\s*methods:\s*new Set\(\[([^\]]*)\]\)", route
    ):
        body = pattern.replace("\\/", "/")
        for m in re.findall(r"'([A-Z]+)'", methods):
            if m == "HEAD" or (
                m == "GET" and any(body.startswith(p + "/") for p in prefix_get)
            ):
                continue
            rules.add((m, f"^/{body}$"))
    return rules


def test_core_non_engagement_rules_equal_bff_forwarding_rules() -> None:
    """Closeout F-03: core enforces the same non-engagement portal surface the
    BFF forwards, so core never relies on the BFF's method filtering."""
    assert set(CD.PORTAL_NON_ENGAGEMENT_RULES) == _bff_non_engagement_rules()


@pytest.mark.parametrize(
    "method,path,allowed",
    [
        ("GET", "/portal/me", True),
        ("HEAD", "/governance/assets", True),
        ("POST", "/governance/assets/a1/attestations", True),
        ("POST", "/ui/ai/chat", True),
        ("POST", "/governance/assets", False),
        ("PATCH", "/governance/assets/a1", False),
        ("POST", "/governance/assets/a1/decommission", False),
        ("POST", "/portal/invitations", False),
        ("DELETE", "/portal/sessions/s1", False),
        ("POST", "/portal/governance/acknowledgements", False),
        ("GET", "/admin/tenants", False),
        ("GET", "/decisions", False),
    ],
)
def test_core_classifies_non_engagement_portal_requests(method, path, allowed) -> None:
    assert CD.classify_portal_route(method, path).allowed is allowed


# FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001 (I-4.1): the portal's attachment
# allowlist and limits equal core's (core re-validates every file).
PORTAL_ATTACHMENTS = ROOT / "apps/portal/lib/remediationAttachments.ts"


def test_portal_attachment_allowlist_and_limits_equal_core() -> None:
    from services.field_assessment import remediation_attachments as RA

    src = PORTAL_ATTACHMENTS.read_text(encoding="utf-8")
    block = src.split("REMEDIATION_ATTACHMENT_CONTENT_TYPES", 1)[1].split("];", 1)[0]
    portal_types = set(re.findall(r"^\s*'([^']+)',\s*$", block, re.MULTILINE))
    assert portal_types == set(RA.ALLOWED_CONTENT_TYPES)
    files = re.search(r"REMEDIATION_ATTACHMENT_MAX_FILES = (\d+);", src)
    total = re.search(
        r"REMEDIATION_ATTACHMENT_MAX_TOTAL_BYTES = (\d+) \* 1024 \* 1024;", src
    )
    assert files and int(files.group(1)) == RA.MAX_FILES
    assert total and int(total.group(1)) * 1024 * 1024 == RA.MAX_TOTAL_BYTES
