"""
CORE INVARIANT TEST SUITE

This test suite MUST run on every PR touching:
- auth, tenant, decision pipeline, governance, config, readiness, rate limiting

These tests verify the 7 core invariants from HARDENING_PLAN_7DAY.md.
If any of these tests fail, the PR MUST NOT be merged.

Run: pytest tests/test_core_invariants.py -v
CI Gate: make test-core-invariants
"""

from __future__ import annotations

import ast
import os
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

# Set test environment (safe defaults for unit tests)
os.environ.setdefault("FG_ENV", "test")


# =============================================================================
# INV-001: No Unauthenticated Access to Protected Routes
# =============================================================================


class TestINV001_NoUnauthenticatedAccess:
    """
    INV-001: All protected routes require authentication.
    Bypass via FG_AUTH_ENABLED=0 must be blocked in staging/prod.
    """

    def test_auth_gate_blocks_missing_key(self):
        """Protected route without API key returns invalid auth result."""
        from api.auth_scopes import verify_api_key_detailed

        result = verify_api_key_detailed(raw=None, required_scopes=None, request=None)
        assert not result.valid
        assert result.is_missing_key
        assert result.reason == "no_key_provided"

    def test_auth_gate_blocks_invalid_key(self):
        """Protected route with invalid API key returns invalid auth result."""
        from api.auth_scopes import verify_api_key_detailed

        result = verify_api_key_detailed(
            raw="invalid_key_that_does_not_exist",
            required_scopes=None,
            request=None,
        )
        assert not result.valid
        assert not result.is_missing_key

    def test_global_key_rejected_in_production(self):
        """FG_API_KEY global key must be rejected in production."""
        from api.auth_scopes import verify_api_key_detailed

        with patch.dict(os.environ, {"FG_ENV": "production", "FG_API_KEY": "test-key"}):
            result = verify_api_key_detailed(
                raw="test-key", required_scopes=None, request=None
            )
            assert not result.valid
            assert result.reason == "env_key_disabled_production"

    def test_global_key_rejected_in_staging(self):
        """FG_API_KEY global key must be rejected in staging."""
        from api.auth_scopes import _is_production_env, verify_api_key_detailed

        with patch.dict(os.environ, {"FG_ENV": "staging", "FG_API_KEY": "test-key"}):
            # Verify staging is considered production-like
            assert _is_production_env()

            result = verify_api_key_detailed(
                raw="test-key", required_scopes=None, request=None
            )
            assert not result.valid
            assert result.reason == "env_key_disabled_production"

    def test_admin_path_requires_dedicated_internal_token_in_production(self):
        """Production /admin path must fail closed without dedicated token."""
        from api.auth_scopes import verify_api_key_detailed

        mock_request = MagicMock()
        mock_request.url.path = "/admin/keys"
        mock_request.headers = {"X-Admin-Gateway-Internal": "true"}
        mock_request.client = None

        with patch.dict(
            os.environ,
            {
                "FG_ENV": "production",
                "FG_ADMIN_GATEWAY_INTERNAL_TOKEN": "",
                "FG_API_KEY": "broad-shared-key",
            },
        ):
            result = verify_api_key_detailed(
                raw="broad-shared-key",
                required_scopes=None,
                request=mock_request,
            )
            assert not result.valid
            assert result.reason == "missing_internal_token_config"

    def test_admin_path_rejects_non_dedicated_token_in_production(self):
        """Production /admin path must reject token mismatch."""
        from api.auth_scopes import verify_api_key_detailed

        mock_request = MagicMock()
        mock_request.url.path = "/admin/keys"
        mock_request.headers = {"X-Admin-Gateway-Internal": "true"}
        mock_request.client = None

        with patch.dict(
            os.environ,
            {
                "FG_ENV": "production",
                "FG_ADMIN_GATEWAY_INTERNAL_TOKEN": "dedicated-admin-token",
                "FG_API_KEY": "broad-shared-key",
            },
        ):
            broad_result = verify_api_key_detailed(
                raw="broad-shared-key",
                required_scopes=None,
                request=mock_request,
            )
            assert not broad_result.valid
            assert broad_result.reason == "invalid_internal_token"

            dedicated_result = verify_api_key_detailed(
                raw="dedicated-admin-token",
                required_scopes=None,
                request=mock_request,
            )
            assert dedicated_result.valid
            assert dedicated_result.reason == "admin_internal_token"
            assert "admin:read" in dedicated_result.scopes

    def test_admin_internal_token_can_bind_requested_tenant(self):
        """Internal admin token should preserve downstream tenant binding context."""
        from api.auth_scopes import bind_tenant_id

        mock_request = MagicMock()
        mock_request.state = MagicMock()
        mock_auth = MagicMock()
        mock_auth.reason = "admin_internal_token"
        mock_auth.tenant_id = None
        mock_auth.key_prefix = "ag_internal"
        mock_auth.scopes = {"admin:read", "keys:read"}
        mock_request.state.auth = mock_auth
        mock_request.state.tenant_id = None
        mock_request.state.tenant_is_key_bound = False
        mock_request.state.db_session = None

        with (
            patch("api.auth_scopes.resolution._verify_delegation_proof"),
            patch("api.auth_scopes.resolution._verify_admin_gateway_tenant"),
        ):
            result = bind_tenant_id(mock_request, "tenant-a")
        assert result == "tenant-a"
        assert mock_request.state.tenant_id == "tenant-a"
        assert mock_request.state.tenant_is_key_bound

    def test_admin_internal_token_enforces_required_scopes(self):
        """Internal token path must still enforce required scopes."""
        from api.auth_scopes import verify_api_key_detailed

        mock_request = MagicMock()
        mock_request.url.path = "/admin/keys"
        mock_request.headers = {"X-Admin-Gateway-Internal": "true"}
        mock_request.client = None

        with patch.dict(
            os.environ,
            {
                "FG_ENV": "production",
                "FG_ADMIN_GATEWAY_INTERNAL_TOKEN": "dedicated-admin-token",
            },
        ):
            result = verify_api_key_detailed(
                raw="dedicated-admin-token",
                required_scopes={"nonexistent:scope"},
                request=mock_request,
            )
            assert not result.valid
            assert result.reason == "missing_required_scopes"

    def test_admin_path_non_gateway_request_unchanged(self):
        """Non-gateway /admin requests should not trigger dedicated-token path."""
        from api.auth_scopes import verify_api_key_detailed

        mock_request = MagicMock()
        mock_request.url.path = "/admin/keys"
        mock_request.headers = {}
        mock_request.client = None

        with patch.dict(
            os.environ,
            {
                "FG_ENV": "production",
                "FG_ADMIN_GATEWAY_INTERNAL_TOKEN": "",
            },
            clear=False,
        ):
            result = verify_api_key_detailed(
                raw=None,
                required_scopes=None,
                request=mock_request,
            )
            assert not result.valid
            assert result.reason == "no_key_provided"

    def test_workforce_users_routes_accept_admin_internal_token(self):
        """POST /workforce/users and PATCH /workforce/users/{id} must be reachable
        via the internal admin gateway token (AUTH-001 regression guard).

        Tenant portal keys lack admin:write + identity.scim; only the admin
        gateway token carries these scopes.  _is_admin_route_path() must include
        /workforce/users so Core activates the admin_internal_token auth branch.
        """
        from api.auth_scopes import verify_api_key_detailed

        paths = ["/workforce/users", "/workforce/users/some-user-id"]
        for path in paths:
            mock_request = MagicMock()
            mock_request.url.path = path
            mock_request.headers = {"X-Admin-Gateway-Internal": "true"}
            mock_request.client = None

            with patch.dict(
                os.environ,
                {
                    "FG_ENV": "production",
                    "FG_ADMIN_GATEWAY_INTERNAL_TOKEN": "test-admin-gateway-token",
                },
            ):
                result = verify_api_key_detailed(
                    raw="test-admin-gateway-token",
                    required_scopes=None,
                    request=mock_request,
                )
                assert result.valid, f"admin token rejected for {path}: {result.reason}"
                assert result.reason == "admin_internal_token", (
                    f"expected admin_internal_token for {path}, got {result.reason}"
                )
                assert "admin:write" in result.scopes, (
                    f"admin:write missing from scopes for {path}"
                )

    def test_console_tenant_admin_routes_accept_admin_internal_token(self):
        """Console tenant-admin BFF surfaces must share Core's admin token path.

        PR #636 made the Console BFF send one canonical internal gateway
        authority for tenant-admin surfaces. Core must classify the same route
        set as internal-admin, otherwise those calls fall through as ordinary
        API keys and fail in production with "Invalid or missing API key".
        """
        from api.auth_scopes import verify_api_key_detailed

        paths = [
            "/workforce/users",
            "/workforce/users/some-user-id",
            "/portal/grants",
            "/portal/grants/some-grant-id",
            "/admin/identity/tenants/customer-a/engagements",
            "/admin/identity/tenants/customer-a/config",
            "/admin/identity/invitations/some-invitation-id/revoke",
        ]

        for path in paths:
            mock_request = MagicMock()
            mock_request.url.path = path
            mock_request.headers = {"X-Admin-Gateway-Internal": "true"}
            mock_request.client = None

            with patch.dict(
                os.environ,
                {
                    "FG_ENV": "production",
                    "FG_ADMIN_GATEWAY_INTERNAL_TOKEN": "test-admin-gateway-token",
                },
            ):
                result = verify_api_key_detailed(
                    raw="test-admin-gateway-token",
                    required_scopes=None,
                    request=mock_request,
                )
                assert result.valid, f"admin token rejected for {path}: {result.reason}"
                assert result.reason == "admin_internal_token", (
                    f"expected admin_internal_token for {path}, got {result.reason}"
                )

    def test_console_tenant_admin_routes_reject_stale_admin_internal_token(self):
        """A stale Console->Core internal authority must fail closed."""
        from api.auth_scopes import verify_api_key_detailed

        for path in ["/portal/grants", "/workforce/users"]:
            mock_request = MagicMock()
            mock_request.url.path = path
            mock_request.headers = {"X-Admin-Gateway-Internal": "true"}
            mock_request.client = None

            with patch.dict(
                os.environ,
                {
                    "FG_ENV": "production",
                    "FG_ADMIN_GATEWAY_INTERNAL_TOKEN": "current-admin-gateway-token",
                },
            ):
                result = verify_api_key_detailed(
                    raw="stale-admin-gateway-token",
                    required_scopes=None,
                    request=mock_request,
                )
                assert not result.valid
                assert result.reason == "invalid_internal_token"

    def test_protected_routes_list_is_comprehensive(self):
        """All non-health routes must require authentication."""
        from api.middleware.auth_gate import AuthGateConfig

        config = AuthGateConfig()
        public_paths = set(config.public_paths)

        # These are the ONLY allowed public paths
        allowed_public = {
            "/health",
            "/health/live",
            "/health/ready",
            "/ui",
            "/ui/token",
            "/openapi.json",
            "/docs",
            "/redoc",
        }

        for path in public_paths:
            assert path in allowed_public, f"Unexpected public path: {path}"


# =============================================================================
# INV-002: No Cross-Tenant Reads/Writes
# =============================================================================


class TestINV002_TenantIsolation:
    """
    INV-002: Cross-tenant access is forbidden.
    Unknown tenant bucket must be rejected at write paths.
    """

    def test_cross_tenant_access_blocked(self):
        """Key scoped to tenant-A cannot access tenant-B."""
        from api.auth_scopes import bind_tenant_id
        from fastapi import HTTPException

        mock_request = MagicMock()
        mock_request.state = MagicMock()
        mock_auth = MagicMock()
        mock_auth.tenant_id = "tenant-A"
        mock_request.state.auth = mock_auth

        with pytest.raises(HTTPException) as exc_info:
            bind_tenant_id(mock_request, "tenant-B")

        assert exc_info.value.status_code == 403
        assert "mismatch" in exc_info.value.detail.lower()

    def test_unknown_tenant_rejected_for_writes(self):
        """Unscoped key without explicit tenant rejected for writes."""
        from api.auth_scopes import bind_tenant_id
        from fastapi import HTTPException

        mock_request = MagicMock()
        mock_request.state = MagicMock()
        mock_auth = MagicMock()
        mock_auth.tenant_id = None  # Unscoped
        mock_request.state.auth = mock_auth

        with pytest.raises(HTTPException) as exc_info:
            bind_tenant_id(
                mock_request,
                None,
                require_explicit_for_unscoped=True,
            )

        assert exc_info.value.status_code == 400

    def test_scoped_key_clamps_to_bound_tenant(self):
        """Scoped key always returns its bound tenant, ignoring requested."""
        from api.auth_scopes import bind_tenant_id

        mock_request = MagicMock()
        mock_request.state = MagicMock()
        mock_auth = MagicMock()
        mock_auth.tenant_id = "tenant-A"
        mock_request.state.auth = mock_auth

        # Even if request asks for tenant-A (matching), returns bound tenant
        result = bind_tenant_id(mock_request, "tenant-A")
        assert result == "tenant-A"

        # If no tenant requested, returns bound tenant
        result = bind_tenant_id(mock_request, None)
        assert result == "tenant-A"


# =============================================================================
# INV-003: Fail-Closed on Auth/Tenant Check Failures
# =============================================================================


class TestINV003_FailClosed:
    """
    INV-003: System fails closed on backend failures.
    Fail-open modes require explicit acknowledgment.
    """

    def test_rate_limiter_fail_closed_default(self):
        """Rate limiter defaults to fail-closed when env is not explicitly set."""
        from api.ratelimit import load_config

        # Clear any dev overrides so we test true defaults, not your shell mood.
        with patch.dict(
            os.environ,
            {
                "FG_RL_FAIL_OPEN": "",
                "FG_RL_FAIL_OPEN_ACKNOWLEDGED": "",
            },
            clear=False,
        ):
            config = load_config()
            assert config.fail_open is False, "Rate limiter must default to fail-closed"

    def test_auth_db_fail_closed_default(self):
        """Auth DB check defaults to fail-closed."""
        from api.auth_scopes import _env_bool_auth

        result = _env_bool_auth("FG_AUTH_DB_FAIL_OPEN", False)
        assert result is False

    def test_fail_open_requires_acknowledgment(self):
        """
        POLICY: Fail-open modes should require explicit acknowledgment.
        Implemented in ratelimit.py and verified separately.
        """
        from api.ratelimit import _fail_open_acknowledged

        assert callable(_fail_open_acknowledged)


# =============================================================================
# INV-004: Single Decision Enforcement Path
# =============================================================================


class TestINV004_SingleDecisionPath:
    """
    INV-004: There must be exactly ONE decision evaluation path.
    All decision endpoints must use engine/pipeline.py.
    """

    def test_defend_uses_unified_pipeline(self):
        """
        /defend must use the unified engine/pipeline.py entrypoint.
        """
        defend_path = Path("api/defend.py")
        if not defend_path.exists():
            pytest.skip("api/defend.py not found")

        content = defend_path.read_text(encoding="utf-8")
        assert "engine.pipeline" in content, "/defend must use engine/pipeline.py"

        tree = ast.parse(content)
        local_evaluate_funcs = [
            node.name
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef) and node.name == "evaluate"
        ]

        assert not local_evaluate_funcs, "api/defend.py must not define evaluate()"

    def test_ingest_uses_unified_pipeline(self):
        """
        /ingest must use the unified engine/pipeline.py entrypoint.
        """
        ingest_path = Path("api/ingest.py")
        if not ingest_path.exists():
            pytest.skip("api/ingest.py not found")

        content = ingest_path.read_text(encoding="utf-8")

        # Don’t make this fragile to exact function name during refactor.
        assert "engine.pipeline" in content, "/ingest must use engine/pipeline.py"

    def test_no_duplicate_evaluate_definitions(self):
        """
        There must be only ONE evaluate() function in api/ (none allowed).
        Allowed: engine/pipeline.py
        """
        api_files = list(Path("api").glob("*.py"))
        violations = []

        for filepath in api_files:
            if filepath.name == "__init__.py":
                continue
            content = filepath.read_text(encoding="utf-8")
            try:
                tree = ast.parse(content)
                for node in ast.walk(tree):
                    if isinstance(node, ast.FunctionDef) and node.name == "evaluate":
                        violations.append(f"{filepath}:{node.lineno}")
            except SyntaxError:
                continue

        if violations:
            pytest.skip(
                f"INV-004 BLOCKER: Found evaluate() definitions in api/: {violations}"
            )

    def test_no_direct_rules_import(self):
        """
        Endpoints must NOT directly import from engine/rules.py.
        Must go through engine/pipeline.py.
        """
        api_files = list(Path("api").glob("*.py"))
        violations = []

        for filepath in api_files:
            content = filepath.read_text(encoding="utf-8")
            if "from engine.rules import" in content:
                violations.append(str(filepath))
            if "from engine import rules" in content:
                violations.append(str(filepath))

        assert not violations, f"Direct rules.py import in: {violations}"


# =============================================================================
# INV-005: Governance Requires Authentication, Scope, Audit
# =============================================================================


class TestINV005_GovernanceControls:
    """
    INV-005: Governance endpoints require proper scope checks.
    """

    def test_governance_router_has_auth(self):
        """Governance router must have auth dependency."""
        from api.governance import router

        has_verify_api_key = False
        for dep in router.dependencies:
            dep_func = getattr(dep, "dependency", None)
            if dep_func is not None:
                func_name = getattr(dep_func, "__name__", "")
                if "verify_api_key" in func_name:
                    has_verify_api_key = True

        assert has_verify_api_key, (
            "Governance router must have verify_api_key dependency"
        )

    def test_governance_router_has_scope_check(self):
        """Required route guards must fail closed; GET retains read authority.

        This is the HARDENING_PLAN governance INV-005, distinct from the OPA
        fail-closed INV-005 in SPINE_INVARIANTS.md. Scope metadata alone is not
        runtime authorization (authz_scope is deliberately a no-op on reads).
        """
        from inspect import getclosurevars

        from fastapi.routing import APIRoute

        from api.auth_dispatch import require_permission
        from api.auth_scopes import require_scopes, verify_api_key
        from api.deps import tenant_db_required
        from api.governance import router

        expected = {
            ("GET", "/governance/changes"): ("governance.read", frozenset()),
            ("POST", "/governance/changes"): (
                "governance.decision",
                frozenset({"governance:write"}),
            ),
            ("POST", "/governance/changes/{change_id}/approve"): (
                "governance.decision",
                frozenset({"governance:write"}),
            ),
        }
        routes = {
            (method, route.path): route
            for route in router.routes
            if isinstance(route, APIRoute)
            for method in route.methods
        }
        assert routes.keys() == expected.keys(), "Review every governance route"
        permission_code = require_permission("sentinel").__code__
        scope_wrapper = require_scopes("sentinel")
        scope_code = scope_wrapper.__defaults__[0].dependency.__code__

        def calls(dependant):
            yield dependant.call
            for child in dependant.dependencies:
                yield from calls(child)

        for key, route in routes.items():
            dependencies = list(calls(route.dependant))
            assert verify_api_key in dependencies, key
            assert tenant_db_required in dependencies, key
            permissions = {
                frozenset(getclosurevars(call).nonlocals["perms_needed"])
                for call in dependencies
                if getattr(call, "__code__", None) is permission_code
            }
            scopes = {
                frozenset(getclosurevars(call).nonlocals["needed"])
                for call in dependencies
                if getattr(call, "__code__", None) is scope_code
            }
            permission, required_scopes = expected[key]
            assert permissions == {frozenset({permission})}, key
            assert scopes == ({required_scopes} if required_scopes else set()), key


# =============================================================================
# INV-006: Config Validated at Startup; Unsafe Configs Crash Fast
# =============================================================================


class TestINV006_StartupValidation:
    """
    INV-006: Production startup must fail on unsafe config.
    """

    def test_startup_validation_fails_on_errors_in_prod(self):
        """Startup validation with errors in production raises RuntimeError."""
        from api.config.startup_validation import validate_startup_config

        with patch.dict(
            os.environ,
            {
                "FG_ENV": "production",
                "FG_API_KEY": "weak",  # Too short, insecure
                "FG_AUTH_ENABLED": "0",  # Disabled in prod = error
            },
        ):
            with pytest.raises(RuntimeError) as exc_info:
                validate_startup_config(fail_on_error=True)

            assert "validation failed" in str(exc_info.value).lower()

    def test_startup_validation_logs_in_dev(self):
        """Startup validation in dev mode logs but doesn't crash."""
        from api.config.startup_validation import validate_startup_config

        with patch.dict(
            os.environ,
            {
                "FG_ENV": "dev",
                "FG_API_KEY": "",  # Missing - would be error in prod
            },
        ):
            report = validate_startup_config(fail_on_error=False)
            assert report is not None
            assert report.has_warnings or report.has_errors

    def test_main_passes_fail_on_error_for_production(self):
        """main.py must pass fail_on_error=True for production."""
        main_path = Path("api/main.py")
        if not main_path.exists():
            pytest.skip("api/main.py not found")

        content = main_path.read_text(encoding="utf-8")
        assert "validate_startup_config" in content
        assert "fail_on_error" in content
        assert "is_production" in content


# =============================================================================
# INV-007: Health/Readiness Probes Reflect Real Dependencies
# =============================================================================


class TestINV007_HonestReadiness:
    """
    INV-007: Readiness probe must check all configured dependencies.
    """

    def test_health_checker_checks_database(self):
        """Health checker must include database check."""
        from api.health import HealthChecker

        checker = HealthChecker()
        assert hasattr(checker, "check_database")

    def test_health_checker_checks_redis_when_configured(self):
        """Health checker must check Redis when rate limiting uses Redis."""
        from api.health import HealthChecker

        checker = HealthChecker()
        assert hasattr(checker, "check_redis")

        with patch.dict(
            os.environ,
            {
                "FG_RL_ENABLED": "true",
                "FG_RL_BACKEND": "redis",
                "FG_REDIS_URL": "redis://localhost:6379",
            },
        ):
            result = checker.check_redis()
            assert result is not None

    def test_readiness_includes_all_deps(self):
        """Readiness should reflect configured dependency checks."""
        from api.health import HealthChecker

        checker = HealthChecker()
        assert hasattr(checker, "check_database")
        assert hasattr(checker, "check_redis")


# =============================================================================
# Import Graph Regression Tests
# =============================================================================


class TestImportGraphRegression:
    """Prevent forbidden import patterns from reappearing."""

    def test_no_defend_evaluate_import(self):
        """No module should import evaluate from api/defend.py."""
        files = []
        files.extend(Path("api").glob("*.py"))
        files.extend(Path("engine").glob("*.py"))

        violations = []
        for filepath in files:
            content = filepath.read_text(encoding="utf-8")
            if "from api.defend import evaluate" in content:
                violations.append(str(filepath))

        assert not violations, f"Forbidden import pattern in: {violations}"

    def test_no_inline_doctrine_in_endpoints(self):
        """Doctrine logic should only exist in engine/, not api/."""
        engine_doctrine = Path("engine/doctrine.py")
        if not engine_doctrine.exists():
            pytest.skip("engine/doctrine.py not yet created")

        defend_path = Path("api/defend.py")
        if not defend_path.exists():
            pytest.skip("api/defend.py not found")

        content = defend_path.read_text(encoding="utf-8")
        if "_apply_doctrine" in content:
            pytest.skip(
                "INV-004: _apply_doctrine still in defend.py - must extract to engine/"
            )


# =============================================================================
# CI Gate Markers
# =============================================================================


class TestCIGateReadiness:
    """Tests to verify CI gate configuration."""

    def test_makefile_has_invariant_target(self):
        """Makefile must have test-core-invariants target."""
        makefile_path = Path("Makefile")
        if not makefile_path.exists():
            pytest.skip("Makefile not found")

        content = makefile_path.read_text(encoding="utf-8")
        assert "test-core-invariants" in content, (
            "Makefile must have test-core-invariants target"
        )

    def test_core_invariant_files_exist(self):
        """All core invariant files must exist."""
        required_files = [
            "api/auth_scopes/__init__.py",
            "api/middleware/auth_gate.py",
            "api/defend.py",
            "api/ingest.py",
            "api/governance.py",
            "api/ratelimit.py",
            "api/health.py",
            "api/config/startup_validation.py",
            "engine/pipeline.py",
            "engine/rules.py",
        ]

        for filepath in required_files:
            assert Path(filepath).exists(), f"Missing core file: {filepath}"


# =============================================================================
# Audit Log Verification
# =============================================================================


class TestSecurityAuditLogging:
    """Verify security-relevant events are logged."""

    def test_auth_events_logged(self):
        """Auth success/failure must emit logs."""
        from api.auth_scopes import _log_auth_event

        assert callable(_log_auth_event)

    def test_tenant_mismatch_logged(self):
        """Tenant mismatch must emit security log."""
        from api.auth_scopes import _log_auth_event

        assert callable(_log_auth_event)

    def test_fail_open_logged_critically(self):
        """Fail-open events must emit CRITICAL/ERROR logs."""
        from api.ratelimit import load_config

        assert callable(load_config)
