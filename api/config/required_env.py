"""
Authoritative source of required production environment variables.

Both CI (tools/ci/check_required_env.py) and runtime startup
(api/config/prod_invariants.py -> assert_prod_invariants) enforce this
single list. Do not duplicate it elsewhere.
"""

from __future__ import annotations

import os
from typing import Mapping

_PROD_ENVS: frozenset[str] = frozenset({"prod", "production", "staging"})

# Single authoritative list of env vars required in every prod/staging deployment.
REQUIRED_PROD_ENV_VARS: tuple[str, ...] = (
    "DATABASE_URL",
    "FG_SIGNING_SECRET",
    "FG_INTERNAL_AUTH_SECRET",
    "FG_API_KEY",
    # Credential HMAC pepper — must be set so mint_key / validate_credential
    # fail closed at startup rather than on first API key operation.
    "FG_KEY_PEPPER",
    # Revenue + AI provider requirements — must be set before accepting payments
    # or generating AI reports in any prod/staging deployment.
    "STRIPE_SECRET_KEY",
    "STRIPE_WEBHOOK_SECRET",
    "FG_ANTHROPIC_API_KEY",
)


def required_prod_env_vars(
    env: Mapping[str, str] | None = None,
) -> tuple[str, ...]:
    """The required list for this process's database execution mode.

    FG-PRODUCTION-RELEASE-AUTHORITY-001A: DATABASE_URL is never used to
    connect (only presence- and loopback-checked). The restricted runtime
    (FG_DB_EXECUTION_MODE=restricted) requires its one real credential,
    FG_DB_URL, instead; legacy_boot keeps the historical list unchanged."""
    from api.schema_authority import MODE_RESTRICTED, ENV_MODE

    e: Mapping[str, str] = env if env is not None else os.environ
    if (e.get(ENV_MODE) or "").strip().lower() == MODE_RESTRICTED:
        return tuple(
            "FG_DB_URL" if k == "DATABASE_URL" else k for k in REQUIRED_PROD_ENV_VARS
        )
    return REQUIRED_PROD_ENV_VARS


def get_missing_required_env(
    env: Mapping[str, str] | None = None,
) -> list[str]:
    """Return names of required production env vars that are absent, blank, or
    still contain a CHANGE_ME_* placeholder (i.e. never rotated)."""
    e: Mapping[str, str] = env if env is not None else os.environ
    missing: list[str] = []
    for k in required_prod_env_vars(e):
        v = (e.get(k) or "").strip()
        if not v or v.startswith("CHANGE_ME_"):
            missing.append(k)
    return missing


def enforce_required_env(
    env: Mapping[str, str] | None = None,
) -> None:
    """Raise RuntimeError in prod-like environments when required env vars are missing.

    No-op in dev/test environments — only enforced for FG_ENV in
    {prod, production, staging}.
    """
    e: Mapping[str, str] = env if env is not None else os.environ
    fg_env = (e.get("FG_ENV") or "").strip().lower()
    if fg_env not in _PROD_ENVS:
        return
    missing = get_missing_required_env(e)
    if missing:
        raise RuntimeError(f"Missing required production env vars: {missing}")
