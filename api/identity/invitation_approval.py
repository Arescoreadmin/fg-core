"""Canonical invitation approval authority (FG-C1-INVITATION-APPROVAL-AUTHORITY-REPAIR-001).

An invitation that requires approval must not activate until an authorised
actor approves it. This module is the single place that decides:

* whether an invitation requires approval (stored state or tenant policy);
* whether an invitation may be accepted (approved, with attribution);
* whether an actor may decide an approval (delegation ceiling + SoD);
* who the approver is (the authenticated actor, never the request body).

Role authority stays in ``api.tenant_admin_authority`` and is reached through
the #1008 ceiling helpers in ``api.identity_administration.routes.admin``; no
role policy is duplicated here.
"""

from __future__ import annotations

from typing import Any, Mapping

from fastapi import HTTPException
from sqlalchemy.orm import Session

from api.actor_context import ActorContext

APPROVAL_STATES = frozenset({"not_required", "pending", "approved", "rejected"})
NON_HUMAN_IDENTITY_TYPES = frozenset({"agent", "system", "workload"})

INVITATION_APPROVAL_REQUIRED = "INVITATION_APPROVAL_REQUIRED"
INVITATION_APPROVAL_REJECTED = "INVITATION_APPROVAL_REJECTED"
APPROVAL_SOD_VIOLATION = "APPROVAL_SOD_VIOLATION"
APPROVER_MISMATCH = "APPROVER_MISMATCH"


def policy_requires_approval(
    flags: Mapping[str, Any] | None, identity_type: str | None, role: str | None
) -> bool:
    """The tenant ``require_approval_*`` capability rule (single copy)."""
    flags = flags or {}
    return bool(
        (
            identity_type in NON_HUMAN_IDENTITY_TYPES
            and flags.get("require_approval_non_human")
        )
        or (identity_type == "service" and flags.get("require_approval_service"))
        or ((role or "").strip() == "admin" and flags.get("require_approval_admin"))
    )


def effective_approval_required(inv: Any, flags: Mapping[str, Any] | None) -> bool:
    """Fail-closed: stored requirement, an open/negative decision, or policy."""
    return bool(
        getattr(inv, "approval_required", False)
        or getattr(inv, "approval_state", None) in {"pending", "rejected"}
        or policy_requires_approval(
            flags, getattr(inv, "identity_type", None), getattr(inv, "role", None)
        )
    )


def assert_acceptance_approved(inv: Any, flags: Mapping[str, Any] | None) -> None:
    """Refuse acceptance of an invitation that requires an approval it lacks."""
    if not effective_approval_required(inv, flags):
        return
    state = getattr(inv, "approval_state", None)
    if state == "rejected":
        raise HTTPException(
            status_code=403, detail={"code": INVITATION_APPROVAL_REJECTED}
        )
    if (
        state != "approved"
        or not getattr(inv, "approved_by_user_id", None)
        or getattr(inv, "approved_at", None) is None
    ):
        raise HTTPException(
            status_code=403, detail={"code": INVITATION_APPROVAL_REQUIRED}
        )


def assert_within_decision_ceiling(actor: ActorContext, db: Session, inv: Any) -> None:
    """Delegation ceiling for an approval decision; ``platform.admin`` exempt.

    Applies to the invitation role and to every bindable (unbound) membership
    row acceptance could bind, because that row's role becomes the effective
    authority on acceptance.
    """
    # Imported here: the routes module imports this module at load time.
    from api.identity_administration.routes.admin import (
        _enforce_existing_membership_ceiling,
        _enforce_invite_delegation_ceiling,
    )

    _enforce_invite_delegation_ceiling(actor, [inv.role or ""])
    _enforce_existing_membership_ceiling(
        actor, db, inv.tenant_id, inv.email, inv.normalized_email
    )


def assert_invitation_approvable(actor: ActorContext, db: Session, inv: Any) -> None:
    """Ceiling plus separation of duties for an approve decision."""
    assert_within_decision_ceiling(actor, db, inv)
    if actor.has_permission("platform.admin"):
        return
    creator = getattr(inv, "created_by_user_id", None)
    if creator and actor.subject == creator:
        raise HTTPException(
            status_code=403,
            detail={
                "code": APPROVAL_SOD_VIOLATION,
                "message": "The invitation creator cannot approve it.",
            },
        )


def approval_actor(actor: ActorContext, body_approver_user_id: str | None) -> str:
    """The approver is the authenticated actor; a differing body value is refused."""
    subject = actor.subject
    if body_approver_user_id is not None and body_approver_user_id != subject:
        raise HTTPException(
            status_code=422,
            detail={
                "code": APPROVER_MISMATCH,
                "message": "approver_user_id must match the authenticated actor.",
            },
        )
    return subject
