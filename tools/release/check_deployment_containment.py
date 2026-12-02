#!/usr/bin/env python3
"""Deployment-containment evidence contract (FG-PRODUCTION-RELEASE-AUTHORITY-001B.1).

PR #954 merged while its record said "merge blocked pending deployment
containment", and a production deployment followed ~3 s later: prose is not
containment. This tool evaluates a containment EVIDENCE document against the
contract; it does not and cannot establish containment itself.

Separate authorities (a passing gate is none of them):
PR approval, merge authorization, build authorization, artifact publication,
deployment authorization, migration authorization, runtime activation.

What repository CI cannot do: prevent Railway's native source-triggered
auto-deploy. Only the live Railway / GitHub settings, observed independently,
can show that the trigger is disabled. A locally written JSON file is not such
an observation, so every result here is bounded:

  BLOCKED      no evidence document
  INCOMPLETE   a required field is missing or malformed
  EXPIRED      the observation is older than its freshness boundary
  STRUCTURALLY_COMPLETE_UNAUTHENTICATED
               every field present and fresh; the observation's authenticity
               (that it came from the live platform and the founder) is NOT
               verified here. This is never PASS and never "contained".

Exit status: 0 only for STRUCTURALLY_COMPLETE_UNAUTHENTICATED (the document
may be reviewed); 1 otherwise. No status means "safe to merge".

usage: check_deployment_containment.py [--evidence FILE] [--now ISO8601]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

MAX_AGE = timedelta(hours=24)
_SHA = re.compile(r"^[0-9a-f]{40}$")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

REQUIRED: dict[str, Any] = {
    "contract_version": lambda v: v == 1,
    "environment": lambda v: isinstance(v, str) and bool(v),
    "service": lambda v: isinstance(v, str) and bool(v),
    # the live trigger policy as observed on the platform
    "deployment_trigger": lambda v: (
        isinstance(v, dict)
        and v.get("policy") in ("disabled", "manual_approval_required")
        and isinstance(v.get("observed_via"), str)
        and bool(v.get("observed_via"))
    ),
    "approved_deployment_authority": lambda v: isinstance(v, str) and bool(v),
    "source_revision": lambda v: isinstance(v, str) and bool(_SHA.match(v)),
    "artifact_digest": lambda v: (
        v is None or (isinstance(v, str) and bool(_DIGEST.match(v)))
    ),
    "active_configuration_observation": lambda v: (
        isinstance(v, dict)
        and isinstance(v.get("raw_sha256"), str)
        and bool(_DIGEST.match(v["raw_sha256"]))
    ),
    "observed_at": lambda v: isinstance(v, str) and bool(_TS.match(v)),
    "expires_at": lambda v: isinstance(v, str) and bool(_TS.match(v)),
    "founder_authorization": lambda v: (
        isinstance(v, dict)
        and isinstance(v.get("reference"), str)
        and bool(v.get("reference"))
    ),
    "external_setting_verification": lambda v: (
        isinstance(v, dict)
        and v.get("method") in ("platform_api_read", "platform_console_observation")
        and isinstance(v.get("verifier"), str)
        and bool(v.get("verifier"))
    ),
    "remaining_limitations": lambda v: isinstance(v, list),
}


def _ts(v: str) -> datetime:
    return datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def evaluate(doc: dict[str, Any] | None, now: datetime) -> dict[str, Any]:
    if doc is None:
        return {"status": "BLOCKED", "reasons": ["no containment evidence"]}
    if not isinstance(doc, dict):
        return {"status": "INCOMPLETE", "reasons": ["evidence is not an object"]}
    reasons = [
        f"missing or invalid: {k}"
        for k, ok in REQUIRED.items()
        if k not in doc or not ok(doc[k])
    ]
    unknown = sorted(set(doc) - set(REQUIRED))
    reasons += [f"unknown field: {k}" for k in unknown]
    if reasons:
        return {"status": "INCOMPLETE", "reasons": reasons}
    observed, expires = _ts(doc["observed_at"]), _ts(doc["expires_at"])
    if expires <= observed or expires - observed > MAX_AGE:
        return {"status": "INCOMPLETE", "reasons": ["freshness boundary invalid"]}
    if now >= expires or now < observed:
        return {"status": "EXPIRED", "reasons": ["observation outside its window"]}
    return {
        "status": "STRUCTURALLY_COMPLETE_UNAUTHENTICATED",
        "reasons": [
            "authenticity of the platform observation and of the founder"
            " authorization is not verified by this tool",
            "repository CI cannot prevent native platform auto-deploy",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence")
    parser.add_argument("--now")
    args = parser.parse_args(argv)
    now = _ts(args.now) if args.now else datetime.now(UTC).replace(microsecond=0)
    doc = None
    if args.evidence:
        try:
            doc = json.loads(Path(args.evidence).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            doc = "unreadable"  # type: ignore[assignment]
    verdict = evaluate(doc, now)
    print(json.dumps(verdict, sort_keys=True))
    return 0 if verdict["status"] == "STRUCTURALLY_COMPLETE_UNAUTHENTICATED" else 1


if __name__ == "__main__":
    sys.exit(main())
