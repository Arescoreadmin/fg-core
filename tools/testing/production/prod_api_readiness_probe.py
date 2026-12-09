#!/usr/bin/env python3
"""Production API readiness probe (FG-PRODUCTION-DEPLOYMENT-INCIDENT-001 repair).

Defect repaired: prod-auth-smoke Mode A probed only the Vercel console and stayed
green for every refused production API deployment (2026-12-05 to 2026-12-08). This
probe checks the API directly and never reports an unknown state as healthy.

Classification (stdout JSON; exit code 0 only for HEALTHY or declared MAINTENANCE):
  HEALTHY       /health/live 200 {"status":"live"} AND /health/ready 200 {"status":"ready"}
  DEGRADED      process answers /health/live 200 but /health/ready is not ready
  UNAVAILABLE   no HTTP answer, or 5xx from the edge on both endpoints
  NOT_VERIFIED  any other answer (unexpected status/body, TLS failure, malformed JSON)
  MAINTENANCE   FG_PROD_MAINTENANCE_UNTIL is a timezone-aware ISO-8601 time in the
                future and at most MAX_MAINTENANCE_HOURS ahead; the probe still runs,
                records the observed state and the declared window, and emits a
                GitHub warning annotation, but does not fail. A malformed, naive,
                expired or over-long declaration is rejected and never suppresses.

MAINTENANCE is never HEALTHY. It only keeps this smoke step from failing during a
declared window; it is not evidence of release readiness or Customer One acceptance.

Standard library only (no third-party HTTP client) so it runs before any install step.
"""

from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from typing import Any, Callable

DEFAULT_BASE_URL = "https://api.frostgate.ai"
TIMEOUT_SECONDS = 10.0
MAX_MAINTENANCE_HOURS = 24

Fetcher = Callable[[str, float], tuple[int | None, bytes, str | None]]


def http_get(url: str, timeout: float) -> tuple[int | None, bytes, str | None]:
    """Return (status, body, error_class). status is None when no HTTP answer."""
    req = urllib.request.Request(
        url, headers={"User-Agent": "fg-prod-api-readiness-probe/1"}
    )
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:  # noqa: S310 (fixed https URL)
            return resp.status, resp.read(4096), None
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(4096) if exc.fp else b"", None
    except Exception as exc:  # DNS, TLS, timeout, connection refused
        return None, b"", type(exc).__name__


def _status_field(body: bytes) -> str | None:
    try:
        data = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    return data.get("status") if isinstance(data, dict) else None


def classify(
    live: tuple[int | None, bytes, str | None],
    ready: tuple[int | None, bytes, str | None],
) -> str:
    live_status, live_body, _ = live
    ready_status, ready_body, _ = ready
    live_ok = live_status == 200 and _status_field(live_body) == "live"
    ready_ok = ready_status == 200 and _status_field(ready_body) == "ready"
    if live_ok and ready_ok:
        return "HEALTHY"
    if live_ok:
        return "DEGRADED"
    no_answer = lambda s: s is None or s >= 500  # noqa: E731
    if no_answer(live_status) and no_answer(ready_status):
        return "UNAVAILABLE"
    return "NOT_VERIFIED"


def maintenance_window(raw: str | None, now: datetime) -> tuple[bool, str | None]:
    """Return (active, rejection_reason). Any doubt fails closed (not active)."""
    if not raw or not raw.strip():
        return False, None
    try:
        until = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except ValueError:
        return False, "malformed"
    if until.tzinfo is None:
        return False, "naive_timestamp"
    if until <= now:
        return False, "expired"
    if until - now > timedelta(hours=MAX_MAINTENANCE_HOURS):
        return False, "exceeds_max_window"
    return True, None


def maintenance_active(raw: str | None, now: datetime) -> bool:
    return maintenance_window(raw, now)[0]


def run(
    base_url: str, fetch: Fetcher, maintenance_until: str | None, now: datetime
) -> tuple[int, dict[str, Any]]:
    base = base_url.rstrip("/")
    live = fetch(base + "/health/live", TIMEOUT_SECONDS)
    ready = fetch(base + "/health/ready", TIMEOUT_SECONDS)
    state = classify(live, ready)
    maintenance, rejected = maintenance_window(maintenance_until, now)
    result = {
        "probe": "prod-api-readiness/1",
        "checked_at": now.isoformat(),
        "base_url": base,
        "observed_state": state,
        "reported_state": "MAINTENANCE"
        if (maintenance and state != "HEALTHY")
        else state,
        "live": {
            "http_status": live[0],
            "error": live[2],
            "status_field": _status_field(live[1]),
        },
        "ready": {
            "http_status": ready[0],
            "error": ready[2],
            "status_field": _status_field(ready[1]),
        },
        "maintenance": {
            "declared_until": (maintenance_until or "").strip()[:64] or None,
            "active": maintenance,
            "rejected_reason": rejected,
            "max_hours": MAX_MAINTENANCE_HOURS,
            "suppressed_failure": maintenance and state != "HEALTHY",
        },
    }
    ok = state == "HEALTHY" or maintenance
    return (0 if ok else 1), result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--base-url", default=os.environ.get("FG_PROD_API_URL", DEFAULT_BASE_URL)
    )
    args = parser.parse_args(argv)
    code, result = run(
        args.base_url,
        http_get,
        os.environ.get("FG_PROD_MAINTENANCE_UNTIL"),
        datetime.now(UTC),
    )
    print(json.dumps(result, sort_keys=True))
    maint = result["maintenance"]
    if maint["suppressed_failure"]:
        print(
            f"::warning::Production API {result['observed_state']} during declared "
            f"maintenance until {maint['declared_until']}; failure suppressed, "
            "not healthy"
        )
    elif maint["rejected_reason"]:
        print(
            "::warning::FG_PROD_MAINTENANCE_UNTIL rejected "
            f"({maint['rejected_reason']}); maintenance not applied"
        )
    return code


if __name__ == "__main__":
    sys.exit(main())
