"""Tests for tools/testing/production/prod_api_readiness_probe.py (no network)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest

from tools.testing.production import prod_api_readiness_probe as probe

NOW = datetime(2026, 12, 8, 21, 0, tzinfo=UTC)
LIVE_OK = (200, json.dumps({"status": "live"}).encode(), None)
READY_OK = (
    200,
    json.dumps({"status": "ready", "dependencies": {"db": "postgres"}}).encode(),
    None,
)
READY_503 = (
    503,
    json.dumps(
        {"detail": "db_init_failed:production_target_requires_governance"}
    ).encode(),
    None,
)
EDGE_502 = (502, b"Application failed to respond", None)
NO_ANSWER = (None, b"", "TimeoutError")


def fetcher(mapping):
    calls = []

    def fetch(url, timeout):
        calls.append(url)
        return mapping[url.rsplit("/", 1)[-1]]

    fetch.calls = calls
    return fetch


@pytest.mark.parametrize(
    ("live", "ready", "expected"),
    [
        (LIVE_OK, READY_OK, "HEALTHY"),
        (LIVE_OK, READY_503, "DEGRADED"),
        (EDGE_502, EDGE_502, "UNAVAILABLE"),  # the 2026-12-05..08 incident shape
        (NO_ANSWER, NO_ANSWER, "UNAVAILABLE"),
        (NO_ANSWER, EDGE_502, "UNAVAILABLE"),
        ((200, b"<html>console</html>", None), READY_OK, "NOT_VERIFIED"),
        ((404, b"", None), (404, b"", None), "NOT_VERIFIED"),
        ((200, b"not json", None), (200, b"not json", None), "NOT_VERIFIED"),
        (LIVE_OK, (200, json.dumps({"status": "starting"}).encode(), None), "DEGRADED"),
    ],
)
def test_classify(live, ready, expected):
    assert probe.classify(live, ready) == expected


def test_only_healthy_exits_zero():
    code, res = probe.run(
        "https://api.example", fetcher({"live": EDGE_502, "ready": EDGE_502}), None, NOW
    )
    assert code == 1 and res["observed_state"] == res["reported_state"] == "UNAVAILABLE"
    code, res = probe.run(
        "https://api.example", fetcher({"live": LIVE_OK, "ready": READY_OK}), None, NOW
    )
    assert code == 0 and res["reported_state"] == "HEALTHY"


def test_probes_api_endpoints_not_console():
    f = fetcher({"live": LIVE_OK, "ready": READY_OK})
    probe.run("https://api.example/", f, None, NOW)
    assert f.calls == [
        "https://api.example/health/live",
        "https://api.example/health/ready",
    ]


def test_maintenance_window_reported_not_healthy():
    until = (NOW + timedelta(hours=1)).isoformat()
    code, res = probe.run(
        "https://api.example",
        fetcher({"live": EDGE_502, "ready": EDGE_502}),
        until,
        NOW,
    )
    assert code == 0
    assert res["observed_state"] == "UNAVAILABLE"
    assert res["reported_state"] == "MAINTENANCE"


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "tomorrow",
        (NOW - timedelta(minutes=1)).isoformat(),
        "2026-12-09T00:00:00",
    ],  # naive time rejected
)
def test_expired_malformed_or_naive_maintenance_never_suppresses(raw):
    code, res = probe.run(
        "https://api.example", fetcher({"live": EDGE_502, "ready": EDGE_502}), raw, NOW
    )
    assert code == 1 and res["reported_state"] == "UNAVAILABLE"


def test_output_is_json_and_contains_no_body_content():
    _, res = probe.run(
        "https://api.example", fetcher({"live": LIVE_OK, "ready": READY_503}), None, NOW
    )
    text = json.dumps(res)
    assert "db_init_failed" not in text  # bodies are classified, never echoed
    assert res["ready"]["http_status"] == 503
