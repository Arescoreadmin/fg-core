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


@pytest.mark.parametrize(
    "delta,expected_reason",
    [
        (timedelta(hours=probe.MAX_MAINTENANCE_HOURS, seconds=1), "exceeds_max_window"),
        (timedelta(days=36500), "exceeds_max_window"),
        (-timedelta(seconds=1), "expired"),
    ],
)
def test_overlong_or_expired_maintenance_is_rejected(delta, expected_reason):
    code, res = probe.run(
        "https://api.example",
        fetcher({"live": EDGE_502, "ready": EDGE_502}),
        (NOW + delta).isoformat(),
        NOW,
    )
    assert code == 1
    assert res["reported_state"] == "UNAVAILABLE"
    assert res["maintenance"]["active"] is False
    assert res["maintenance"]["rejected_reason"] == expected_reason


def test_maintenance_at_max_bound_is_accepted_and_recorded():
    until = (NOW + timedelta(hours=probe.MAX_MAINTENANCE_HOURS)).isoformat()
    code, res = probe.run(
        "https://api.example",
        fetcher({"live": LIVE_OK, "ready": READY_503}),
        until,
        NOW,
    )
    assert code == 0
    assert res["observed_state"] == "DEGRADED"  # the real state stays in evidence
    assert res["reported_state"] == "MAINTENANCE"
    assert res["maintenance"] == {
        "declared_until": until,
        "active": True,
        "rejected_reason": None,
        "max_hours": probe.MAX_MAINTENANCE_HOURS,
        "suppressed_failure": True,
    }


def test_maintenance_with_healthy_api_reports_healthy_not_suppressed():
    until = (NOW + timedelta(hours=1)).isoformat()
    code, res = probe.run(
        "https://api.example", fetcher({"live": LIVE_OK, "ready": READY_OK}), until, NOW
    )
    assert code == 0 and res["reported_state"] == "HEALTHY"
    assert res["maintenance"]["suppressed_failure"] is False


def test_suppressed_failure_emits_warning_annotation(monkeypatch, capsys):
    monkeypatch.setattr(probe, "http_get", lambda url, timeout: EDGE_502)
    monkeypatch.setenv(
        "FG_PROD_MAINTENANCE_UNTIL",
        (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
    )
    assert probe.main(["--base-url", "https://api.example"]) == 0
    out = capsys.readouterr().out
    assert "::warning::Production API UNAVAILABLE during declared maintenance" in out


def test_rejected_declaration_emits_warning_and_fails(monkeypatch, capsys):
    monkeypatch.setattr(probe, "http_get", lambda url, timeout: EDGE_502)
    monkeypatch.setenv("FG_PROD_MAINTENANCE_UNTIL", "2099-01-01T00:00:00Z")
    assert probe.main(["--base-url", "https://api.example"]) == 1
    out = capsys.readouterr().out
    assert "::warning::FG_PROD_MAINTENANCE_UNTIL rejected (exceeds_max_window)" in out


def test_probe_only_issues_get_requests(monkeypatch):
    seen = []

    class _Resp:
        status = 200

        def read(self, n):
            return b'{"status":"live"}'

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout, context):
        seen.append(req.get_method())
        return _Resp()

    monkeypatch.setattr(probe.urllib.request, "urlopen", fake_urlopen)
    probe.http_get("https://api.example/health/live", 1.0)
    assert seen == ["GET"]
