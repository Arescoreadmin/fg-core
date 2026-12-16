"""Tests for the scheduled production availability monitor (C1-GAP-0037).

No network beyond a refused loopback connection; no GitHub API (gh is faked).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml

from tools.ci import check_github_repo_security as repo_sec
from tools.testing.production import prod_availability_monitor as mon

REPO = Path(__file__).resolve().parents[2]
WORKFLOW = REPO / ".github/workflows/prod-availability-monitor.yml"
NOW = datetime(2026, 12, 15, 16, 0, tzinfo=UTC)


def probe_line(reported: str, observed: str | None = None, **extra) -> str:
    data = {
        "probe": "prod-api-readiness/1",
        "observed_state": observed or reported,
        "reported_state": reported,
        "live": {"http_status": None, "error": "TimeoutError", "status_field": None},
        "ready": {"http_status": None, "error": "TimeoutError", "status_field": None},
    }
    data.update(extra)
    return json.dumps(data)


# ------------------------------------------------------------------ probe parsing


@pytest.mark.parametrize(
    ("rc", "out", "expected"),
    [
        (0, probe_line("HEALTHY"), "HEALTHY"),
        (1, probe_line("UNAVAILABLE"), "UNAVAILABLE"),
        (1, probe_line("DEGRADED"), "DEGRADED"),
        (1, probe_line("NOT_VERIFIED"), "NOT_VERIFIED"),
        (0, probe_line("MAINTENANCE", "UNAVAILABLE"), "MAINTENANCE"),
        (None, "", "UNKNOWN"),  # crash / timeout of the probe subprocess
        (1, "", "UNKNOWN"),  # no output
        (1, "Traceback (most recent call last):", "UNKNOWN"),
        (0, probe_line("UNAVAILABLE"), "UNKNOWN"),  # exit code contradicts state
        (1, probe_line("HEALTHY"), "UNKNOWN"),
        (2, probe_line("UNAVAILABLE"), "UNKNOWN"),  # argparse error etc.
        (0, probe_line("GREEN"), "UNKNOWN"),
        (0, json.dumps({"probe": "other", "reported_state": "HEALTHY"}), "UNKNOWN"),
        (0, "[]", "UNKNOWN"),
    ],
)
def test_interpret_probe_fails_closed(rc, out, expected):
    assert mon.interpret_probe(rc, out)[0] == expected


def test_bounded_retry_stops_on_healthy():
    seq = iter([(1, probe_line("UNAVAILABLE")), (0, probe_line("HEALTHY"))])
    sleeps = []
    res = mon.observe_availability(lambda: next(seq), sleeps.append)
    assert res["state"] == "HEALTHY"
    assert [a["state"] for a in res["attempts"]] == ["UNAVAILABLE", "HEALTHY"]
    assert sleeps == [mon.PROBE_BACKOFF_SECONDS]
    assert res["probe_sha256"] and len(res["probe_sha256"]) == 64


def test_bounded_retry_is_bounded_and_keeps_last_failure():
    calls = []

    def once():
        calls.append(1)
        return 1, probe_line("UNAVAILABLE")

    res = mon.observe_availability(once, lambda s: None)
    assert len(calls) == mon.PROBE_ATTEMPTS == 2
    assert res["state"] == "UNAVAILABLE"


def test_no_retry_when_first_attempt_healthy():
    calls = []
    res = mon.observe_availability(
        lambda: calls.append(1) or (0, probe_line("HEALTHY")), lambda s: None
    )
    assert res["state"] == "HEALTHY" and len(calls) == 1


def test_unknown_probe_has_no_hash():
    res = mon.observe_availability(lambda: (None, ""), lambda s: None)
    assert res["state"] == "UNKNOWN" and res["probe"] is None
    assert res["probe_sha256"] is None


def test_real_probe_subprocess_against_refused_loopback_is_unavailable():
    """The unchanged probe is executed for real; its output parses fail-closed."""
    env = {
        "PATH": os.environ.get("PATH", ""),
        "FG_PROD_API_URL": "http://127.0.0.1:9",
    }
    rc, out = mon.run_probe_once(env)
    state, data = mon.interpret_probe(rc, out)
    assert rc == 1
    assert state == "UNAVAILABLE"
    assert data["live"]["http_status"] is None


# ----------------------------------------------------------------- freshness


def runs(created: str | None):
    def run(args):
        assert args[:2] == ["run", "list"]
        if created is None:
            return "[]"
        return json.dumps([{"createdAt": created, "url": "https://example/run/1"}])

    return run


def test_freshness_fresh_stale_unknown():
    fresh = mon.freshness("backup-scheduled.yml", 36, runs("2026-12-14T16:45:21Z"), NOW)
    assert fresh["state"] == "FRESH" and fresh["age_hours"] == pytest.approx(
        23.24, 0.01
    )
    stale = mon.freshness("backup-scheduled.yml", 36, runs("2026-12-13T00:00:00Z"), NOW)
    assert stale["state"] == "STALE"
    none = mon.freshness("backup-scheduled.yml", 36, runs(None), NOW)
    assert none["state"] == "UNKNOWN" and none["error"] == "no_successful_run"


def test_freshness_api_error_or_garbage_is_unknown():
    def boom(args):
        raise RuntimeError("gh run failed rc=1")

    assert mon.freshness("x.yml", 36, boom, NOW)["state"] == "UNKNOWN"
    assert mon.freshness("x.yml", 36, lambda a: "not json", NOW)["state"] == "UNKNOWN"
    # A timestamp in the future (clock skew / forged) is not fresh.
    assert (
        mon.freshness("x.yml", 36, runs("2026-12-16T00:00:00Z"), NOW)["state"]
        == "STALE"
    )
    assert mon.freshness("x.yml", 36, runs("garbage"), NOW)["state"] == "UNKNOWN"


def test_freshness_queries_successful_runs_by_created_at():
    seen = []

    def run(args):
        seen.append(args)
        return "[]"

    mon.freshness("restore-drill-monthly.yml", 1, run, NOW)
    args = seen[0]
    assert args[args.index("--status") + 1] == "success"
    assert "createdAt" in args[args.index("--json") + 1]


def test_monitor_gap():
    assert mon.monitor_gap(runs(None), NOW)["state"] == "FIRST_RUN"
    assert mon.monitor_gap(runs("2026-12-15T15:50:00Z"), NOW)["state"] == "OK"
    gap = mon.monitor_gap(runs("2026-12-15T13:00:00Z"), NOW)
    assert gap["state"] == "GAP" and gap["gap_minutes"] == 180.0


def test_build_observation_drill_skips_probe():
    def never():
        raise AssertionError("probe must not run in drill mode")

    obs = mon.build_observation(
        run_url="u", drill=True, probe_once=never, run=runs(None), now=NOW
    )
    assert mon.kind_states(obs) == {
        "drill": "UNKNOWN",
        "backup": "UNKNOWN",
        "restore_drill": "UNKNOWN",
    }


# ------------------------------------------------------------- state machine

AVAIL = mon.KINDS["availability"]
BACKUP = mon.KINDS["backup"]
DRILL = mon.KINDS["drill"]


def issue(labels=(), **state):
    return mon.IssueState(number=7, labels=set(labels), state=state)


def test_kind_states_missing_observation_is_unknown_everywhere():
    for obs in (None, {}, {"schema": "other"}, "x"):
        assert set(mon.kind_states(obs).values()) == {"UNKNOWN"}


@pytest.mark.parametrize("state", ["HEALTHY", "MAINTENANCE", "FRESH"])
def test_no_issue_opened_when_not_alertable(state):
    assert mon.decide(AVAIL, state, None).action == "NOOP"


@pytest.mark.parametrize(
    "state", ["UNKNOWN", "UNAVAILABLE", "DEGRADED", "NOT_VERIFIED", "STALE"]
)
def test_alertable_opens_one_issue(state):
    d = mon.decide(AVAIL, state, None)
    assert d.action == "CREATE" and d.state["failures"] == 1


def test_continued_failure_comments_and_escalates_once_after_n_unacked():
    st = {
        "failures": 1,
        "healthy": 0,
        "escalated": False,
        "last_state": "UNKNOWN",
        "runs": 1,
    }
    escalations = 0
    for _ in range(mon.ESCALATE_AFTER + 3):
        d = mon.decide(AVAIL, "UNKNOWN", issue(**st))
        assert d.action == "UPDATE" and d.comment  # unacked: every run comments
        escalations += d.escalate
        if d.escalate:
            assert d.state["failures"] == mon.ESCALATE_AFTER
        st = d.state
    assert escalations == 1


def test_ack_stops_escalation_and_repeat_comments_but_keeps_counting():
    st = {
        "failures": 3,
        "healthy": 0,
        "escalated": False,
        "last_state": "UNAVAILABLE",
        "runs": 3,
    }
    d = mon.decide(AVAIL, "UNAVAILABLE", issue(["ack"], **st))
    assert not d.escalate and d.comment is None and d.state["failures"] == 4
    changed = mon.decide(AVAIL, "DEGRADED", issue(["ack"], **d.state))
    assert changed.comment  # state change is always reported
    hb = {**st, "runs": mon.HEARTBEAT_EVERY - 1}
    assert mon.decide(AVAIL, "UNAVAILABLE", issue(["ack"], **hb)).comment


def test_availability_recovers_after_two_healthy_runs():
    st = {
        "failures": 5,
        "healthy": 0,
        "escalated": True,
        "last_state": "UNAVAILABLE",
        "runs": 5,
    }
    d1 = mon.decide(AVAIL, "HEALTHY", issue(**st))
    assert d1.action == "UPDATE" and "recovering" in d1.comment
    d2 = mon.decide(AVAIL, "HEALTHY", issue(**d1.state))
    assert d2.action == "CLOSE" and "recovered" in d2.comment


def test_flap_resets_healthy_counter():
    st = {
        "failures": 2,
        "healthy": 1,
        "escalated": False,
        "last_state": "HEALTHY",
        "runs": 3,
    }
    d = mon.decide(AVAIL, "UNAVAILABLE", issue(**st))
    assert d.state["healthy"] == 0 and d.state["failures"] == 3


def test_backup_closes_after_one_fresh_run_and_drill_never_auto_closes():
    st = {
        "failures": 1,
        "healthy": 0,
        "escalated": False,
        "last_state": "STALE",
        "runs": 1,
    }
    assert mon.decide(BACKUP, "FRESH", issue(**st)).action == "CLOSE"
    for _ in range(5):
        st = mon.decide(DRILL, "HEALTHY", issue(**st)).state
    assert mon.decide(DRILL, "HEALTHY", issue(**st)).action == "UPDATE"


def test_maintenance_on_open_issue_neither_fails_nor_recovers():
    st = {
        "failures": 2,
        "healthy": 1,
        "escalated": False,
        "last_state": "UNAVAILABLE",
        "runs": 2,
    }
    d = mon.decide(AVAIL, "MAINTENANCE", issue(**st))
    assert d.action == "UPDATE" and d.state["failures"] == 2 and d.state["healthy"] == 0
    assert "maintenance" in d.comment
    again = mon.decide(AVAIL, "MAINTENANCE", issue(**d.state))
    assert again.comment is None


def test_classification_from_probe_output():
    obs = {
        "availability": {
            "state": "UNAVAILABLE",
            "probe": json.loads(probe_line("UNAVAILABLE")),
        }
    }
    assert mon.classify_availability(obs, 1).startswith(
        "FIRST_FAILURE: UNAVAILABLE: no HTTP answer"
    )
    assert mon.classify_availability(obs, 2).startswith("DOWN: UNAVAILABLE")
    deg = {
        "availability": {
            "state": "DEGRADED",
            "probe": {
                "live": {"http_status": 200},
                "ready": {"http_status": 503, "status_field": None},
            },
        }
    }
    assert "readiness failing (ready HTTP 503" in mon.classify_availability(deg, 1)
    assert "fail-closed" in mon.classify_availability(None, 3)


def test_escalation_login_validation():
    assert mon.escalation_login("Arescoreadmin") == "Arescoreadmin"
    for bad in (None, "", "a b", "x;rm -rf /", "-lead", "a" * 40):
        assert mon.escalation_login(bad) is None


# --------------------------------------------------------------- gh integration


class FakeGh:
    def __init__(self, open_issues=None):
        self.calls: list[list[str]] = []
        self.open = open_issues or {}

    def __call__(self, args):
        self.calls.append(args)
        if args[:2] == ["issue", "list"]:
            label = args[args.index("--label") + 1]
            return json.dumps(self.open.get(label, []))
        if args[:2] == ["issue", "create"]:
            return "https://github.com/o/r/issues/42\n"
        return ""

    def verbs(self):
        return [" ".join(c[:2]) for c in self.calls]


def test_run_alert_missing_observation_opens_three_unknown_incidents_and_fails():
    fake = FakeGh()
    code, results = mon.run_alert(None, fake, "founder-login", NOW)
    assert code == 1
    assert {r["kind"] for r in results} == {"availability", "backup", "restore_drill"}
    creates = [c for c in fake.calls if c[:2] == ["issue", "create"]]
    assert len(creates) == 3
    avail = next(
        c for c in creates if "[prod-incident] Production API availability" in c
    )
    labels = [avail[i + 1] for i, a in enumerate(avail) if a == "--label"]
    assert labels == ["prod-incident", "sev1", "prod-monitor:availability"]
    assert ["issue", "edit", "42", "--add-assignee", "founder-login"] in fake.calls


def _obs(avail_state, backup="FRESH", restore="FRESH"):
    return {
        "schema": mon.SCHEMA,
        "run_url": "https://github.com/o/r/actions/runs/1",
        "drill": False,
        "availability": {"state": avail_state, "probe": None, "probe_sha256": None},
        "backup": {"state": backup},
        "restore_drill": {"state": restore},
        "monitor_gap": {"state": "OK"},
    }


def _open(label, labels=(), **state):
    body = mon.render_body(
        mon.KINDS[label.split(":")[1]],
        "UNKNOWN",
        {
            "failures": 1,
            "healthy": 0,
            "escalated": False,
            "last_state": "UNKNOWN",
            "runs": 1,
            **state,
        },
        None,
        "2026-12-15T15:00:00+00:00",
    )
    return {
        label: [{"number": 9, "labels": [{"name": n} for n in labels], "body": body}]
    }


def test_dedup_updates_existing_issue_instead_of_creating():
    fake = FakeGh(_open("prod-monitor:availability"))
    code, results = mon.run_alert(_obs("UNAVAILABLE"), fake, None, NOW)
    assert code == 1
    assert not [c for c in fake.calls if c[:2] == ["issue", "create"]]
    assert ["issue", "edit", "9"] == fake.calls[1][:3]
    comment = next(c for c in fake.calls if c[:2] == ["issue", "comment"])
    assert "consecutive failing runs: 2" in comment[-1]


def test_state_marker_round_trips_and_first_seen_is_preserved():
    fake = FakeGh(_open("prod-monitor:availability", failures=3, runs=3))
    st = mon.read_issue(mon.KINDS["availability"], fake)
    assert st.state["failures"] == 3 and st.state["first_seen"].startswith(
        "2026-12-15T15"
    )
    mon.run_alert(_obs("UNAVAILABLE"), fake, "founder-login", NOW)
    edit = next(
        c for c in fake.calls if c[:3] == ["issue", "edit", "9"] and "--body" in c
    )
    assert "First detected: 2026-12-15T15:00:00+00:00" in edit[-1]
    # 4th failing run: escalation label + mention.
    assert ["issue", "edit", "9", "--add-label", "escalation-2"] in fake.calls
    comment = next(c for c in fake.calls if c[:2] == ["issue", "comment"])
    assert comment[-1].startswith("@founder-login ESCALATION")


def test_acknowledged_incident_does_not_fail_the_run():
    fake = FakeGh(_open("prod-monitor:availability", labels=["ack"]))
    code, results = mon.run_alert(_obs("UNAVAILABLE"), fake, None, NOW)
    assert code == 0 and results[0]["acknowledged"] is True


def test_recovery_closes_issue_and_healthy_run_passes():
    fake = FakeGh(_open("prod-monitor:availability", healthy=1, last_state="HEALTHY"))
    code, _ = mon.run_alert(_obs("HEALTHY"), fake, None, NOW)
    assert code == 0
    assert ["issue", "close", "9", "--reason", "completed"] in fake.calls


def test_all_healthy_no_issues_is_silent():
    fake = FakeGh()
    code, results = mon.run_alert(_obs("HEALTHY"), fake, None, NOW)
    assert code == 0 and {r["action"] for r in results} == {"NOOP"}
    assert fake.verbs() == ["issue list"] * 3


def test_stale_backup_opens_sev2_issue():
    fake = FakeGh()
    code, _ = mon.run_alert(_obs("HEALTHY", backup="STALE"), fake, None, NOW)
    create = next(c for c in fake.calls if c[:2] == ["issue", "create"])
    assert code == 1 and "sev2" in create and "prod-monitor:backup" in create


def test_issue_body_never_contains_token(monkeypatch):
    monkeypatch.setenv("GH_TOKEN", "ghs_SECRETVALUE123")
    fake = FakeGh()
    mon.run_alert(None, fake, None, NOW)
    assert "ghs_SECRETVALUE123" not in json.dumps(fake.calls)


def test_alert_cli_with_garbage_observation_is_unknown(monkeypatch, capsys):
    fake = FakeGh()
    monkeypatch.setattr(mon, "gh", fake)
    monkeypatch.setenv("OBSERVATION_B64", "%%%not-base64")
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    assert mon.main(["alert"]) == 1
    assert "observation missing or unreadable" in capsys.readouterr().out


# ---------------------------------------------------------------- workflow policy


def wf():
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def test_workflow_least_privilege():
    w = wf()
    assert w["permissions"] == {}
    assert w["jobs"]["observe"]["permissions"] == {
        "contents": "read",
        "actions": "read",
    }
    assert w["jobs"]["alert"]["permissions"] == {"contents": "read", "issues": "write"}
    writers = [
        j
        for j, job in w["jobs"].items()
        if "write" in (job.get("permissions") or {}).values()
    ]
    assert writers == ["alert"]


def test_workflow_triggers_and_fail_closed_wiring():
    w = wf()
    on = w.get("on", w.get(True))
    assert set(on) == {"schedule", "workflow_dispatch"}
    cron = on["schedule"][0]["cron"]
    minutes = [int(m) for m in cron.split()[0].split(",")]
    assert len(minutes) == 4 and all(b - a == 15 for a, b in zip(minutes, minutes[1:]))
    assert on["workflow_dispatch"]["inputs"]["drill"]["type"] == "boolean"
    alert = w["jobs"]["alert"]
    assert alert["needs"] == "observe" and "always()" in alert["if"]
    src = WORKFLOW.read_text(encoding="utf-8")
    assert "secrets." not in src
    assert "continue-on-error" not in src
    assert "prod_availability_monitor.py observe" in src
    assert "pull_request" not in on


def test_workflow_passes_repository_security_hygiene():
    failures = [
        f for f in repo_sec._check_workflow_hygiene(REPO) if f.startswith(WORKFLOW.name)
    ]
    assert failures == []


def test_write_allowlist_is_exactly_the_alert_job():
    entries = [e for e in repo_sec.WRITE_SCOPE_ALLOWLIST if e[0] == WORKFLOW.name]
    assert entries == [("prod-availability-monitor.yml", "alert", "issues")]


def test_observe_cli_writes_output_without_network(tmp_path, monkeypatch):
    """End-to-end observe with a refused loopback API and a faked gh."""
    monkeypatch.setattr(mon, "gh", runs(None))
    monkeypatch.setenv("FG_PROD_API_URL", "http://127.0.0.1:9")
    monkeypatch.setattr(mon, "PROBE_BACKOFF_SECONDS", 0)
    gh_out = tmp_path / "out"
    monkeypatch.setenv("GITHUB_OUTPUT", str(gh_out))
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    out = tmp_path / "obs.json"
    assert mon.main(["observe", "--out", str(out), "--run-url", "u"]) == 0
    obs = json.loads(out.read_text())
    assert mon.kind_states(obs)["availability"] == "UNAVAILABLE"
    assert gh_out.read_text().startswith("observation_b64=")


def test_module_runs_as_script_help():
    proc = subprocess.run(
        [
            sys.executable,
            str(REPO / "tools/testing/production/prod_availability_monitor.py"),
            "--help",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0


def test_every_job_is_gated_by_opt_in_variable():
    """Merging must not activate production requests or issue writes (founder)."""
    for name, job in wf()["jobs"].items():
        cond = str(job.get("if", ""))
        assert "vars.PROD_MONITOR_ENABLED == 'true'" in cond, name
        assert "!=" not in cond and "||" not in cond, name


# ------------------------------------------------- review #1006 corrections


def test_flapping_does_not_escalate_without_consecutive_failures():
    """fail, healthy, fail, ... never reaches ESCALATE_AFTER consecutive failures."""
    d = mon.decide(AVAIL, "UNAVAILABLE", None)
    st = d.state
    for _ in range(mon.ESCALATE_AFTER * 2):
        h = mon.decide(AVAIL, "HEALTHY", issue(**st))
        assert h.action == "UPDATE" and h.state["failures"] == 0
        f = mon.decide(AVAIL, "UNAVAILABLE", issue(**h.state))
        assert not f.escalate and f.state["failures"] == 1
        assert "consecutive failing runs: 1" in f.comment
        st = f.state
    # Genuinely consecutive failures still escalate at N.
    for i in range(2, mon.ESCALATE_AFTER + 1):
        f = mon.decide(AVAIL, "UNAVAILABLE", issue(**st))
        assert f.escalate == (i == mon.ESCALATE_AFTER)
        st = f.state


@pytest.mark.parametrize("bad", ["7", -3, 2.5, True, None, [1], {"x": 1}])
def test_tampered_issue_counters_are_coerced_not_crashing(bad):
    st = {"failures": bad, "healthy": bad, "runs": bad, "escalated": "yes"}
    d = mon.decide(AVAIL, "UNKNOWN", issue(**st))
    assert d.state["failures"] == 1 and d.state["runs"] == 1
    assert d.state["escalated"] is False


class FailingGh(FakeGh):
    def __init__(self, fail_on, **kw):
        super().__init__(**kw)
        self.fail_on = fail_on

    def __call__(self, args):
        if args[:2] == self.fail_on[:2] and (
            len(self.fail_on) < 3 or self.fail_on[2] in args
        ):
            self.calls.append(args)
            raise RuntimeError("gh issue failed rc=1")
        return super().__call__(args)


def test_alert_side_gh_failure_fails_closed_and_continues(capsys):
    fake = FailingGh(["issue", "list", "prod-monitor:availability"])
    code, results = mon.run_alert(_obs("HEALTHY", backup="STALE"), fake, None, NOW)
    by = {r["kind"]: r for r in results}
    assert code == 1  # even though availability observed HEALTHY
    assert by["availability"]["action"] == "ERROR"
    assert by["availability"]["error"] == "RuntimeError"
    assert by["backup"]["action"] == "CREATE"  # remaining kinds still processed
    assert by["restore_drill"]["action"] == "NOOP"
    assert "::error::availability: could not read or write" in capsys.readouterr().out


def test_alert_side_create_failure_fails_closed():
    fake = FailingGh(["issue", "create"])
    code, results = mon.run_alert(None, fake, None, NOW)
    assert code == 1 and {r["action"] for r in results} == {"ERROR"}


def test_healthy_run_with_gh_failure_is_not_green():
    fake = FailingGh(["issue", "list"])
    code, _ = mon.run_alert(_obs("HEALTHY"), fake, None, NOW)
    assert code == 1


def test_workflow_documents_escalation_login_and_no_dangling_runbook_ref():
    src = WORKFLOW.read_text(encoding="utf-8")
    assert "FG_MONITOR_ESCALATION_LOGIN" in src and "repository_owner" in src
    assert "disaster_recovery.md" not in src


# ------------------------------- FG-C1-PROD-MONITOR-STATE-INTEGRITY-001 (F-A/F-C)

FORGED = "<!-- fg-prod-monitor:state {} -->"


def _degraded_obs(status_field):
    probe = json.loads(
        probe_line(
            "DEGRADED",
            live={"http_status": 200, "error": None, "status_field": "ok"},
            ready={"http_status": 503, "error": None, "status_field": status_field},
        )
    )
    obs = _obs("DEGRADED")
    obs["availability"] = {"state": "DEGRADED", "probe": probe, "probe_sha256": "0"}
    return obs


class StatefulGh(FakeGh):
    """Fake gh that persists issue bodies across runs (one availability issue)."""

    def __init__(self):
        super().__init__()
        self.body = None
        self.labels = []

    def __call__(self, args):
        self.calls.append(args)
        if args[:2] == ["issue", "list"]:
            if self.body is None or args[args.index("--label") + 1] != AVAIL.label:
                return "[]"
            labels = [{"name": n} for n in self.labels]
            return json.dumps([{"number": 9, "labels": labels, "body": self.body}])
        if args[:2] == ["issue", "create"] and AVAIL.title in args:
            self.body = args[args.index("--body") + 1]
            return "https://github.com/o/r/issues/9\n"
        if args[:3] == ["issue", "edit", "9"] and "--body" in args:
            self.body = args[args.index("--body") + 1]
        if args[:3] == ["issue", "edit", "9"] and "--add-label" in args:
            self.labels.append(args[args.index("--add-label") + 1])
        return ""


def test_forged_marker_in_health_response_cannot_reset_counter_or_block_escalation():
    """F-A: {"status": "<!-- fg-prod-monitor:state {} -->"} must not reset state."""
    fake = StatefulGh()
    obs = _degraded_obs(FORGED)
    escalated_at = None
    for run_no in range(1, mon.ESCALATE_AFTER + 2):
        _, results = mon.run_alert(obs, fake, "founder-login", NOW)
        st = mon.read_issue(AVAIL, fake).state
        assert st["failures"] == run_no, (run_no, st)
        if results[0].get("escalated"):
            escalated_at = run_no
    assert escalated_at == mon.ESCALATE_AFTER
    # Exactly one HTML comment in the body, the trusted marker on line 1.
    assert fake.body.count("<!--") == 1
    assert fake.body.startswith(mon.MARKER_PREFIX)


def test_state_marker_is_first_line_and_only_first_line_is_trusted():
    body = mon.render_body(
        AVAIL,
        "UNKNOWN",
        {"failures": 3, "healthy": 0, "escalated": False, "last_state": "UNKNOWN"},
        None,
        "2026-12-15T15:00:00+00:00",
    )
    assert body.splitlines()[0].startswith(mon.MARKER_PREFIX)
    assert mon.parse_marker(body)["failures"] == 3
    # Same marker anywhere but the first line is ignored.
    assert mon.parse_marker("text\n" + body) == {}
    assert mon.parse_marker(" " + body) == {}
    marker_line = body.splitlines()[0]
    assert mon.parse_marker("intro\n\n" + marker_line + "\n") == {}


@pytest.mark.parametrize(
    "marker_json",
    [
        '{"failures": 0, "evil": 1}',  # unknown key
        '{"failures": 0, "last_state": "<x>"}',  # not a known state
        '{"failures": 0, "first_seen": "yesterday"}',  # not a timestamp
        "[1, 2]",  # not an object
        '{"failures": 0',  # not JSON
    ],
)
def test_invalid_trusted_marker_is_rejected(marker_json):
    assert mon.parse_marker(f"{mon.MARKER_PREFIX}{marker_json} -->\nrest") == {}


def test_mentions_and_markup_from_health_response_are_neutralized():
    hostile = (
        "@founder-login @org/team `x` ```\n<b>hi</b> [l](https://evil) " + "A" * 500
    )
    fake = FakeGh()
    mon.run_alert(_degraded_obs(hostile), fake, None, NOW)
    create = next(c for c in fake.calls if c[:2] == ["issue", "create"])
    body = create[create.index("--body") + 1]
    assert not re.search(r"(?<![\w`])@[A-Za-z0-9]", body)  # no live @-mention
    assert "<b>" not in body and "```\n<" not in body
    assert body.count("```") == 2  # the single evidence fence, not broken out of
    cls = next(ln for ln in body.splitlines() if "Current classification" in ln)
    assert len(cls) < 400  # capped
    # The Markdown-link input is not a live link outside the code fence.
    outside = body.split("```json\n", 1)[0]
    assert "[l](" not in outside and "](" not in outside.replace("\\](", "")
    assert "https://evil" not in outside
    # The neutralised JSON still decodes to the original value.
    fenced = body.split("```json\n", 1)[1].split("\n```", 1)[0]
    assert json.loads(fenced)["ready"]["status_field"] == hostile


def test_neutralize_unit():
    out = mon.neutralize("<!-- @a `b`\n -->", 200)
    assert "<" not in out and ">" not in out and "`" not in out and "\n" not in out
    assert "@​a" in out
    assert len(mon.neutralize("x" * 1000)) <= mon.UNTRUSTED_MAX + 3


@pytest.mark.parametrize(
    "obs",
    [
        [1, 2],
        "x",
        {"schema": mon.SCHEMA, "drill": False, "availability": "x"},
        {"schema": mon.SCHEMA, "drill": False, "availability": [], "backup": 5},
        {
            "schema": mon.SCHEMA,
            "drill": False,
            "availability": {"state": "DEGRADED", "probe": ["x"]},
            "backup": {"state": "<!-- -->"},
            "restore_drill": {"state": "FRESH"},
            "monitor_gap": "GAP",
        },
    ],
)
def test_malformed_observation_is_unknown_not_a_crash(obs):
    """F-C: non-dict parts never raise; they are UNKNOWN (or ERROR) and alert."""
    fake = FakeGh()
    code, results = mon.run_alert(obs, fake, None, NOW)
    assert code == 1
    assert all(r["action"] in {"CREATE", "NOOP", "ERROR"} for r in results)
    assert all(r["state"] in mon.KNOWN_STATES for r in results)
    assert "<!-- -->" not in json.dumps(fake.calls)


def test_cancelled_observe_is_fail_closed_unknown_by_design(monkeypatch):
    """F-C: a cancelled observe leaves no output; alert records UNKNOWN (documented)."""
    fake = FakeGh()
    monkeypatch.setattr(mon, "gh", fake)
    monkeypatch.setenv("OBSERVATION_B64", "")
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    assert mon.main(["alert"]) == 1
    assert len([c for c in fake.calls if c[:2] == ["issue", "create"]]) == 3
    assert "cancelled" in mon.__doc__ and "deliberate" in mon.__doc__


def test_freshness_counts_only_default_branch_runs():
    """F-C: backup/restore evidence from a non-default branch is not evidence."""
    seen = []

    def run(args):
        seen.append(args)
        return "[]"

    mon.freshness("backup-scheduled.yml", 36, run, NOW)
    args = seen[0]
    assert args[args.index("--branch") + 1] == "main" == mon.DEFAULT_BRANCH


# ------------------------- #1009 review V1 corrections (R-1 Markdown, R-2 CRLF)

MD_HOSTILE = "[x](https://evil.example) ![i](https://evil.example/p.png) o/r#12 #3 www.evil.io **b**"
LIVE_MD = [
    re.compile(r"(?<!\\)\]\("),  # link / image target
    re.compile(r"(?<!\\)!\["),  # image
    re.compile(r"[\w.-]+/[\w.-]+#\d"),  # owner/repo#N backlink
    re.compile(r"(?<![\w\\])#\d"),  # #N reference
    re.compile(r"https?://evil|www\.evil"),  # autolink
    re.compile(r"(?<!\\)\*\*b"),  # emphasis
]


def _outside_fence(body):
    parts = body.split("```")
    return "".join(parts[0::2])  # drop fenced (Markdown-inert) segments


def _body_for(obs):
    fake = FakeGh()
    mon.run_alert(obs, fake, None, NOW)
    create = next(c for c in fake.calls if c[:2] == ["issue", "create"])
    return create[create.index("--body") + 1]


def test_hostile_status_field_leaves_no_live_markdown():
    body = _body_for(_degraded_obs(MD_HOSTILE))
    cls = next(ln for ln in body.splitlines() if "Current classification" in ln)
    assert "status" in cls and "evil" in cls  # the value is shown, inert
    outside = _outside_fence(body)
    for pat in LIVE_MD:
        assert not pat.search(outside), (pat.pattern, cls)


def test_hostile_error_field_leaves_no_live_markdown():
    probe = json.loads(
        probe_line(
            "UNAVAILABLE",
            live={"http_status": None, "error": MD_HOSTILE, "status_field": None},
            ready={"http_status": None, "error": MD_HOSTILE, "status_field": None},
        )
    )
    obs = _obs("UNAVAILABLE")
    obs["availability"] = {"state": "UNAVAILABLE", "probe": probe, "probe_sha256": "0"}
    body = _body_for(obs)
    cls = next(ln for ln in body.splitlines() if "Current classification" in ln)
    assert "no HTTP answer" in cls and "evil" in cls
    outside = _outside_fence(body)
    for pat in LIVE_MD:
        assert not pat.search(outside), (pat.pattern, cls)


def test_neutralize_escapes_markdown_punctuation():
    out = mon.neutralize("a\\b [c](d) !e #1 *f* _g_ |h| ~i~")
    for ch in "[]()!#*_|~":
        assert f"\\{ch}" in out, ch
    assert "a\\\\b" in out
    assert "#\u200b1" in out


def test_state_survives_crlf_body():
    body = mon.render_body(
        AVAIL,
        "UNKNOWN",
        {"failures": 3, "healthy": 0, "escalated": False, "last_state": "UNKNOWN"},
        None,
        "2026-12-15T15:00:00+00:00",
    )
    crlf = body.replace("\n", "\r\n")
    assert mon.parse_marker(crlf)["failures"] == 3
    # Still anchored: a CRLF body with text before the marker is not trusted.
    assert mon.parse_marker("text\r\n" + crlf) == {}
    fake = FakeGh({AVAIL.label: [{"number": 9, "labels": [], "body": crlf}]})
    _, results = mon.run_alert(_obs("UNAVAILABLE"), fake, "founder-login", NOW)
    assert results[0]["escalated"] is True  # 4th consecutive failure


# ---------------------------- #1009 review V2 corrections (R2-1 run link, R2-3 &)


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/o/r/actions/runs/1",
        "https://github.com/o/r/actions/runs/1/attempts/2",
    ],
)
def test_run_url_is_emitted_verbatim_and_clickable(url):
    line = mon._evidence_lines({"run_url": url}, AVAIL)[0]
    assert line == f"- Run: {url}"
    assert "\u200b" not in line


@pytest.mark.parametrize(
    "bad",
    [
        "https://evil.example/x",
        "https://github.com/o/r/actions/runs/1)[x](y",
        "https://github.com/o/r/actions/runs/1\n[x](y)",
        "https://github.com/o/r/actions/runs/1\n",
        "[x](https://e.example) https://github.com/o/r/actions/runs/1",
        "https://github.com/o/r)[x](y/actions/runs/1",
        "https://github.com/o)[x](y/r/actions/runs/1",
        "https://github.com/o/r/actions/runs/\u0661",  # Unicode digit run id
    ],
)
def test_non_run_url_is_still_neutralized(bad):
    line = mon._evidence_lines({"run_url": bad}, AVAIL)[0]
    assert line != f"- Run: {bad}"
    assert "://" not in line  # autolink broken
    assert "](" not in line.replace("\\](", "")


def test_comment_carries_clean_run_link():
    url = "https://github.com/o/r/actions/runs/1"
    fake = FakeGh(_open("prod-monitor:availability"))
    obs = _obs("UNAVAILABLE")
    obs["run_url"] = url
    mon.run_alert(obs, fake, None, NOW)
    comment = next(c for c in fake.calls if c[:2] == ["issue", "comment"])
    assert f"- Run: {url}\n" in comment[-1] + "\n"
    assert "\u200b" not in comment[-1]


def test_neutralize_escapes_ampersand_so_entities_stay_literal():
    out = mon.neutralize("&commat;octocat &lbrack;x&rbrack;")
    assert "&amp;commat;" in out and "&amp;lbrack;" in out
    assert "&commat;" not in out.replace("&amp;commat;", "")
    assert "@octocat" not in out
