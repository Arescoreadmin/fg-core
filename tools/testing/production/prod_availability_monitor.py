#!/usr/bin/env python3
"""Scheduled production availability monitor (C1-GAP-0037, FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001).

Driven by ``.github/workflows/prod-availability-monitor.yml``. Two subcommands:

``observe`` (job token: contents/actions read only)
    Runs the unchanged readiness probe ``prod_api_readiness_probe.py`` as a
    subprocess with bounded retry, reads the age of the last successful
    ``backup-scheduled.yml`` and ``restore-drill-monthly.yml`` runs and of the
    previous monitor run (``gh run list``), and writes one observation JSON.

``alert`` (job token: issues write)
    Keeps ONE open, deduplicated GitHub issue per incident kind. Opens it on the
    first alertable observation, comments on continued failure, escalates
    (label + @-mention) after ``ESCALATE_AFTER`` unacknowledged failing runs,
    comments on recovery and closes after ``recover_after`` healthy runs.

Fail-closed rules: a missing, unparsable or inconsistent probe result is
UNKNOWN; a missing or unreadable run history is UNKNOWN; UNKNOWN always alerts.
MAINTENANCE (declared through the probe's own bounded FG_PROD_MAINTENANCE_UNTIL)
never opens an incident and never counts as healthy.

A cancelled ``observe`` job (manual cancel, timeout, lost runner) leaves no
observation, so ``alert`` (``always()``) records every kind as UNKNOWN. This is
deliberate (C1-GAP-0037: no observation is never "healthy"): without extra
permissions the alert job cannot tell an operator cancel from a timeout or a lost
runner. The resulting UNKNOWN incidents close on their own after recovery.

Issue-state integrity: the hidden state marker is always the FIRST line of the
issue body and only a marker on that line is parsed (strict, validated). Text
derived from the production health response is made inert before it reaches an
issue. In the classification line (``status``/``error`` fields, HTTP status) it
is passed through ``neutralize``: control characters removed, length capped at
120, ``&``/``<``/``>`` entity-escaped, backticks replaced, Markdown punctuation
(backslash and ``[ ] ( ) ! # * _ | ~``) backslash-escaped, and a zero-width space
inserted after ``@`` and ``#`` and into ``://`` and ``www.``, so it cannot form an
HTML comment, state marker, @-mention, link, image, autolink, issue reference
(``#N``, ``owner/repo#N``) or emphasis. The probe JSON is shown only inside a fenced code
block (``safe_json``: ``<>&@`` and backticks JSON-escaped, so the fence cannot be
closed), where Markdown is not rendered.

This tool never prints request headers or tokens. Public issues can contain: the
run URL, the classification (state, HTTP status codes, exception class names and
the health ``status`` values, made inert as above), the probe JSON (same fields plus the
declared maintenance window), backup and restore run URLs, timestamps and ages,
and the monitor gap.

Standard library only; ``gh`` is the GitHub CLI preinstalled on hosted runners.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

SCHEMA = "fg-prod-availability-monitor/1"
REPO_ROOT = Path(__file__).resolve().parents[3]
PROBE = REPO_ROOT / "tools/testing/production/prod_api_readiness_probe.py"
MONITOR_WORKFLOW = "prod-availability-monitor.yml"
# Backup / restore evidence only counts when it ran on the default branch: a
# successful run of a modified workflow on another branch is not evidence.
DEFAULT_BRANCH = "main"

# Bounded retry: at most PROBE_ATTEMPTS probe runs, PROBE_BACKOFF_SECONDS apart.
# Worst case (both endpoints time out at 10 s each): 2 * 20 s + 30 s = 70 s.
PROBE_ATTEMPTS = 2
PROBE_BACKOFF_SECONDS = 30
PROBE_SUBPROCESS_TIMEOUT = 60

# Freshness limits. GitHub delayed this repository's 02:00 UTC backup cron by up to
# ~15.5 h in 2026-11-29..2026-12-14 (consecutive successes up to ~31.3 h apart), so
# 26 h would page on scheduler delay alone. Stale beyond these limits is alertable.
BACKUP_MAX_AGE_HOURS = 36.0
RESTORE_DRILL_MAX_AGE_HOURS = 33 * 24.0
MONITOR_GAP_MINUTES = 60.0

ESCALATE_AFTER = 4  # unacknowledged failing runs (about 1 h at a 15-min cadence)
HEARTBEAT_EVERY = 16  # acknowledged incident: comment every N runs (about 4 h)

LABEL_INCIDENT = "prod-incident"
LABEL_ACK = "ack"
LABEL_ESCALATED = "escalation-2"
LABEL_COLORS = {
    LABEL_INCIDENT: (
        "b60205",
        "Production incident opened by prod-availability-monitor",
    ),
    "sev1": ("b60205", "Severity 1: production API not verified healthy"),
    "sev2": ("d93f0b", "Severity 2: backup or restore evidence stale or unknown"),
    LABEL_ACK: ("0e8a16", "Founder acknowledged; monitor stops repeat mentions"),
    LABEL_ESCALATED: ("5319e7", "Unacknowledged after repeated failing runs"),
    "drill": ("fbca04", "Synthetic alert-delivery drill"),
}
MARKER_PREFIX = "<!-- fg-prod-monitor:state "
# Trusted marker: anchored to the very start of the body, one line, JSON object of
# the characters json.dumps(ensure_ascii=True) can produce minus '<', '>' and '`'.
MARKER_RE = re.compile(r"\A<!-- fg-prod-monitor:state (\{[^\n<>`]{0,512}\}) -->\n")
STATE_KEYS = {"failures", "healthy", "escalated", "last_state", "runs", "first_seen"}
KNOWN_STATES = {
    "HEALTHY",
    "DEGRADED",
    "UNAVAILABLE",
    "NOT_VERIFIED",
    "MAINTENANCE",
    "UNKNOWN",
    "FRESH",
    "STALE",
}
UNTRUSTED_MAX = 120
# The monitor's own run link (RUN_URL from the workflow). Only an exact GitHub
# Actions run URL is emitted verbatim (clickable); anything else is neutralised.
RUN_URL_RE = re.compile(
    r"\Ahttps://github\.com/[A-Za-z0-9-]+/[A-Za-z0-9._-]+/actions/runs/\d+(?:/attempts/\d+)?\Z",
    re.ASCII,  # \d must not match non-ASCII (e.g. Arabic-Indic) digits
)
LOGIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
RUNBOOKS = (
    "docs/operators/disaster_recovery.md",
    "docs/operators/backup_restore.md",
    "tools/testing/production/prod_api_readiness_probe.py (states and maintenance window)",
)

Runner = Callable[[list[str]], str]


@dataclass(frozen=True)
class Kind:
    key: str
    title: str
    severity: str
    recover_after: int | None  # None: never auto-closed (drill)

    @property
    def label(self) -> str:
        return f"prod-monitor:{self.key}"


KINDS = {
    "availability": Kind(
        "availability", "[prod-incident] Production API availability", "sev1", 2
    ),
    "backup": Kind("backup", "[prod-incident] Backup freshness", "sev2", 1),
    "restore_drill": Kind(
        "restore_drill", "[prod-incident] Restore drill freshness", "sev2", 1
    ),
    "drill": Kind("drill", "[drill] Synthetic alert-delivery drill", "sev1", None),
}


# --------------------------------------------------------------------------- utils


def _now() -> datetime:
    return datetime.now(UTC)


def _parse_time(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw:
        return None
    try:
        t = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else None


def gh(args: list[str]) -> str:
    """Run the GitHub CLI; raise on failure (callers decide UNKNOWN vs abort)."""
    proc = subprocess.run(
        ["gh", *args], capture_output=True, text=True, timeout=60, check=False
    )
    if proc.returncode != 0:
        # stderr of gh never contains the token; keep it short anyway.
        raise RuntimeError(f"gh {args[0]} failed rc={proc.returncode}")
    return proc.stdout


def _d(raw: Any) -> dict[str, Any]:
    """The value if it is a dict, else an empty dict (malformed observation parts)."""
    return raw if isinstance(raw, dict) else {}


_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_MD_RE = re.compile(r"[\\\[\]()!#*_|~]")
_WWW_RE = re.compile(r"www\.", re.IGNORECASE)


def neutralize(raw: Any, limit: int = UNTRUSTED_MAX) -> str:
    """Render untrusted text (e.g. from the health response) inert in an issue.

    Control characters are replaced and the result is capped at ``limit``
    characters. HTML delimiters are entity-escaped, backticks replaced, Markdown
    punctuation backslash-escaped, and a zero-width space breaks ``@`` mentions,
    ``#N`` / ``owner/repo#N`` references and ``://`` / ``www.`` autolinks.
    """
    text = _CTRL_RE.sub(" ", str(raw))
    if len(text) > limit:
        text = text[:limit] + "..."
    text = (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("`", "'")
    )
    text = _MD_RE.sub(r"\\\g<0>", text)
    text = text.replace("@", "@\u200b").replace("#", "#\u200b")
    text = text.replace("://", ":\u200b//")
    return _WWW_RE.sub(lambda m: m.group(0)[:3] + "\u200b.", text)


def safe_json(raw: Any, limit: int = 2000) -> str:
    """JSON for a fenced issue block that untrusted values cannot break out of.

    ``<``, ``>``, ``&``, ``@`` and backticks become JSON ``\\uXXXX`` escapes (same
    value, valid JSON): no HTML comment, fence break or mention can be formed.
    """
    text = json.dumps(raw, sort_keys=True, ensure_ascii=True)
    for ch in "<>&@`":
        text = text.replace(ch, f"\\u{ord(ch):04x}")
    if len(text) > limit:
        text = text[:limit].rstrip("\\") + "...(truncated)"
    return text


# ------------------------------------------------------------------------ observe


def interpret_probe(rc: int | None, stdout: str) -> tuple[str, dict[str, Any] | None]:
    """Map one probe execution to a state. Anything doubtful is UNKNOWN."""
    if rc is None:
        return "UNKNOWN", None
    line = next((ln for ln in stdout.splitlines() if ln.startswith("{")), "")
    try:
        data = json.loads(line)
    except ValueError:
        return "UNKNOWN", None
    if not isinstance(data, dict) or data.get("probe") != "prod-api-readiness/1":
        return "UNKNOWN", None
    reported = data.get("reported_state")
    if reported not in {
        "HEALTHY",
        "DEGRADED",
        "UNAVAILABLE",
        "NOT_VERIFIED",
        "MAINTENANCE",
    }:
        return "UNKNOWN", data
    # The probe exits 0 only for HEALTHY or MAINTENANCE; any mismatch is UNKNOWN.
    if (rc == 0) != (reported in {"HEALTHY", "MAINTENANCE"}) or rc not in (0, 1):
        return "UNKNOWN", data
    return reported, data


def run_probe_once(env: dict[str, str]) -> tuple[int | None, str]:
    try:
        proc = subprocess.run(
            [sys.executable, str(PROBE)],
            capture_output=True,
            text=True,
            timeout=PROBE_SUBPROCESS_TIMEOUT,
            env=env,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None, ""
    return proc.returncode, proc.stdout


def observe_availability(
    probe_once: Callable[[], tuple[int | None, str]],
    sleep: Callable[[float], None] = time.sleep,
    attempts: int = PROBE_ATTEMPTS,
) -> dict[str, Any]:
    history: list[dict[str, Any]] = []
    state, data = "UNKNOWN", None
    for i in range(attempts):
        if i:
            sleep(PROBE_BACKOFF_SECONDS)
        rc, out = probe_once()
        state, data = interpret_probe(rc, out)
        history.append({"attempt": i + 1, "rc": rc, "state": state})
        if state in {"HEALTHY", "MAINTENANCE"}:
            break
    canonical = json.dumps(data, sort_keys=True) if data is not None else ""
    return {
        "state": state,
        "attempts": history,
        "probe": data,
        "probe_sha256": hashlib.sha256(canonical.encode()).hexdigest()
        if data is not None
        else None,
    }


def last_run_time(
    workflow: str, status: str, run: Runner, branch: str | None = None
) -> tuple[datetime | None, str | None]:
    args = ["run", "list", "--workflow", workflow, "--status", status]
    if branch:
        args += ["--branch", branch]
    out = run(args + ["--limit", "1", "--json", "createdAt,url"])
    rows = json.loads(out or "[]")
    if not rows:
        return None, None
    row = _d(rows[0]) if isinstance(rows, list) else {}
    return _parse_time(row.get("createdAt")), row.get("url")


def freshness(
    workflow: str, max_age_hours: float, run: Runner, now: datetime
) -> dict[str, Any]:
    """FRESH / STALE / UNKNOWN for the last successful run of ``workflow`` on main.

    createdAt (not updatedAt) is used so a re-run of an old run never looks fresh;
    only runs on ``DEFAULT_BRANCH`` count.
    """
    result: dict[str, Any] = {
        "workflow": workflow,
        "max_age_hours": max_age_hours,
        "last_success_at": None,
        "age_hours": None,
        "run_url": None,
    }
    try:
        at, url = last_run_time(workflow, "success", run, DEFAULT_BRANCH)
    except Exception as exc:  # gh missing, API error, rate limit, bad JSON
        result.update(state="UNKNOWN", error=type(exc).__name__)
        return result
    if at is None:
        result.update(state="UNKNOWN", error="no_successful_run")
        return result
    age = (now - at).total_seconds() / 3600.0
    result.update(
        last_success_at=at.isoformat(),
        age_hours=round(age, 2),
        run_url=url,
        state="FRESH" if 0 <= age <= max_age_hours else "STALE",
    )
    return result


def monitor_gap(run: Runner, now: datetime) -> dict[str, Any]:
    """Age of the previous completed monitor run (dead-man hint, informational)."""
    try:
        at, url = last_run_time(MONITOR_WORKFLOW, "completed", run)
    except Exception as exc:
        return {"state": "UNKNOWN", "error": type(exc).__name__}
    if at is None:
        return {"state": "FIRST_RUN"}
    gap = (now - at).total_seconds() / 60.0
    return {
        "state": "GAP" if gap > MONITOR_GAP_MINUTES else "OK",
        "previous_run_at": at.isoformat(),
        "previous_run_url": url,
        "gap_minutes": round(gap, 1),
        "threshold_minutes": MONITOR_GAP_MINUTES,
    }


def build_observation(
    *,
    run_url: str,
    drill: bool,
    probe_once: Callable[[], tuple[int | None, str]],
    run: Runner,
    now: datetime,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    obs: dict[str, Any] = {
        "schema": SCHEMA,
        "checked_at": now.isoformat(),
        "run_url": run_url,
        "drill": drill,
    }
    if drill:
        # Synthetic alert-delivery drill: no probe, forced UNKNOWN on its own issue.
        obs["drill_check"] = {"state": "UNKNOWN", "reason": "forced_by_drill_input"}
    else:
        obs["availability"] = observe_availability(probe_once, sleep)
    obs["backup"] = freshness("backup-scheduled.yml", BACKUP_MAX_AGE_HOURS, run, now)
    obs["restore_drill"] = freshness(
        "restore-drill-monthly.yml", RESTORE_DRILL_MAX_AGE_HOURS, run, now
    )
    obs["monitor_gap"] = monitor_gap(run, now)
    return obs


# -------------------------------------------------------------------------- alert


def valid_observation(obs: Any) -> dict[str, Any] | None:
    """The observation if it is a dict with our schema, else None (all UNKNOWN)."""
    return obs if isinstance(obs, dict) and obs.get("schema") == SCHEMA else None


def _state_of(part: Any) -> str:
    """A known state from one observation part; anything else is UNKNOWN."""
    state = _d(part).get("state")
    return state if isinstance(state, str) and state in KNOWN_STATES else "UNKNOWN"


def kind_states(obs: dict[str, Any] | None) -> dict[str, str]:
    """State per incident kind. A missing or malformed observation is UNKNOWN."""
    valid = valid_observation(obs)
    if valid is None:
        return {
            "availability": "UNKNOWN",
            "backup": "UNKNOWN",
            "restore_drill": "UNKNOWN",
        }
    out: dict[str, str] = {}
    if valid.get("drill"):
        out["drill"] = "UNKNOWN"
    else:
        out["availability"] = _state_of(valid.get("availability"))
    for k in ("backup", "restore_drill"):
        out[k] = _state_of(valid.get(k))
    return out


def is_healthy(state: str) -> bool:
    return state in {"HEALTHY", "FRESH"}


def is_alertable(state: str) -> bool:
    return state not in {"HEALTHY", "FRESH", "MAINTENANCE"}


def classify_availability(obs: dict[str, Any] | None, failures: int) -> str:
    """Human-readable incident classification from the probe output (M2)."""
    avail = _d(_d(obs).get("availability"))
    state = _state_of(avail)
    probe = _d(avail.get("probe"))
    live, ready = _d(probe.get("live")), _d(probe.get("ready"))
    # Every value below comes from the production health response: neutralised.
    lh, rh = neutralize(live.get("http_status")), neutralize(ready.get("http_status"))
    phase = "DOWN" if failures >= 2 else "FIRST_FAILURE"
    if state == "UNAVAILABLE":
        if live.get("http_status") is None and ready.get("http_status") is None:
            detail = f"no HTTP answer (live {neutralize(live.get('error'))}, ready {neutralize(ready.get('error'))})"
        else:
            detail = f"edge 5xx or no answer (live {lh}, ready {rh})"
    elif state == "DEGRADED":
        detail = f"process live, readiness failing (ready HTTP {rh}, status '{neutralize(ready.get('status_field'))}')"
    elif state == "NOT_VERIFIED":
        detail = f"unexpected answer (live HTTP {lh}, ready HTTP {rh})"
    else:
        detail = "monitor could not obtain a valid probe result; treated as down (fail-closed)"
    return f"{phase}: {state}: {detail}"


@dataclass
class IssueState:
    number: int
    labels: set[str]
    state: dict[str, Any] = field(default_factory=dict)


@dataclass
class Decision:
    action: str  # NOOP | CREATE | UPDATE | CLOSE
    state: dict[str, Any]
    comment: str | None = None
    escalate: bool = False


def _count(raw: Any) -> int:
    """Non-negative int from untrusted issue-body state; anything else is 0."""
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        return 0
    return raw


def decide(
    kind: Kind, cur: str, issue: IssueState | None, *, gap_note: str | None = None
) -> Decision:
    """Pure incident state machine for one kind (dedup, escalation, recovery)."""
    alertable, healthy = is_alertable(cur), is_healthy(cur)
    if issue is None:
        if not alertable:
            return Decision("NOOP", {})
        return Decision(
            "CREATE",
            {
                "failures": 1,
                "healthy": 0,
                "escalated": False,
                "last_state": cur,
                "runs": 1,
            },
        )
    prev = dict(issue.state)
    # Counters come from an editable issue body: coerce and validate, never trust.
    failures = _count(prev.get("failures"))
    healthy_runs = _count(prev.get("healthy"))
    runs = _count(prev.get("runs")) + 1
    escalated = prev.get("escalated") is True or LABEL_ESCALATED in issue.labels
    changed = prev.get("last_state") != cur
    acked = LABEL_ACK in issue.labels

    def state(**kw: Any) -> dict[str, Any]:
        st: dict[str, Any] = {
            "failures": failures,
            "healthy": healthy_runs,
            "escalated": escalated,
            "last_state": cur,
            "runs": runs,
        }
        st.update(kw)
        return st

    if alertable:
        failures += 1  # consecutive: reset to 0 by any healthy run
        healthy_runs = 0
        escalate = not acked and not escalated and failures >= ESCALATE_AFTER
        if escalate:
            escalated = True
        speak = (not acked) or changed or runs % HEARTBEAT_EVERY == 0
        note = f"still failing: `{cur}` (consecutive failing runs: {failures})"
        if gap_note:
            note += f"; {gap_note}"
        return Decision("UPDATE", state(), note if speak else None, escalate)
    if healthy:
        healthy_runs += 1
        failures = 0
        if kind.recover_after is not None and healthy_runs >= kind.recover_after:
            return Decision(
                "CLOSE",
                state(),
                f"recovered: `{cur}` for {healthy_runs} consecutive run(s); closing",
            )
        return Decision(
            "UPDATE",
            state(),
            f"recovering: `{cur}` ({healthy_runs}/{kind.recover_after or '-'} healthy runs)",
        )
    # MAINTENANCE: neither failure nor recovery; both streaks are left as they were
    # except the healthy streak, because maintenance is never healthy.
    healthy_runs = 0
    return Decision(
        "UPDATE",
        state(),
        f"declared maintenance: `{cur}` (not healthy)" if changed else None,
    )


def _evidence_lines(obs: dict[str, Any] | None, kind: Kind) -> list[str]:
    obs = _d(obs)
    run_url = obs.get("run_url") or os.environ.get("RUN_URL", "unknown")
    shown = (
        run_url
        if isinstance(run_url, str) and RUN_URL_RE.match(run_url)
        else neutralize(run_url, 200)
    )
    lines = [f"- Run: {shown}"]
    lines.append(
        "- Evidence artifact: `prod-availability-observation-<run_id>-<attempt>` "
        "(observation.json, retained 30 days)"
    )
    if kind.key == "availability":
        avail = _d(obs.get("availability"))
        lines.append(
            f"- Probe JSON sha256: `{neutralize(avail.get('probe_sha256'), 64)}`"
        )
        probe = avail.get("probe")
        if probe is not None:
            lines.append("```json\n" + safe_json(probe) + "\n```")
    elif kind.key in ("backup", "restore_drill"):
        lines.append("```json\n" + safe_json(obs.get(kind.key)) + "\n```")
    return lines


def render_body(
    kind: Kind,
    cur: str,
    st: dict[str, Any],
    obs: dict[str, Any] | None,
    first_seen: str,
) -> str:
    cls = (
        classify_availability(obs, st["failures"])
        if kind.key == "availability"
        else cur
    )
    # The trusted state marker is the FIRST line, before any untrusted text, and
    # read_issue only accepts a marker on that line.
    marker = safe_json({**st, "first_seen": first_seen}, limit=512)
    lines = [
        f"{MARKER_PREFIX}{marker} -->",
        f"Opened by `prod-availability-monitor` ({kind.severity}). One issue per incident kind; "
        "the monitor comments while the condition persists and closes it after recovery.",
        "",
        f"- First detected: {first_seen}",
        f"- Current classification: **{cls}**",
        f"- Consecutive failing runs: {st['failures']}; consecutive healthy runs: {st['healthy']}",
        f"- Acknowledge: add the `{LABEL_ACK}` label (stops repeat mentions; probing continues). "
        f"Escalation after {ESCALATE_AFTER} unacknowledged failing runs adds `{LABEL_ESCALATED}`.",
        "- UNKNOWN is never healthy: a missing or unparsable result is treated as down.",
        "",
        "Runbooks: " + "; ".join(f"`{r}`" for r in RUNBOOKS),
        "",
        "Evidence (latest run):",
        *_evidence_lines(obs, kind),
    ]
    return "\n".join(lines)


def read_issue(kind: Kind, run: Runner) -> IssueState | None:
    out = run(
        [
            "issue",
            "list",
            "--state",
            "open",
            "--label",
            kind.label,
            "--limit",
            "20",
            "--json",
            "number,labels,body",
        ]
    )
    rows = sorted(json.loads(out or "[]"), key=lambda r: r["number"])
    if not rows:
        return None
    row = rows[0]  # oldest open issue is canonical; duplicates are left untouched
    return IssueState(
        number=int(row["number"]),
        labels={lab.get("name", "") for lab in row.get("labels") or []},
        state=parse_marker(row.get("body") or ""),
    )


def parse_marker(body: str) -> dict[str, Any]:
    """State from the trusted marker on the first body line only; else empty.

    A marker anywhere else (e.g. reflected from the health response) is ignored.
    Unknown keys, a non-state ``last_state`` or a non-timestamp ``first_seen``
    reject the whole marker; counters are coerced later by ``decide``.
    """
    # Web-UI edits may save CRLF line endings; normalise before the anchored match.
    text = body.replace("\r\n", "\n") if isinstance(body, str) else ""
    m = MARKER_RE.match(text)
    if not m:
        return {}
    try:
        st = json.loads(m.group(1))
    except ValueError:
        return {}
    if not isinstance(st, dict) or not set(st) <= STATE_KEYS:
        return {}
    if "last_state" in st and st["last_state"] not in KNOWN_STATES:
        return {}
    if "first_seen" in st and _parse_time(st["first_seen"]) is None:
        return {}
    return st


def ensure_labels(names: list[str], run: Runner) -> None:
    for name in names:
        color, desc = LABEL_COLORS.get(name, ("c5def5", "prod-availability-monitor"))
        run(
            [
                "label",
                "create",
                name,
                "--color",
                color,
                "--description",
                desc,
                "--force",
            ]
        )


def escalation_login(raw: str | None) -> str | None:
    raw = (raw or "").strip()
    return raw if LOGIN_RE.match(raw) else None


def apply(
    kind: Kind,
    cur: str,
    obs: dict[str, Any] | None,
    run: Runner,
    login: str | None,
    now: datetime,
    gap_note: str | None,
) -> dict[str, Any]:
    issue = read_issue(kind, run)
    d = decide(kind, cur, issue, gap_note=gap_note)
    result: dict[str, Any] = {
        "kind": kind.key,
        "state": cur,
        "action": d.action,
        "issue": issue.number if issue else None,
        "acknowledged": bool(issue and LABEL_ACK in issue.labels),
    }
    if d.action == "NOOP":
        return result
    first_seen = str(
        (issue.state if issue else {}).get("first_seen") or now.isoformat()
    )
    body = render_body(kind, cur, d.state, obs, first_seen)
    if d.action == "CREATE":
        labels = [LABEL_INCIDENT, kind.severity, kind.label] + (
            ["drill"] if kind.key == "drill" else []
        )
        ensure_labels(labels, run)
        args = ["issue", "create", "--title", kind.title, "--body", body]
        for lab in labels:
            args += ["--label", lab]
        url = run(args).strip()
        result["issue"] = url.rsplit("/", 1)[-1] if url else None
        if login and result["issue"]:
            try:
                run(["issue", "edit", str(result["issue"]), "--add-assignee", login])
            except Exception:
                print("::warning::could not assign incident to configured login")
        return result
    num = str(issue.number)  # type: ignore[union-attr]
    run(["issue", "edit", num, "--body", body])
    comment = d.comment
    if d.escalate:
        ensure_labels([LABEL_ESCALATED], run)
        run(["issue", "edit", num, "--add-label", LABEL_ESCALATED])
        mention = f"@{login} " if login else ""
        comment = (
            f"{mention}ESCALATION: unacknowledged after {d.state['failures']} failing runs. "
            f"Add the `{LABEL_ACK}` label to acknowledge.\n\n{comment or ''}"
        )
        result["escalated"] = True
    if comment:
        run(
            [
                "issue",
                "comment",
                num,
                "--body",
                comment + "\n\n" + "\n".join(_evidence_lines(obs, kind)[:2]),
            ]
        )
    if d.action == "CLOSE":
        run(["issue", "close", num, "--reason", "completed"])
    return result


def run_alert(
    obs: dict[str, Any] | None, run: Runner, login: str | None, now: datetime
) -> tuple[int, list[dict[str, Any]]]:
    obs = valid_observation(obs)  # malformed: None, every kind UNKNOWN
    states = kind_states(obs)
    gap = _d(_d(obs).get("monitor_gap"))
    gap_note = (
        f"monitor gap: previous run {neutralize(gap.get('gap_minutes'), 16)} min ago (scheduler delay or skip)"
        if gap.get("state") == "GAP"
        else None
    )
    results: list[dict[str, Any]] = []
    for key, cur in states.items():
        try:
            results.append(
                apply(
                    KINDS[key],
                    cur,
                    obs,
                    run,
                    login,
                    now,
                    gap_note if key == "availability" else None,
                )
            )
        except Exception as exc:  # gh/API failure: record, continue, fail closed
            print(
                f"::error::{key}: could not read or write the incident issue "
                f"({type(exc).__name__}); observed state {cur}"
            )
            results.append(
                {
                    "kind": key,
                    "state": cur,
                    "action": "ERROR",
                    "issue": None,
                    "acknowledged": False,
                    "error": type(exc).__name__,
                }
            )
    # Run fails (red, second notification channel) while any alertable incident is
    # not acknowledged, or when any issue operation failed (alert delivery is then
    # unverified, whatever the observed state). Acknowledged incidents stay open but
    # do not redden the run.
    failed = [
        r
        for r in results
        if r["action"] == "ERROR"
        or (is_alertable(r["state"]) and not r["acknowledged"])
    ]
    return (1 if failed else 0), results


# --------------------------------------------------------------------------- main


def _summary(text: str) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(text + "\n")


def cmd_observe(args: argparse.Namespace) -> int:
    env = {
        k: v
        for k, v in os.environ.items()
        if k in {"PATH", "HOME", "LANG", "FG_PROD_API_URL", "FG_PROD_MAINTENANCE_UNTIL"}
    }
    obs = build_observation(
        run_url=args.run_url,
        drill=args.drill,
        probe_once=lambda: run_probe_once(env),
        run=gh,
        now=_now(),
    )
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(obs, sort_keys=True, indent=2)
    out.write_text(text + "\n", encoding="utf-8")
    encoded = base64.b64encode(json.dumps(obs, sort_keys=True).encode()).decode()
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as fh:
            fh.write(f"observation_b64={encoded}\n")
    states = kind_states(obs)
    _summary("## prod-availability-monitor: observation\n")
    _summary("| kind | state |\n|---|---|")
    for k, v in states.items():
        _summary(f"| {k} | {v} |")
    _summary(f"\nmonitor gap: `{obs['monitor_gap'].get('state')}`")
    print(json.dumps(states, sort_keys=True))
    return 0


def cmd_alert(args: argparse.Namespace) -> int:
    raw = os.environ.get(args.observation_env, "")
    try:
        obs = json.loads(base64.b64decode(raw, validate=True)) if raw else None
    except ValueError:
        obs = None
    if obs is None:
        print(
            "::error::observation missing or unreadable; treating every kind as UNKNOWN"
        )
    login = escalation_login(os.environ.get("ESCALATION_LOGIN"))
    code, results = run_alert(obs, gh, login, _now())
    _summary("## prod-availability-monitor: incidents\n")
    _summary("| kind | state | action | issue | acknowledged |\n|---|---|---|---|---|")
    for r in results:
        _summary(
            f"| {r['kind']} | {r['state']} | {r['action']} | {r['issue']} | {r['acknowledged']} |"
        )
        if is_alertable(r["state"]):
            level = "warning" if r["acknowledged"] else "error"
            print(f"::{level}::{r['kind']} is {r['state']} (issue {r['issue']})")
    print(json.dumps(results, sort_keys=True))
    return code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    o = sub.add_parser("observe")
    o.add_argument("--out", required=True)
    o.add_argument("--run-url", default=os.environ.get("RUN_URL", ""))
    o.add_argument("--drill", action="store_true")
    a = sub.add_parser("alert")
    a.add_argument("--observation-env", default="OBSERVATION_B64")
    args = parser.parse_args(argv)
    return cmd_observe(args) if args.cmd == "observe" else cmd_alert(args)


if __name__ == "__main__":
    sys.exit(main())
