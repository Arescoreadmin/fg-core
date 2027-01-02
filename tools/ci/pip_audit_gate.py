#!/usr/bin/env python3
"""Policy-controlled pip-audit gate (fail-closed).

Runs pip-audit for the given requirement files and fails on every finding
unless an exception in security/pip_audit_exceptions.json matches it
EXACTLY: package (case-insensitive), resolved version, advisory id or
alias, one of the scanned requirement files, and an unexpired window.
Expired, malformed, auto-renewing, over-long (>14 days) or unused-but-
mismatched records never suppress anything. Every finding, excepted or
not, is printed and written to the JSON report so it stays visible.

Usage: pip_audit_gate.py [--exceptions PATH] [--report PATH] -r FILE [-r FILE ...]
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import subprocess
import sys
import tempfile
from pathlib import Path

MAX_VALIDITY = dt.timedelta(days=14)
CONSTRAINTS = Path(__file__).resolve().parents[2] / "constraints.txt"
REQUIRED = (
    "exception_id",
    "package",
    "version",
    "advisory_ids",
    "requirement_files",
    "owner",
    "approved_at",
    "expires_at",
    "review_cadence",
    "removal_condition",
    "auto_renew",
)


class GateError(Exception):
    pass


def _ts(value: str) -> dt.datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise GateError(f"timestamp must be UTC ISO-8601 with Z: {value!r}")
    return dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=dt.timezone.utc
    )


def load_exceptions(path: Path, now: dt.datetime) -> list[dict]:
    """Return only valid, currently effective exceptions; raise on malformed files."""
    try:
        doc = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise GateError(f"exception register unreadable: {exc}") from exc
    if doc.get("schema") != "fg-pip-audit-exceptions/v1" or not isinstance(
        doc.get("exceptions"), list
    ):
        raise GateError("exception register schema mismatch")
    effective = []
    for rec in doc["exceptions"]:
        missing = [k for k in REQUIRED if k not in rec]
        if missing:
            raise GateError(
                f"exception {rec.get('exception_id')!r} missing fields {missing}"
            )
        if rec["auto_renew"] is not False:
            raise GateError(f"exception {rec['exception_id']} must not auto-renew")
        if not rec["advisory_ids"] or not rec["requirement_files"] or not rec["owner"]:
            raise GateError(f"exception {rec['exception_id']} has empty scope or owner")
        approved, expires = _ts(rec["approved_at"]), _ts(rec["expires_at"])
        if expires <= approved or expires - approved > MAX_VALIDITY:
            raise GateError(
                f"exception {rec['exception_id']} validity window invalid (max 14 days)"
            )
        if now >= expires:
            print(
                f"pip-audit-gate: exception {rec['exception_id']} EXPIRED at {rec['expires_at']}; not applied"
            )
            continue
        if now < approved:
            raise GateError(
                f"exception {rec['exception_id']} approved_at is in the future"
            )
        effective.append(rec)
    return effective


def run_pip_audit(req_files: list[str], runner=subprocess.run) -> dict:
    # -r audits an independently resolved environment, not the installed venv.
    # pip-audit forwards requirements-file constraint directives to pip; it has
    # no -c CLI flag. Keep original req_files for exception scope/report identity.
    try:
        CONSTRAINTS.read_text()
        with tempfile.TemporaryDirectory(prefix="fg-pip-audit-") as directory:
            requirements = Path(directory) / "requirements.txt"
            paths = [CONSTRAINTS, *(Path(r).resolve() for r in req_files)]
            if any("\n" in str(p) or "\r" in str(p) for p in paths):
                raise GateError("requirements paths must not contain newlines")
            requirements.write_text(
                f'-c "{CONSTRAINTS}"\n' + "".join(f'-r "{p}"\n' for p in paths[1:])
            )
            cmd = [
                sys.executable,
                "-m",
                "pip_audit",
                "-f",
                "json",
                "-r",
                str(requirements),
            ]
            proc = runner(cmd, capture_output=True, text=True)
    except OSError as exc:
        raise GateError(f"audit requirements unavailable: {exc}") from exc
    # pip-audit exits 1 when vulnerabilities are found; any other non-zero is a scanner error.
    if proc.returncode not in (0, 1):
        raise GateError(
            f"pip-audit scanner error rc={proc.returncode}: {proc.stderr.strip()[-500:]}"
        )
    try:
        data = json.loads(proc.stdout)
        deps = data["dependencies"]
    except (ValueError, KeyError, TypeError) as exc:
        raise GateError(f"pip-audit output unparseable: {exc}") from exc
    found = any(d.get("vulns") for d in deps)
    if proc.returncode == 1 and not found:
        raise GateError("pip-audit reported failure without parseable findings")
    return data


def evaluate(
    data: dict, exceptions: list[dict], req_files: list[str]
) -> tuple[list[dict], list[dict]]:
    blocking, excepted = [], []
    for dep in data["dependencies"]:
        for v in dep.get("vulns") or []:
            ids = {v.get("id"), *(v.get("aliases") or [])} - {None}
            match = next(
                (
                    e
                    for e in exceptions
                    if e["package"].lower() == str(dep.get("name", "")).lower()
                    and e["version"] == dep.get("version")
                    and ids & set(e["advisory_ids"])
                    and set(e["requirement_files"]) & set(req_files)
                ),
                None,
            )
            row = {
                "package": dep.get("name"),
                "version": dep.get("version"),
                "id": v.get("id"),
                "aliases": v.get("aliases") or [],
                "fix_versions": v.get("fix_versions") or [],
            }
            if match:
                excepted.append(
                    {
                        **row,
                        "exception_id": match["exception_id"],
                        "expires_at": match["expires_at"],
                    }
                )
            else:
                blocking.append(row)
    return blocking, excepted


def main(
    argv: list[str] | None = None, runner=subprocess.run, now: dt.datetime | None = None
) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("-r", dest="reqs", action="append", required=True)
    ap.add_argument("--exceptions", default="security/pip_audit_exceptions.json")
    ap.add_argument("--report", default=None)
    a = ap.parse_args(argv)
    now = now or dt.datetime.now(dt.timezone.utc)
    try:
        exceptions = load_exceptions(Path(a.exceptions), now)
        data = run_pip_audit(a.reqs, runner)
        blocking, excepted = evaluate(data, exceptions, a.reqs)
    except GateError as exc:
        print(f"pip-audit-gate: FAIL (fail-closed): {exc}")
        return 2
    for row in excepted:
        print(
            f"pip-audit-gate: EXCEPTED {row['package']} {row['version']} {row['id']} {row['aliases']} "
            f"under {row['exception_id']} (expires {row['expires_at']})"
        )
    for row in blocking:
        print(
            f"pip-audit-gate: BLOCKING {row['package']} {row['version']} {row['id']} {row['aliases']} fix={row['fix_versions']}"
        )
    if a.report:
        Path(a.report).parent.mkdir(parents=True, exist_ok=True)
        Path(a.report).write_text(
            json.dumps(
                {
                    "requirement_files": a.reqs,
                    "blocking": blocking,
                    "excepted": excepted,
                    "raw": data,
                },
                indent=2,
            )
            + "\n"
        )
    if blocking:
        print(f"pip-audit-gate: FAIL — {len(blocking)} blocking finding(s)")
        return 1
    print(
        f"pip-audit-gate: PASS — 0 blocking, {len(excepted)} excepted (still reported)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
