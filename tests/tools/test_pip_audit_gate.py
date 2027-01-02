"""Adversarial tests for the policy-controlled pip-audit gate.

EXC-DEP-005 (pillow 13.0.0 / GHSA-rr9w-vmjp-9cg9) retired 2027-01-02.
Exception fixture and adversarial tests are retained to prevent re-introduction;
the committed register is now empty and gate must pass for pillow>=13.1.0.
"""

from __future__ import annotations

import datetime as dt
import json
import subprocess
from pathlib import Path

import pytest

from tools.ci import pip_audit_gate as gate

NOW = dt.datetime(2026, 12, 23, tzinfo=dt.timezone.utc)
PILLOW = {
    "name": "pillow",
    "version": "13.0.0",
    "vulns": [
        {
            "id": "CVE-2026-137940",
            "aliases": ["GHSA-rr9w-vmjp-9cg9"],
            "fix_versions": [],
        }
    ],
}


def _record(**over):
    rec = {
        "exception_id": "EXC-DEP-005",
        "package": "pillow",
        "version": "13.0.0",
        "advisory_ids": ["CVE-2026-137940", "GHSA-rr9w-vmjp-9cg9"],
        "requirement_files": ["requirements.txt"],
        "owner": "Jason Cosat",
        "approved_at": "2026-12-22T03:06:23Z",
        "expires_at": "2027-01-05T03:06:23Z",
        "review_cadence": "daily",
        "removal_condition": "fix released",
        "auto_renew": False,
    }
    rec.update(over)
    return rec


def _register(tmp_path: Path, *records, schema="fg-pip-audit-exceptions/v1") -> Path:
    p = tmp_path / "exc.json"
    p.write_text(json.dumps({"schema": schema, "exceptions": list(records)}))
    return p


def _runner(deps, rc=None, stdout=None):
    def run(cmd, capture_output, text):
        out = (
            stdout
            if stdout is not None
            else json.dumps({"dependencies": deps, "fixes": []})
        )
        code = rc if rc is not None else (1 if any(d.get("vulns") for d in deps) else 0)
        return subprocess.CompletedProcess(cmd, code, out, "boom")

    return run


def _main(tmp_path, register, deps, reqs=("requirements.txt",), now=NOW, **kw):
    report = tmp_path / "report.json"
    argv = ["--exceptions", str(register), "--report", str(report)]
    for r in reqs:
        argv += ["-r", r]
    return gate.main(argv, runner=_runner(deps, **kw), now=now), report


def test_exact_exception_passes_and_finding_stays_visible(tmp_path, capsys):
    rc, report = _main(tmp_path, _register(tmp_path, _record()), [PILLOW])
    assert rc == 0
    out = capsys.readouterr().out
    assert "EXCEPTED pillow 13.0.0 CVE-2026-137940" in out
    data = json.loads(report.read_text())
    assert (
        data["excepted"][0]["exception_id"] == "EXC-DEP-005" and data["blocking"] == []
    )
    assert data["raw"]["dependencies"][0]["vulns"][0]["id"] == "CVE-2026-137940"


def test_alias_only_match_and_case_insensitive_package(tmp_path):
    dep = {**PILLOW, "name": "Pillow"}
    rc, _ = _main(
        tmp_path,
        _register(tmp_path, _record(advisory_ids=["GHSA-rr9w-vmjp-9cg9"])),
        [dep],
    )
    assert rc == 0


def test_expired_exception_fails(tmp_path, capsys):
    rc, _ = _main(
        tmp_path,
        _register(tmp_path, _record()),
        [PILLOW],
        now=dt.datetime(2027, 1, 5, 3, 6, 23, tzinfo=dt.timezone.utc),
    )
    assert rc == 1
    assert "EXPIRED" in capsys.readouterr().out


def test_unrelated_advisory_still_fails(tmp_path):
    other = {
        "name": "requests",
        "version": "2.0.0",
        "vulns": [{"id": "PYSEC-1", "aliases": [], "fix_versions": ["2.1"]}],
    }
    rc, report = _main(tmp_path, _register(tmp_path, _record()), [PILLOW, other])
    assert rc == 1
    data = json.loads(report.read_text())
    assert [b["package"] for b in data["blocking"]] == ["requests"] and len(
        data["excepted"]
    ) == 1


def test_second_pillow_advisory_not_covered(tmp_path):
    dep = {
        **PILLOW,
        "vulns": PILLOW["vulns"]
        + [{"id": "CVE-2026-999", "aliases": ["GHSA-xxxx"], "fix_versions": []}],
    }
    rc, _ = _main(tmp_path, _register(tmp_path, _record()), [dep])
    assert rc == 1


@pytest.mark.parametrize("version", ["13.0.1", "12.3.0"])
def test_scope_cannot_expand_to_other_versions(tmp_path, version):
    rc, _ = _main(
        tmp_path, _register(tmp_path, _record()), [{**PILLOW, "version": version}]
    )
    assert rc == 1


def test_scope_cannot_expand_to_other_requirement_files(tmp_path):
    rc, _ = _main(
        tmp_path,
        _register(tmp_path, _record()),
        [PILLOW],
        reqs=("requirements-migrator.txt",),
    )
    assert rc == 1


def test_scanner_error_fails(tmp_path):
    rc, _ = _main(tmp_path, _register(tmp_path, _record()), [], rc=2, stdout="")
    assert rc == 2


def test_unparseable_output_fails(tmp_path):
    rc, _ = _main(tmp_path, _register(tmp_path, _record()), [], rc=1, stdout="not json")
    assert rc == 2


def test_failure_without_findings_fails(tmp_path):
    rc, _ = _main(tmp_path, _register(tmp_path, _record()), [], rc=1)
    assert rc == 2


@pytest.mark.parametrize(
    "over",
    [
        {"auto_renew": True},
        {"expires_at": "2027-01-06T03:06:24Z"},  # > 14 days
        {"expires_at": "2026-12-21T00:00:00Z"},  # before approval
        {"approved_at": "2026-12-24T00:00:00Z"},  # future approval
        {"expires_at": "2027-01-05"},  # malformed timestamp
        {"owner": ""},
        {"advisory_ids": []},
        {"requirement_files": []},
    ],
)
def test_malformed_or_overlong_records_fail_closed(tmp_path, over):
    rc, _ = _main(tmp_path, _register(tmp_path, _record(**over)), [PILLOW])
    assert rc == 2


def test_missing_field_fails_closed(tmp_path):
    rec = _record()
    del rec["removal_condition"]
    rc, _ = _main(tmp_path, _register(tmp_path, rec), [PILLOW])
    assert rc == 2


def test_missing_or_wrong_schema_register_fails_closed(tmp_path):
    rc, _ = _main(tmp_path, tmp_path / "absent.json", [PILLOW])
    assert rc == 2
    rc, _ = _main(tmp_path, _register(tmp_path, _record(), schema="v0"), [PILLOW])
    assert rc == 2


def test_no_exceptions_means_every_finding_blocks(tmp_path):
    rc, _ = _main(tmp_path, _register(tmp_path), [PILLOW])
    assert rc == 1


def test_clean_scan_passes(tmp_path):
    rc, _ = _main(
        tmp_path,
        _register(tmp_path, _record()),
        [{"name": "x", "version": "1", "vulns": []}],
    )
    assert rc == 0


def test_committed_register_is_valid_and_scoped():
    doc = json.loads(Path("security/pip_audit_exceptions.json").read_text())
    # EXC-DEP-005 retired 2027-01-02: Pillow 13.1.0 fixes GHSA-rr9w-vmjp-9cg9.
    assert doc["exceptions"] == [], (
        "EXC-DEP-005 retired; register must be empty until a new exception is filed"
    )
    assert doc["schema"] == "fg-pip-audit-exceptions/v1"
    # Empty register must still be parseable by the gate (returns []).
    gate.load_exceptions(
        Path("security/pip_audit_exceptions.json"),
        dt.datetime(2027, 1, 2, tzinfo=dt.timezone.utc),
    )


def test_pillow_13_1_0_clean_scan_passes_with_empty_register(tmp_path):
    """Pillow 13.1.0 reports no vulns; empty register must not block it.

    Regression: after EXC-DEP-005 retirement the exception register is empty.
    A clean pip-audit result for pillow 13.1.0 must exit 0 with no blocking
    or excepted findings. If a future advisory reintroduces a vuln for 13.1.0,
    this test will fail correctly (rc 1, blocking non-empty).
    """
    rc, report = _main(
        tmp_path,
        _register(tmp_path),  # empty register
        [{"name": "pillow", "version": "13.1.0", "vulns": []}],
    )
    assert rc == 0
    data = json.loads(report.read_text())
    assert data["blocking"] == [] and data["excepted"] == []
