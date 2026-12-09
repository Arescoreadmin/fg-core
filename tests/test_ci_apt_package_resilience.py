"""FG-CI-RUNNER-APT-RESILIENCE-001: synthetic tests for tools/ci/ensure_apt_packages.sh.

apt-get, apt-cache and dpkg are replaced by stubs that model a runner: the
package index only offers universe packages when an enabled official archive
entry with the universe component exists. No real apt configuration is read
or written.
"""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.security

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "tools" / "ci" / "ensure_apt_packages.sh"
PACKAGES = ["sqlite3", "curl", "zip", "minisign", "ripgrep"]
UNIVERSE = {"minisign", "ripgrep"}
PREINSTALLED = {"sqlite3", "curl", "zip"}

AZURE_UBUNTU_SOURCES = """Types: deb
URIs: http://azure.archive.ubuntu.com/ubuntu/
Suites: {c} {c}-updates {c}-backports
Components: main universe restricted multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: http://azure.archive.ubuntu.com/ubuntu/
Suites: {c}-security
Components: main universe restricted multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
"""
MICROSOFT_LIST = "deb [arch=amd64,arm64,armhf] https://packages.microsoft.com/ubuntu/26.04/prod resolute main\n"

# The stub decides what the index offers from the source files present at
# `apt-get update` time, mimicking apt: universe packages need an enabled
# official entry for the release with the universe component.
APT_GET_STUB = r"""#!/usr/bin/env python3
import os, sys, re, pathlib
state = pathlib.Path(os.environ["STUB_STATE"])
log = state / "calls.log"
with log.open("a") as fh:
    fh.write("apt-get " + " ".join(sys.argv[1:]) + "\n")
if sys.argv[1] == "update":
    if (state / "update_fail").exists():
        sys.stderr.write((state / "update_fail").read_text())
        sys.exit(100)
    avail = set(os.environ["STUB_PREINSTALLED"].split())
    codename = os.environ["STUB_CODENAME"]
    official = ("archive.ubuntu.com/ubuntu", "ports.ubuntu.com/ubuntu-ports")
    if not (state / "universe_withdrawn").exists():
        for f in pathlib.Path(os.environ["FG_APT_SOURCES_DIR"]).iterdir():
            for stanza in f.read_text().split("\n\n"):
                if re.search(r"(?im)^Enabled:\s*no", stanza):
                    continue
                if (any(o in stanza for o in official)
                        and re.search(rf"(?m)^Suites:.*\b{codename}\b", stanza)
                        and re.search(r"(?m)^Components:.*\buniverse\b", stanza)):
                    avail |= set(os.environ["STUB_UNIVERSE"].split())
    (state / "available").write_text("\n".join(sorted(avail)))
    sys.exit(0)
if sys.argv[1] == "install":
    avail = set((state / "available").read_text().split()) if (state / "available").exists() else set()
    pkgs = [a for a in sys.argv[2:] if not a.startswith("-")]
    bad = [p for p in pkgs if p not in avail]
    if bad:
        print("E: Unable to locate package " + bad[0], file=sys.stderr)
        sys.exit(100)
    (state / "installed").write_text(" ".join(pkgs))
    sys.exit(0)
sys.exit(2)
"""
APT_CACHE_STUB = r"""#!/usr/bin/env python3
import os, sys, pathlib
state = pathlib.Path(os.environ["STUB_STATE"])
avail = set((state / "available").read_text().split()) if (state / "available").exists() else set()
pkg = sys.argv[2]
print(f"{pkg}:")
print("  Installed: (none)")
print("  Candidate: " + ("1.0-1" if pkg in avail else "(none)"))
"""
DPKG_STUB = '#!/bin/sh\necho "$STUB_ARCH"\n'


def _exe(path: Path, body: str) -> Path:
    path.write_text(body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


class Runner:
    def __init__(self, tmp: Path, *, os_id="ubuntu", codename="resolute", arch="amd64"):
        self.tmp = tmp
        self.state = tmp / "state"
        self.state.mkdir()
        self.sources = tmp / "sources.list.d"
        self.sources.mkdir()
        self.os_release = tmp / "os-release"
        self.os_release.write_text(
            f'ID={os_id}\nVERSION_CODENAME={codename}\nPRETTY_NAME="test"\n'
        )
        self.keyring = tmp / "ubuntu-archive-keyring.gpg"
        self.keyring.write_bytes(b"synthetic keyring")
        bin_dir = tmp / "bin"
        bin_dir.mkdir()
        self.env = {
            "PATH": os.environ["PATH"],
            "STUB_STATE": str(self.state),
            "STUB_CODENAME": codename,
            "STUB_ARCH": arch,
            "STUB_PREINSTALLED": " ".join(sorted(PREINSTALLED)),
            "STUB_UNIVERSE": " ".join(sorted(UNIVERSE)),
            "FG_APT_OS_RELEASE": str(self.os_release),
            "FG_APT_SOURCES_DIR": str(self.sources),
            "FG_APT_SOURCES_LIST": str(tmp / "sources.list"),
            "FG_APT_KEYRING": str(self.keyring),
            "FG_APT_GET": str(_exe(bin_dir / "apt-get", APT_GET_STUB)),
            "FG_APT_CACHE": str(_exe(bin_dir / "apt-cache", APT_CACHE_STUB)),
            "FG_APT_DPKG": str(_exe(bin_dir / "dpkg", DPKG_STUB)),
            "FG_APT_WRITE": "tee",
            "FG_APT_RETRY_DELAY": "0",
            "FG_APT_TIMEOUT": "10",
        }

    def run(self, packages=PACKAGES) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(SCRIPT), *packages],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    def calls(self) -> list[str]:
        log = self.state / "calls.log"
        return log.read_text().splitlines() if log.exists() else []

    def installed(self) -> str | None:
        f = self.state / "installed"
        return f.read_text() if f.exists() else None

    @property
    def fg_source(self) -> Path:
        return self.sources / "fg-ubuntu-archive.sources"

    def snapshot(self) -> dict[str, bytes]:
        return {p.name: p.read_bytes() for p in self.sources.iterdir()}


@pytest.fixture
def runner(tmp_path: Path) -> Runner:
    return Runner(tmp_path)


def test_healthy_sources_install_without_adding_a_source(runner: Runner) -> None:
    (runner.sources / "ubuntu.sources").write_text(
        AZURE_UBUNTU_SOURCES.format(c="resolute")
    )
    (runner.sources / "microsoft-prod.list").write_text(MICROSOFT_LIST)
    before = runner.snapshot()
    r = runner.run()
    assert r.returncode == 0, r.stderr
    assert runner.installed() == " ".join(PACKAGES)
    assert not runner.fg_source.exists()
    assert runner.snapshot() == before
    assert [c.split()[1] for c in runner.calls()] == ["update", "install"]


def _assert_fg_source(runner: Runner, codename: str, uri: str, security: str) -> None:
    text = runner.fg_source.read_text()
    assert f"URIs: {uri}\n" in text and f"URIs: {security}\n" in text
    assert f"Suites: {codename} {codename}-updates {codename}-backports\n" in text
    assert f"Suites: {codename}-security\n" in text
    assert text.count("Components: main universe\n") == 2
    assert text.count(f"Signed-By: {runner.keyring}\n") == 2
    lowered = text.lower()
    for forbidden in (
        "trusted",
        "allow-insecure",
        "allow-weak",
        "allow-downgrade",
        "check-valid-until",
    ):
        assert forbidden not in lowered


def test_missing_archive_adds_one_signed_official_source(runner: Runner) -> None:
    # The 20261207.23.1 symptom: only the Microsoft repository is configured.
    (runner.sources / "microsoft-prod.list").write_text(MICROSOFT_LIST)
    before = runner.snapshot()
    r = runner.run()
    assert r.returncode == 0, r.stderr
    assert runner.installed() == " ".join(PACKAGES)
    _assert_fg_source(
        runner,
        "resolute",
        "http://archive.ubuntu.com/ubuntu",
        "http://security.ubuntu.com/ubuntu",
    )
    after = runner.snapshot()
    after.pop("fg-ubuntu-archive.sources")
    assert after == before, "existing source files must not be edited"
    assert "apt source diagnostics" in r.stderr
    assert [c.split()[1] for c in runner.calls()] == ["update", "update", "install"]


def test_disabled_archive_is_not_treated_as_configured(runner: Runner) -> None:
    disabled = AZURE_UBUNTU_SOURCES.format(c="resolute").replace(
        "Types: deb\n", "Types: deb\nEnabled: no\n"
    )
    (runner.sources / "ubuntu.sources").write_text(disabled)
    r = runner.run()
    assert r.returncode == 0, r.stderr
    assert runner.fg_source.exists()
    assert (runner.sources / "ubuntu.sources").read_text() == disabled


def test_missing_universe_component_adds_source(runner: Runner) -> None:
    main_only = AZURE_UBUNTU_SOURCES.format(c="resolute").replace(
        "main universe restricted multiverse", "main restricted"
    )
    (runner.sources / "ubuntu.sources").write_text(main_only)
    r = runner.run()
    assert r.returncode == 0, r.stderr
    assert runner.fg_source.exists()


def test_one_line_format_official_entry_is_recognised(runner: Runner) -> None:
    (runner.sources / "ubuntu.list").write_text(
        "deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] "
        "http://archive.ubuntu.com/ubuntu resolute main universe\n"
    )
    (runner.state / "universe_withdrawn").write_text("")
    r = runner.run()
    assert r.returncode == 1
    assert "is configured and refreshed" in r.stderr
    assert not runner.fg_source.exists()


@pytest.mark.parametrize(
    ("os_id", "codename", "arch", "message"),
    [
        ("ubuntu", "jammy", "amd64", "unsupported Ubuntu release 'jammy'"),
        ("ubuntu", "", "amd64", "unsupported Ubuntu release ''"),
        ("debian", "bookworm", "amd64", "unsupported distribution 'debian'"),
        ("ubuntu", "resolute", "i386", "unsupported architecture 'i386'"),
        ("ubuntu", "resolute", "armhf", "unsupported architecture 'armhf'"),
    ],
)
def test_unsupported_platform_fails_closed_before_apt(
    tmp_path: Path, os_id: str, codename: str, arch: str, message: str
) -> None:
    runner = Runner(tmp_path, os_id=os_id, codename=codename, arch=arch)
    r = runner.run()
    assert r.returncode == 1
    assert message in r.stderr
    assert runner.calls() == []
    assert not runner.fg_source.exists()


def test_arm64_uses_ports_archive(tmp_path: Path) -> None:
    runner = Runner(tmp_path, codename="noble", arch="arm64")
    r = runner.run()
    assert r.returncode == 0, r.stderr
    _assert_fg_source(
        runner,
        "noble",
        "http://ports.ubuntu.com/ubuntu-ports",
        "http://ports.ubuntu.com/ubuntu-ports",
    )


def test_index_refresh_failure_is_bounded_and_fails_closed(runner: Runner) -> None:
    (runner.state / "update_fail").write_text(
        "E: Failed to fetch InRelease: connection timed out\n"
    )
    r = runner.run()
    assert r.returncode == 1
    assert "package index refresh failed" in r.stderr
    assert [c.split()[1] for c in runner.calls()] == ["update"] * 3
    assert runner.installed() is None
    assert not runner.fg_source.exists()


def test_invalid_repository_signature_fails_closed(runner: Runner) -> None:
    (runner.sources / "ubuntu.sources").write_text(
        AZURE_UBUNTU_SOURCES.format(c="resolute")
    )
    (runner.state / "update_fail").write_text(
        "E: The repository 'http://azure.archive.ubuntu.com/ubuntu resolute InRelease' is not signed.\n"
    )
    r = runner.run()
    assert r.returncode == 1
    assert "is not signed" in r.stderr
    assert runner.installed() is None
    assert not runner.fg_source.exists()


def test_unavailable_package_with_official_archive_configured_fails(
    runner: Runner,
) -> None:
    (runner.sources / "ubuntu.sources").write_text(
        AZURE_UBUNTU_SOURCES.format(c="resolute")
    )
    (runner.state / "universe_withdrawn").write_text("")
    r = runner.run()
    assert r.returncode == 1
    assert "minisign ripgrep has no candidate" in r.stderr
    assert not runner.fg_source.exists()
    assert runner.installed() is None


def test_repeated_execution_is_idempotent(runner: Runner) -> None:
    (runner.sources / "microsoft-prod.list").write_text(MICROSOFT_LIST)
    assert runner.run().returncode == 0
    first = runner.fg_source.read_bytes()
    mtime = runner.fg_source.stat().st_mtime_ns
    r = runner.run()
    assert r.returncode == 0, r.stderr
    assert runner.fg_source.read_bytes() == first
    assert runner.fg_source.stat().st_mtime_ns == mtime
    assert "adding" not in r.stderr


def test_existing_fg_source_is_never_rewritten(runner: Runner) -> None:
    runner.fg_source.write_text("# pre-existing\n")
    (runner.state / "universe_withdrawn").write_text("")
    r = runner.run()
    assert r.returncode == 1
    assert "refusing to rewrite" in r.stderr
    assert runner.fg_source.read_text() == "# pre-existing\n"


def test_missing_keyring_refuses_unsigned_source(runner: Runner) -> None:
    runner.keyring.unlink()
    r = runner.run()
    assert r.returncode == 1
    assert "refusing to add an unsigned source" in r.stderr
    assert not runner.fg_source.exists()


def test_still_unavailable_after_adding_source_fails(runner: Runner) -> None:
    (runner.state / "universe_withdrawn").write_text("")
    r = runner.run()
    assert r.returncode == 1
    assert "still no installation candidate for: minisign ripgrep" in r.stderr
    assert runner.installed() is None


@pytest.mark.parametrize("bad", ["", "minisign;id", "../x", "-o", "Ripgrep"])
def test_invalid_package_names_refused(runner: Runner, bad: str) -> None:
    r = runner.run([bad] if bad else [])
    assert r.returncode == 1
    assert runner.calls() == []


def test_script_never_weakens_apt_authentication() -> None:
    text = SCRIPT.read_text().lower()
    body = "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    )
    for forbidden in (
        "trusted=yes",
        "allow-insecure",
        "allow-unauthenticated",
        "allowunauthenticated",
        "allow-weak",
        "apt-key",
        "curl ",
        "wget ",
        "check-valid-until",
        "acquire::https::verify",
    ):
        assert forbidden not in body, forbidden


def _steps(workflow: str) -> list[dict]:
    doc = yaml.safe_load((REPO / workflow).read_text())
    if "runs" in doc:
        return list(doc["runs"]["steps"])
    return [s for job in doc["jobs"].values() for s in job.get("steps", [])]


@pytest.mark.parametrize(
    ("workflow", "packages"),
    [
        (
            ".github/actions/fg-python-setup/action.yml",
            "sqlite3 curl zip minisign ripgrep",
        ),
        (".github/workflows/ci.yml", "minisign"),
        (".github/workflows/testing-module.yml", "ripgrep"),
    ],
)
def test_workflow_package_installs_go_through_the_guard(
    workflow: str, packages: str
) -> None:
    runs = [s.get("run", "") for s in _steps(workflow)]
    direct = [r for r in runs if "apt-get install" in r or "apt install" in r]
    assert direct == [], f"{workflow} installs packages without the guard"
    assert any(f"tools/ci/ensure_apt_packages.sh {packages}" in r for r in runs)


def test_no_workflow_weakens_apt_authentication() -> None:
    for path in [
        *(REPO / ".github").rglob("*.yml"),
        *(REPO / ".github").rglob("*.yaml"),
    ]:
        text = path.read_text().lower()
        for forbidden in ("trusted=yes", "allow-unauthenticated", "allow-insecure"):
            assert forbidden not in text, f"{path}: {forbidden}"
