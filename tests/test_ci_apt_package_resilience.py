"""FG-CI-RUNNER-APT-RESILIENCE-001: synthetic tests for tools/ci/ensure_apt_packages.sh.

apt-get, apt-cache and dpkg are replaced by stubs that model a runner: the
package index only offers universe packages when an enabled official archive
entry with the universe component exists. No real apt configuration is read
or written.

FG-CI-RUNNER-APT-SOURCE-SCOPE-001: like apt, the stubs read sources from
Dir::Etc::sourcelist / Dir::Etc::sourceparts when given, and can model a
source that fails to refresh (403 / "no longer signed").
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
# As shipped on ubuntu-26.04 runners (run 49650945860 diagnostics).
MICROSOFT_SIGNED_LIST = (
    "deb [arch=amd64,arm64,armhf signed-by=/usr/share/keyrings/microsoft-prod.gpg] "
    "https://packages.microsoft.com/ubuntu/26.04/prod resolute main\n"
)
MIRROR_UBUNTU_SOURCES = """Types: deb
URIs: mirror+file:/etc/apt/apt-mirrors.txt
Suites: {c} {c}-updates {c}-backports {c}-security
Components: main universe restricted multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
"""
MICROSOFT_403 = (
    "E: Failed to fetch https://packages.microsoft.com/ubuntu/26.04/prod/dists/resolute/InRelease  403  Forbidden\n"
    "E: The repository 'https://packages.microsoft.com/ubuntu/26.04/prod resolute InRelease' is no longer signed.\n"
)

# The stub decides what the index offers from the source files present at
# `apt-get update` time, mimicking apt: universe packages need an enabled
# official entry for the release with the universe component.
APT_GET_STUB = r"""#!/usr/bin/env python3
import os, sys, re, pathlib
state = pathlib.Path(os.environ["STUB_STATE"])
log = state / "calls.log"
with log.open("a") as fh:
    fh.write("apt-get " + " ".join(sys.argv[1:]) + "\n")
args, opts = [], {}
it = iter(sys.argv[1:])
for a in it:
    if a == "-o":
        k, _, v = next(it).partition("=")
        opts[k] = v
    else:
        args.append(a)
parts = pathlib.Path(opts.get("Dir::Etc::sourceparts", os.environ["FG_APT_SOURCES_DIR"]))
srclist = pathlib.Path(opts.get("Dir::Etc::sourcelist", os.environ["FG_APT_SOURCES_LIST"]))
files = ([srclist] if srclist.is_file() else []) + (sorted(parts.iterdir()) if parts.is_dir() else [])
if args[0] == "update":
    n = len(list(state.glob("scope_seen_*")))
    (state / f"scope_seen_{n}").write_text("".join(f.read_text() for f in files))
    if (state / "update_fail").exists():
        sys.stderr.write((state / "update_fail").read_text())
        sys.exit(100)
    fail_uris = (state / "fail_uris").read_text().split() if (state / "fail_uris").exists() else []
    for f in files:
        active = [l for l in f.read_text().splitlines() if l.strip() and not l.lstrip().startswith("#")]
        bad = [u for u in fail_uris if any(u in l for l in active)]
        if bad:
            sys.stderr.write((state / "fail_message").read_text() if (state / "fail_message").exists() else "E: failed " + bad[0] + "\n")
            sys.exit(100)
    avail = set(os.environ["STUB_PREINSTALLED"].split())
    codename = os.environ["STUB_CODENAME"]
    official = ("archive.ubuntu.com/ubuntu", "ports.ubuntu.com/ubuntu-ports", "mirror+file:")
    if not (state / "universe_withdrawn").exists():
        for f in files:
            for stanza in f.read_text().split("\n\n"):
                if re.search(r"(?im)^Enabled:\s*no", stanza):
                    continue
                if (any(o in stanza for o in official)
                        and re.search(rf"(?m)^Suites:.*\b{codename}\b", stanza)
                        and re.search(r"(?m)^Components:.*\buniverse\b", stanza)):
                    avail |= set(os.environ["STUB_UNIVERSE"].split())
    (state / "available").write_text("\n".join(sorted(avail)))
    sys.exit(0)
if args[0] == "install":
    avail = set((state / "available").read_text().split()) if (state / "available").exists() else set()
    pkgs = [a for a in args[1:] if not a.startswith("-")]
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
with (state / "cache_calls.log").open("a") as fh:
    fh.write("apt-cache " + " ".join(sys.argv[1:]) + "\n")
avail = set((state / "available").read_text().split()) if (state / "available").exists() else set()
pkg = sys.argv[-1]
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
        self.scratch = tmp / "scratch"
        self.scratch.mkdir()
        self.env = {
            "PATH": os.environ["PATH"],
            "TMPDIR": str(self.scratch),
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

    def subcommands(self) -> list[str]:
        out = []
        for c in self.calls():
            words = c.split()[1:]
            while words and words[0] == "-o":
                words = words[2:]
            out.append(words[0])
        return out

    def scope_seen(self) -> list[str]:
        return [
            (self.state / f"scope_seen_{i}").read_text()
            for i in range(len(list(self.state.glob("scope_seen_*"))))
        ]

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
    assert runner.subcommands() == ["update", "install"]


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
    assert runner.subcommands() == ["update", "update", "install"]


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
    assert runner.subcommands() == ["update"] * 3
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


# --- FG-CI-RUNNER-APT-SOURCE-SCOPE-001 ------------------------------------


def _microsoft_403(runner: Runner) -> None:
    (runner.state / "fail_uris").write_text("packages.microsoft.com\n")
    (runner.state / "fail_message").write_text(MICROSOFT_403)


def test_unrelated_failing_source_does_not_fail_refresh(runner: Runner) -> None:
    # Runs 49595911702 / 49650945860: the image Microsoft repository returns 403.
    (runner.sources / "ubuntu.sources").write_text(
        MIRROR_UBUNTU_SOURCES.format(c="resolute")
    )
    (runner.sources / "microsoft-prod.list").write_text(MICROSOFT_SIGNED_LIST)
    _microsoft_403(runner)
    before = runner.snapshot()
    r = runner.run()
    assert r.returncode == 0, r.stderr
    assert runner.installed() == " ".join(PACKAGES)
    assert runner.subcommands() == ["update", "install"]
    assert runner.snapshot() == before, "image source files must not be modified"
    assert not runner.fg_source.exists()
    assert "not refreshed (no verified official entries):" in r.stdout
    assert "microsoft-prod.list" in r.stdout


def test_unrelated_failing_source_with_no_archive_still_repairs(
    runner: Runner,
) -> None:
    (runner.sources / "microsoft-prod.list").write_text(MICROSOFT_SIGNED_LIST)
    _microsoft_403(runner)
    r = runner.run()
    assert r.returncode == 0, r.stderr
    assert runner.fg_source.exists()
    assert runner.subcommands() == ["update", "update", "install"]
    assert runner.installed() == " ".join(PACKAGES)


@pytest.mark.parametrize("fail_uri", ["mirror+file:", "azure.archive.ubuntu.com"])
def test_official_source_failure_still_fails_closed(
    runner: Runner, fail_uri: str
) -> None:
    (runner.sources / "ubuntu.sources").write_text(
        MIRROR_UBUNTU_SOURCES.format(c="resolute")
        if fail_uri == "mirror+file:"
        else AZURE_UBUNTU_SOURCES.format(c="resolute")
    )
    (runner.sources / "microsoft-prod.list").write_text(MICROSOFT_SIGNED_LIST)
    (runner.state / "fail_uris").write_text(fail_uri + "\n")
    (runner.state / "fail_message").write_text(
        "E: The repository 'official resolute InRelease' is no longer signed.\n"
    )
    r = runner.run()
    assert r.returncode == 1
    assert "package index refresh failed" in r.stderr
    assert "is no longer signed" in r.stderr
    assert runner.subcommands() == ["update"] * 3
    assert runner.installed() is None
    assert not runner.fg_source.exists()
    # Diagnostics list both the image sources and the scoped set apt used.
    assert "apt source diagnostics" in r.stderr
    assert "microsoft-prod.list" in r.stderr
    assert "scoped official source set used by apt" in r.stderr
    assert "## scope/" in r.stderr


def test_every_apt_call_uses_only_the_scoped_official_sources(
    runner: Runner,
) -> None:
    (runner.sources / "ubuntu.sources").write_text(
        AZURE_UBUNTU_SOURCES.format(c="resolute")
    )
    (runner.sources / "microsoft-prod.list").write_text(MICROSOFT_SIGNED_LIST)
    r = runner.run()
    assert r.returncode == 0, r.stderr
    cache_calls = (runner.state / "cache_calls.log").read_text().splitlines()
    assert len(cache_calls) == len(PACKAGES)
    for call in [*runner.calls(), *cache_calls]:
        assert "-o Dir::Etc::sourcelist=" in call, call
        assert "-o Dir::Etc::sourceparts=" in call, call
        assert str(runner.sources) not in call, call
    (seen,) = runner.scope_seen()
    assert "URIs: http://azure.archive.ubuntu.com/ubuntu/" in seen.splitlines()
    assert "Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg" in seen
    assert "microsoft" not in seen
    assert list(runner.scratch.iterdir()) == [], "scope directory not cleaned up"


def test_added_source_is_part_of_the_second_scoped_refresh(runner: Runner) -> None:
    (runner.sources / "microsoft-prod.list").write_text(MICROSOFT_SIGNED_LIST)
    r = runner.run()
    assert r.returncode == 0, r.stderr
    first, second = runner.scope_seen()
    assert first == ""
    assert f"Signed-By: {runner.keyring}" in second
    assert "microsoft" not in second


def test_scope_keeps_only_verified_official_entries(runner: Runner) -> None:
    (runner.tmp / "sources.list").write_text(
        "# comment\n"
        "deb http://archive.ubuntu.com/ubuntu resolute main universe\n"
        "deb http://example.com/ubuntu resolute main\n"
        "deb [signed-by=/usr/share/keyrings/other.gpg] http://archive.ubuntu.com/ubuntu resolute-proposed main\n"
        "deb [ arch=amd64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg ] "
        "http://mirror.example/ubuntu resolute-updates main\n"
    )
    # The official stanza without Signed-By is first in its file (it must be
    # kept); the mixed-URI stanza is not first, so it is excluded on its own
    # merits.
    (runner.sources / "mixed.sources").write_text(
        "Types: deb\nURIs: http://security.ubuntu.com/ubuntu\n"
        "Suites: resolute-security\nComponents: main universe\n\n"
        "Types: deb\nURIs: https://ppa.launchpadcontent.net/x/y/ubuntu\n"
        "Suites: resolute-ppa\nComponents: main\nSigned-By: /etc/apt/keyrings/ppa.gpg\n\n"
        "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu http://evil.example/ubuntu\n"
        "Suites: resolute-mixed\nComponents: main\n"
    )
    r = runner.run(["curl"])
    assert r.returncode == 0, r.stderr
    # Exact scoped content: everything else (example.com, other.gpg, the
    # mixed-URI stanza, the PPA and comments) is excluded.
    assert runner.scope_seen()[0].splitlines() == [
        "deb http://archive.ubuntu.com/ubuntu resolute main universe",
        "deb [ arch=amd64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg ] "
        "http://mirror.example/ubuntu resolute-updates main",
        "Types: deb",
        "URIs: http://security.ubuntu.com/ubuntu",
        "Suites: resolute-security",
        "Components: main universe",
    ]


def test_first_official_stanza_without_signed_by_is_kept(runner: Runner) -> None:
    stanza = (
        "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu/\n"
        "Suites: resolute\nComponents: main universe"
    )
    (runner.sources / "ubuntu.sources").write_text(stanza + "\n")
    r = runner.run()
    assert r.returncode == 0, r.stderr
    assert runner.scope_seen()[0].splitlines() == stanza.splitlines()
    assert not runner.fg_source.exists()


UBUNTU_KEY = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"
KEPT_STANZA = (
    "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\n"
    "Suites: resolute-ok\nComponents: main"
)


@pytest.mark.parametrize(
    "stanza",
    [
        pytest.param(
            "URIs: http://archive.ubuntu.com/ubuntu\n http://evil.example/ubuntu\n",
            id="continuation-uri",
        ),
        pytest.param(
            "URIs: http://archive.ubuntu.com/ubuntu\nSigned-By:\n"
            " -----BEGIN PGP PUBLIC KEY BLOCK-----\n .\n xsBNBF\n"
            " -----END PGP PUBLIC KEY BLOCK-----\n",
            id="embedded-key",
        ),
        pytest.param(
            f"URIs: http://evil.example/ubuntu\nSigned-By: {UBUNTU_KEY}\n"
            " /etc/apt/keyrings/evil.gpg\n",
            id="signed-by-continuation",
        ),
        pytest.param(
            f"URIs: http://evil.example/ubuntu\nSigned-By: {UBUNTU_KEY} /etc/apt/keyrings/evil.gpg\n",
            id="multi-value-signed-by",
        ),
        pytest.param(
            "URIs: http://evil.example/ubuntu\nSigned-By: /etc/apt/keyrings/evil.gpg\n"
            f"Signed-By: {UBUNTU_KEY}\n",
            id="duplicate-signed-by",
        ),
        pytest.param(
            "URIs: http://archive.ubuntu.com/ubuntu\nTrusted: yes\n", id="trusted"
        ),
        pytest.param(
            f"URIs: http://archive.ubuntu.com/ubuntu\nSigned-By: {UBUNTU_KEY}\ntrusted: yes\n",
            id="trusted-lowercase-signed",
        ),
        pytest.param(
            "URIs: http://archive.ubuntu.com/ubuntu\nAllow-Insecure: yes\n",
            id="allow-insecure",
        ),
        pytest.param(
            "URIs: http://archive.ubuntu.com/ubuntu\nALLOW-WEAK: yes\n", id="allow-weak"
        ),
        pytest.param(
            "URIs: http://archive.ubuntu.com/ubuntu\nAllow-Downgrade-To-Insecure: yes\n",
            id="allow-downgrade",
        ),
        pytest.param(f"Signed-By: {UBUNTU_KEY}\n", id="no-uris"),
        pytest.param(
            "URIs: http://archive.ubuntu.com/ubuntu\nGarbage line without colon\n",
            id="line-without-colon",
        ),
    ],
)
def test_unsafe_deb822_stanza_is_excluded(runner: Runner, stanza: str) -> None:
    (runner.sources / "ubuntu.sources").write_text(
        KEPT_STANZA
        + "\n\nTypes: deb\nSuites: resolute-bad\nComponents: main\n"
        + stanza
    )
    r = runner.run(["curl"])
    assert r.returncode == 0, r.stderr
    assert runner.scope_seen()[0].splitlines() == KEPT_STANZA.splitlines()


@pytest.mark.parametrize(
    "line",
    [
        "deb [trusted=yes] http://archive.ubuntu.com/ubuntu resolute-bad main",
        "deb [Trusted=yes] http://archive.ubuntu.com/ubuntu resolute-bad main",
        f"deb [allow-insecure=yes signed-by={UBUNTU_KEY}] http://evil.example/ubuntu resolute-bad main",
        "deb [allow-weak=yes] http://archive.ubuntu.com/ubuntu resolute-bad main",
        "deb [allow-downgrade-to-insecure=yes] http://archive.ubuntu.com/ubuntu resolute-bad main",
        f"deb [signed-by={UBUNTU_KEY},/etc/apt/keyrings/evil.gpg] http://evil.example/ubuntu resolute-bad main",
        f"deb [signed-by=/etc/apt/keyrings/evil.gpg signed-by={UBUNTU_KEY}] http://evil.example/ubuntu resolute-bad main",
    ],
)
def test_unsafe_one_line_entry_is_excluded(runner: Runner, line: str) -> None:
    kept = "deb http://archive.ubuntu.com/ubuntu resolute main universe"
    (runner.tmp / "sources.list").write_text(f"{line}\n{kept}\n")
    r = runner.run(["curl"])
    assert r.returncode == 0, r.stderr
    assert runner.scope_seen()[0].splitlines() == [kept]


def test_stanza_starting_with_continuation_line_is_excluded(runner: Runner) -> None:
    (runner.sources / "ubuntu.sources").write_text(
        KEPT_STANZA + "\n\n http://archive.ubuntu.com/ubuntu\nTypes: deb\n"
        "URIs: http://archive.ubuntu.com/ubuntu\nSuites: resolute-bad\nComponents: main\n"
    )
    r = runner.run(["curl"])
    assert r.returncode == 0, r.stderr
    assert runner.scope_seen()[0].splitlines() == KEPT_STANZA.splitlines()


@pytest.mark.parametrize(
    "stanza",
    [
        pytest.param(
            "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu \n"
            "Suites: resolute-ok\nComponents: main\t",
            id="trailing-space-uris",
        ),
        pytest.param(
            "Types: deb\nURIs: http://mirror.example/ubuntu\n"
            f"Suites: resolute-ok\nComponents: main\nSigned-By: {UBUNTU_KEY}  ",
            id="trailing-space-signed-by",
        ),
    ],
)
def test_official_stanza_with_trailing_whitespace_is_kept(
    runner: Runner, stanza: str
) -> None:
    (runner.sources / "ubuntu.sources").write_text(stanza + "\n")
    r = runner.run(["curl"])
    assert r.returncode == 0, r.stderr
    assert runner.scope_seen()[0].splitlines() == stanza.splitlines()


def test_crlf_source_files_are_filtered_like_lf(runner: Runner) -> None:
    unsafe = (
        "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\n"
        "Suites: resolute-bad\nComponents: main\nTrusted: yes"
    )
    signed = (
        "Types: deb\nURIs: http://mirror.example/ubuntu\n"
        f"Suites: resolute-signed\nComponents: main\nSigned-By: {UBUNTU_KEY}"
    )
    text = f"{KEPT_STANZA}\n\n{unsafe}\n\n{signed}\n"
    (runner.sources / "ubuntu.sources").write_bytes(text.replace("\n", "\r\n").encode())
    kept_line = "deb http://archive.ubuntu.com/ubuntu resolute main universe"
    (runner.tmp / "sources.list").write_bytes(
        f"deb [trusted=yes] http://archive.ubuntu.com/ubuntu resolute-bad main\r\n{kept_line}\r\n".encode()
    )
    r = runner.run(["curl"])
    assert r.returncode == 0, r.stderr
    seen = runner.scope_seen()[0]
    assert "\r" not in seen
    assert seen.splitlines() == [
        kept_line,
        *KEPT_STANZA.splitlines(),
        "",
        *signed.splitlines(),
    ]
