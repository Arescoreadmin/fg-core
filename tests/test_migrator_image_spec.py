"""Dedicated migrator image specification (C2.3B closeout, D9).

Static guarantees for ``Dockerfile.migrator`` and its dependency profile:

* the image's source files are exactly the static import closure of
  ``api.schema_migrator`` (parent packages and lazy imports included), so a
  new import cannot silently break the image and no unrelated application
  code (routers, ASGI app, identity worker) is shipped;
* every third-party import in that closure is provided by
  ``requirements-migrator.txt``;
* the image is pinned, unprivileged and has one canonical entry point;
* nothing in the repository publishes, deploys or runs it (containment).

Artifact-level proof (built images, inventories, container runs) is captured
in the acceptance evidence; this module keeps the specification from
drifting in CI.
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

import pytest

pytestmark = [pytest.mark.contract, pytest.mark.security]

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = ROOT / "Dockerfile.migrator"
LOCAL = ("api", "services", "admin_gateway", "tools", "engine", "agent", "contracts")
# import name -> distribution in requirements-migrator.txt
DISTRIBUTION = {
    "boto3": "boto3",
    "botocore": "botocore",
    "cryptography": "cryptography",
    "psycopg": "psycopg",
    "pydantic": "pydantic",
    "sqlalchemy": "sqlalchemy",
    "sqlparse": "sqlparse",
}


def _path(mod: str) -> Path | None:
    p = ROOT.joinpath(*mod.split("."))
    for c in (p / "__init__.py", p.with_suffix(".py")):  # packages win
        if c.exists():
            return c
    return None


def source_closure(
    *roots: str, include_module_strings: bool = False
) -> tuple[set[str], set[str]]:
    """(repository files, third-party top-level imports) reachable from
    ``api.schema_migrator`` through any import statement at any depth."""
    std = set(sys.stdlib_module_names)
    seen: set[str] = set()
    third: set[str] = set()
    queue = list(roots)
    while queue:
        m = queue.pop()
        if m in seen:
            continue
        seen.add(m)
        parts = m.split(".")
        queue.extend(".".join(parts[:i]) for i in range(1, len(parts)))
        f = _path(m)
        if f is None:
            continue
        pkg = m if f.name == "__init__.py" else m.rsplit(".", 1)[0]
        for node in ast.walk(ast.parse(f.read_text())):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "import_module"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                # importlib.import_module("api.db_models_x"): construct_schema
                # loads every ORM model module this way
                names = [node.args[0].value]
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    base = pkg.rsplit(".", node.level - 1)[0] if node.level > 1 else pkg
                    mod = base + ("." + node.module if node.module else "")
                else:
                    mod = node.module or ""
                names = [mod] + [f"{mod}.{a.name}" for a in node.names]
            elif (
                include_module_strings
                and isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and node.value.split(".")[0] in LOCAL
                and _path(node.value) is not None
            ):
                # Conservative: include every existing local module string,
                # including optional routers passed through dynamic helpers.
                names = [node.value]
            for n in names:
                top = n.split(".")[0]
                if top in std or top == "__future__":
                    continue
                if top in LOCAL:
                    if _path(n) is not None:
                        queue.append(n)
                else:
                    third.add(top)
    files = {str(p.relative_to(ROOT)) for x in seen if (p := _path(x)) is not None}
    return files, third


def migrator_closure() -> tuple[set[str], set[str]]:
    return source_closure("api.schema_migrator")


def _dockerfile_sources() -> set[str]:
    text = DOCKERFILE.read_text()
    block = text.split("# BEGIN migrator source closure", 1)[1].split(
        "# END migrator source closure", 1
    )[0]
    out: set[str] = set()
    for instr in re.findall(r"COPY\s+((?:[^\n\\]|\\\n)+)", block):
        tokens = instr.replace("\\\n", " ").split()
        out.update(tokens[:-1])  # the last token is the destination
    return out


def _requirement_names(path: Path) -> set[str]:
    names = set()
    for line in path.read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if line and not line.startswith("-"):
            names.add(re.split(r"[\[=<>!~ ]", line, 1)[0].lower())
    return names


def test_image_sources_are_exactly_the_migrator_import_closure() -> None:
    files, _ = migrator_closure()
    assert "api/schema_migrator.py" in files
    assert "api/db_models_cp_v2.py" in files  # importlib-loaded ORM models
    image = _dockerfile_sources()
    assert image == files, {
        "missing_from_image": sorted(files - image),
        "not_imported_by_migrator": sorted(image - files),
    }


def test_every_third_party_import_is_in_the_migrator_profile() -> None:
    _, third = migrator_closure()
    assert third <= set(DISTRIBUTION), third - set(DISTRIBUTION)
    profile = _requirement_names(ROOT / "requirements-migrator.txt")
    # psycopg is loaded by SQLAlchemy from the URL scheme, not imported
    for name in third | {"psycopg"}:
        assert DISTRIBUTION[name] in profile, name


def test_image_is_pinned_unprivileged_with_one_canonical_entry_point() -> None:
    text = DOCKERFILE.read_text()
    assert re.search(r"ARG PYTHON_IMAGE=python:3\.12-slim@sha256:[0-9a-f]{64}\n", text)
    assert text.count("FROM ${PYTHON_IMAGE}") == 2
    assert "--no-deps" in text and "pip check" in text
    assert "|| true" not in text  # a failed closure check fails the build
    assert re.search(r"^USER 10001:10001$", text, re.M)
    assert 'ENTRYPOINT ["python", "-m", "api.schema_migrator"]' in text
    assert "FG_DB_EXECUTION_MODE=migrator" in text
    for forbidden in ("uvicorn", "gunicorn", "EXPOSE", "HEALTHCHECK", "COPY . "):
        assert forbidden not in text, forbidden


def test_nothing_publishes_deploys_or_runs_the_migrator_image() -> None:
    """Containment: the migrator image has no publication or deployment path.
    The only repository references to the migrator profile are the
    dependency install for development and the pip-audit gates."""
    candidates = [
        *ROOT.glob(".github/workflows/*.y*ml"),
        *ROOT.glob(".github/actions/**/*.y*ml"),
        *ROOT.glob("docker-compose*.yml"),
        *ROOT.glob("railway*"),
        *ROOT.glob("**/railway.json"),
        ROOT / "Makefile",
    ]
    for f in candidates:
        if not f.is_file() or ".venv" in f.parts or "node_modules" in f.parts:
            continue
        text = f.read_text()
        assert "Dockerfile.migrator" not in text, f
        for line in text.splitlines():
            if "requirements-migrator" in line:
                assert re.search(
                    r"pip_audit|-r requirements-migrator\.txt|DEPS_INPUTS", line
                ) or line.strip().startswith("#"), (f, line)
                assert "docker" not in line.lower(), (f, line)


def test_dependency_security_gates_audit_the_migrator_profile() -> None:
    """The SDK left requirements.txt, so the production pip-audit gates must
    audit the migrator profile explicitly (fail-closed like the others)."""
    wf = (ROOT / ".github/workflows/fg-required.yml").read_text()
    assert re.search(r"pip_audit_gate\.py \\\n\s+-r requirements-migrator\.txt", wf), (
        "fg-required"
    )
    mk = (ROOT / "Makefile").read_text()
    target = mk.split("\npip-audit:", 1)[1].split("\n\n", 1)[0]
    assert "-r requirements-migrator.txt" in target
    assert (
        "requirements-migrator.txt"
        in mk.split("DEPS_INPUTS :=", 1)[1].split("\n", 1)[0]
    )


def test_runtime_exclusions_preserve_api_worker_and_final_image_layers() -> None:
    """Remove only inventoried migrator sources, before a final-layer COPY."""
    api, api_third = source_closure("api.main", include_module_strings=True)
    worker, worker_third = source_closure(
        "admin_gateway.identity.worker_main", include_module_strings=True
    )
    migrator, _ = migrator_closure()
    text = (ROOT / "Dockerfile").read_text()
    block = text.split("# BEGIN migrator-only runtime exclusions", 1)[1].split(
        "# END migrator-only runtime exclusions", 1
    )[0]
    excluded = set(re.findall(r"/app/(api/[a-z_0-9]+\.py)", block))
    assert excluded == {
        "api/schema_migrator.py",
        "api/release_attestation_commands.py",
        "api/release_continuity.py",
        "api/release_anchor.py",
        "api/release_anchor_s3.py",
        "api/release_register_dynamodb.py",
    }
    assert excluded <= migrator
    assert not excluded & (api | worker)
    assert not {"boto3", "botocore"} & (api_third | worker_third)
    assert "FROM builder AS runtime-source" in text
    source, runtime = text.split("FROM python:3.12-slim AS runtime\n", 1)
    assert block in source
    assert "COPY --from=runtime-source /app /app" in runtime
    assert "COPY . /app" not in runtime  # deleting later would leave layer bytes
    assert not excluded & {"api/release_protocol.py", "api/release_state.py"}
