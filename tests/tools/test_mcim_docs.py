from tools.ci.check_mcim_docs import (
    REQUIRED_DOCS,
    REQUIRED_JSON_BLOCKS,
    extract_named_json_blocks,
    repo_root,
    run_checks,
    validate_required_sections,
)


def test_required_docs_exist() -> None:
    root = repo_root()
    for rel in REQUIRED_DOCS:
        assert (root / rel).is_file(), rel


def test_master_doc_has_required_sections() -> None:
    root = repo_root()
    text = (root / REQUIRED_DOCS[0]).read_text(encoding="utf-8")
    assert validate_required_sections(text) == []


def test_machine_readable_blocks_exist_and_parse() -> None:
    root = repo_root()
    text = (root / REQUIRED_DOCS[0]).read_text(encoding="utf-8")
    blocks = extract_named_json_blocks(text)
    assert set(REQUIRED_JSON_BLOCKS).issubset(blocks.keys())
    for name, raw in blocks.items():
        assert raw.strip(), name


def test_full_mcim_check_passes() -> None:
    root = repo_root()
    assert run_checks(root) == []


def test_seed_bootstrap_docs_use_canonical_generated_credentials() -> None:
    from tools.seed import run_seed

    root = repo_root()
    quickstart = (root / "docs/tester_quickstart.md").read_text(encoding="utf-8")
    collection = (root / "docs/tester_collection.json").read_text(encoding="utf-8")

    assert run_seed.DEFAULT_KEY_PEPPER in quickstart
    assert "seed_credentials.audit_api_key" in quickstart
    assert "seed_credentials']['audit_api_key" in collection
    assert "seedauditgwkey0_000000000000" not in quickstart
    assert "mint_key('audit:read'" not in collection


# FG-RLS-FAIL-CLOSED-001: the changed-path scope rule applies only to a change
# that touches the MCIM documents (it used to fail every unrelated PR in CI).


def test_unrelated_pr_diff_is_not_an_mcim_scope_violation(monkeypatch) -> None:
    from tools.ci import check_mcim_docs as chk

    monkeypatch.setattr(
        chk, "_pr_diff_files", lambda root: ["api/db.py", ".github/workflows/ci.yml"]
    )
    assert chk.validate_changed_paths(repo_root()) == []


def test_mcim_doc_change_must_stay_in_scope(monkeypatch) -> None:
    from tools.ci import check_mcim_docs as chk

    doc = sorted(
        p for p in chk.ALLOWED_CHANGED_PATHS if p.startswith(chk.MCIM_DOC_PREFIX)
    )[0]
    monkeypatch.setattr(chk, "_pr_diff_files", lambda root: [doc, "api/db.py"])
    assert chk.validate_changed_paths(repo_root()) == [
        "unexpected changed path 'api/db.py' with status 'diff'"
    ]
    monkeypatch.setattr(chk, "_pr_diff_files", lambda root: [doc])
    assert chk.validate_changed_paths(repo_root()) == []
