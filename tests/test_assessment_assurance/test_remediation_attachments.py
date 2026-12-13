"""FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001 (I-4.1) — fast-lane guarantees for
customer remediation evidence attachments.

This subsystem is NOT standalone. It is a tenant-scoped component of the Field
Assessment Engagement Substrate.

Named portal sessions exist only on PostgreSQL, so the attachment journey
(upload, verifier access, decision re-verification, tamper detection, FORCE
RLS) is proven in tests/test_customer_remediation_postgres.py on PostgreSQL 16
and 18. This suite proves the pure rules: screening, identity, display names,
the byte store's containment, ledger binding in the projections, and the
closed route surface.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from services.field_assessment import artifact_intake as intake
from services.field_assessment import customer_disclosure as CD
from services.field_assessment import customer_remediation as CR
from services.field_assessment import remediation_attachments as RA

BASE = "/field-assessment/engagements"
PDF = b"%PDF-1.4\n% synthetic\n"
PNG = b"\x89PNG\r\n\x1a\nsynthetic"
JPG = b"\xff\xd8\xff\xe0synthetic"
ZIP = b"PK\x03\x04synthetic"
DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


def _code(fn) -> str:
    with pytest.raises(RA.AttachmentRejected) as exc:
        fn()
    return exc.value.code


# ── screening ───────────────────────────────────────────────────────────────


def test_screen_accepts_every_allowlisted_type_with_matching_bytes():
    files = [
        ("a.pdf", "application/pdf", PDF),
        ("b.png", "image/png; foo=bar", PNG),
        ("c.jpg", "IMAGE/JPEG", JPG),
        ("d.txt", "text/plain; charset=utf-8", "naïve\n".encode()),
    ]
    out = RA.screen(files, [])
    assert [f.content_type for f in out] == [
        "application/pdf",
        "image/png",
        "image/jpeg",
        "text/plain",
    ]
    assert [f.sha256 for f in out] == [hashlib.sha256(d).hexdigest() for *_, d in files]
    more = RA.screen(
        [
            ("e.csv", "text/csv", b"a,b\n1,2\n"),
            ("f.json", "application/json", b'{"ok": true}'),
            ("g.docx", DOCX, ZIP),
            ("h.xlsx", XLSX, ZIP),
        ],
        [],
    )
    assert len(more) == 4


@pytest.mark.parametrize(
    "files,expected,code",
    [
        ([], [], "ATTACHMENT_REQUIRED"),
        (
            [("a.pdf", "application/pdf", PDF)] * (RA.MAX_FILES + 1),
            [],
            "ATTACHMENT_TOO_MANY",
        ),
        ([("a.pdf", "application/pdf", b"")], [], "ATTACHMENT_EMPTY"),
        ([("a.html", "text/html", b"<b>")], [], "ATTACHMENT_UNSUPPORTED_TYPE"),
        ([("a.svg", "image/svg+xml", b"<svg/>")], [], "ATTACHMENT_UNSUPPORTED_TYPE"),
        ([("a.pdf", None, PDF)], [], "ATTACHMENT_UNSUPPORTED_TYPE"),
        ([("a.pdf", "application/pdf", b"MZ\x90")], [], "ATTACHMENT_CONTENT_MISMATCH"),
        ([("a.png", "image/png", PDF)], [], "ATTACHMENT_CONTENT_MISMATCH"),
        ([("a.txt", "text/plain", b"a\x00b")], [], "ATTACHMENT_CONTENT_MISMATCH"),
        ([("a.txt", "text/plain", b"\xff\xfe")], [], "ATTACHMENT_CONTENT_MISMATCH"),
        ([("a.json", "application/json", b"{nope")], [], "ATTACHMENT_CONTENT_MISMATCH"),
        ([("a.pdf", "application/pdf", PDF)], ["0" * 64], "ATTACHMENT_DIGEST_MISMATCH"),
        (
            [("a.pdf", "application/pdf", PDF)],
            ["not-hex"],
            "ATTACHMENT_DIGEST_MISMATCH",
        ),
        (
            [("a.pdf", "application/pdf", PDF)] * 2,
            [hashlib.sha256(PDF).hexdigest()],
            "ATTACHMENT_DIGEST_COUNT",
        ),
    ],
)
def test_screen_refuses(files, expected, code):
    assert _code(lambda: RA.screen(files, expected)) == code


def test_screen_total_size_boundary(monkeypatch):
    monkeypatch.setattr(RA, "MAX_TOTAL_BYTES", len(PDF) * 2)
    assert len(RA.screen([("a.pdf", "application/pdf", PDF)] * 2, [])) == 2
    monkeypatch.setattr(RA, "MAX_TOTAL_BYTES", len(PDF) * 2 - 1)
    assert (
        _code(lambda: RA.screen([("a.pdf", "application/pdf", PDF)] * 2, []))
        == "ATTACHMENT_OVERSIZED"
    )


def test_expected_digest_is_case_insensitive_and_matches():
    sha = hashlib.sha256(PDF).hexdigest()
    (f,) = RA.screen([("a.pdf", "application/pdf", PDF)], [sha.upper()])
    assert f.sha256 == sha  # the server digest is authoritative


def test_status_codes_of_rejections():
    cases = {
        "ATTACHMENT_TOO_MANY": 413,
        "ATTACHMENT_OVERSIZED": 413,
        "ATTACHMENT_UNSUPPORTED_TYPE": 415,
        "ATTACHMENT_CONTENT_MISMATCH": 415,
    }
    for files, code in (
        ([("a.pdf", "application/pdf", PDF)] * 6, "ATTACHMENT_TOO_MANY"),
        ([("a.x", "text/html", b"x")], "ATTACHMENT_UNSUPPORTED_TYPE"),
        ([("a.pdf", "application/pdf", b"x")], "ATTACHMENT_CONTENT_MISMATCH"),
    ):
        with pytest.raises(RA.AttachmentRejected) as exc:
            RA.screen(files, [])
        assert (exc.value.code, exc.value.status) == (code, cases[code])


# ── names, identity, ledger records ─────────────────────────────────────────


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("report.pdf", "report.pdf"),
        ("../../etc/passwd", "passwd"),
        ("C:\\Users\\x\\evil.pdf", "evil.pdf"),
        ('a"b<c>.pdf', "abc.pdf"),
        ("line\nbreak\x00.pdf", "linebreak.pdf"),
        ("...", "attachment"),
        (None, "attachment"),
        ("x" * 500 + ".pdf", "x" * RA.MAX_FILENAME_CHARS),
    ],
)
def test_safe_filename(raw, expected):
    assert RA.safe_filename(raw) == expected


def test_attachment_ids_are_deterministic_and_scoped():
    a = RA.attachment_id("t1", "r1", "key-00000001", 0)
    assert a == RA.attachment_id("t1", "r1", "key-00000001", 0)
    others = {
        RA.attachment_id("t2", "r1", "key-00000001", 0),
        RA.attachment_id("t1", "r2", "key-00000001", 0),
        RA.attachment_id("t1", "r1", "key-00000002", 0),
        RA.attachment_id("t1", "r1", "key-00000001", 1),
    }
    assert a not in others and len(others) == 4


def test_ledger_entries_and_lookup():
    files = RA.screen(
        [("a.pdf", "application/pdf", PDF), ("b.png", "image/png", PNG)], []
    )
    entries = RA.ledger_entries("t", "r", "key-00000001", files)
    assert [e["sha256"] for e in entries] == [f.sha256 for f in files]
    ev = SimpleNamespace(
        id="ev1", event_type=CR.EV_EVIDENCE, payload={"attachments": entries}
    )
    other = SimpleNamespace(
        id="ev0", event_type=CR.EV_PROGRESS, payload={"attachments": entries}
    )
    assert RA.bound_attachment([other], entries[0]["artifact_id"]) is None
    assert RA.bound_attachment([other, ev], entries[1]["artifact_id"]) == entries[1]
    assert RA.bound_attachment([ev], "nope") is None
    assert [a["artifact_id"] for _, a in RA.all_attachments([other, ev])] == [
        e["artifact_id"] for e in entries
    ]


def test_customer_and_operator_projections_bind_attachments():
    entries = [
        {
            "artifact_id": "a1",
            "filename": "a.pdf",
            "content_type": "application/pdf",
            "size_bytes": 3,
            "sha256": "a" * 64,
        }
    ]
    ev = SimpleNamespace(
        id="ev1",
        event_type=CR.EV_EVIDENCE,
        actor_kind=CR.ACTOR_CUSTOMER,
        membership_id="m",
        sequence=2,
        from_state="IN_PROGRESS",
        to_state="IN_PROGRESS",
        recorded_at="2026-12-13T00:00:00Z",
        report_version=1,
        content_sha256="c" * 64,
        payload={"summary": "s", "attachments": entries},
        tenant_id="t",
        engagement_id="e",
        finding_id="f",
        remediation_id="r",
        actor_id="u",
        report_id="rep",
        manifest_hash="b" * 64,
        internal_payload=None,
        prev_event_sha256=None,
        event_sha256="",
        idempotency_key="key-00000001",
        correlation_id="c",
        schema_version="1.0",
    )
    cust = CR._customer_event(ev, "m")
    assert cust["details"]["attachments"] == entries
    task = SimpleNamespace(
        id="r",
        finding_id="f",
        task_state="VERIFYING",
        owner_id=None,
        reviewer_id="v",
        approver_id=None,
        target_date=None,
    )
    view = CR.operator_remediation_view(task, [ev], {"a1": RA.BYTES_MISMATCH})
    assert view["attachments"][0]["integrity"] == RA.BYTES_MISMATCH
    assert view["attachments"][0]["evidence_event_id"] == "ev1"
    assert CR.operator_remediation_view(task, [ev])["attachments"][0]["integrity"] == (
        "NOT_CHECKED"
    )


def test_submit_evidence_binds_attachments_into_the_hashed_payload(monkeypatch):
    seen = {}

    def fake_op(db, **kw):
        seen.update(kw)
        return CR.Outcome(SimpleNamespace(id="e"), False, kw["task"], [])

    monkeypatch.setattr(CR, "_customer_op", fake_op)
    entry = {"artifact_id": "a1", "sha256": "a" * 64}
    CR.submit_evidence(
        None,
        tenant_id="t",
        engagement_id="e",
        task=SimpleNamespace(id="r"),
        actor=None,
        binding=None,
        evidence={"summary": "s"},
        idempotency_key="key-00000001",
        correlation_id="c",
        attachments=[entry],
    )
    assert seen["payload"] == {"summary": "s", "attachments": [entry]}
    seen.clear()
    CR.submit_evidence(
        None,
        tenant_id="t",
        engagement_id="e",
        task=SimpleNamespace(id="r"),
        actor=None,
        binding=None,
        evidence={"summary": "s"},
        idempotency_key="key-00000001",
        correlation_id="c",
    )
    # Text-only evidence keeps the I-4 payload exactly (digests unchanged).
    assert seen["payload"] == {"summary": "s"}


# ── byte store ──────────────────────────────────────────────────────────────


def test_local_store_round_trip_never_overwrites_and_contains_keys(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("FG_ARTIFACTS_DIR", str(tmp_path))
    store = intake.artifact_store()
    key = store.put("a1", ".pdf", PDF)
    assert Path(key).read_bytes() == PDF
    assert store.read(key, max_bytes=len(PDF)) == PDF
    with pytest.raises(FileExistsError):
        store.put("a1", ".pdf", b"other")
    assert Path(key).read_bytes() == PDF
    assert not [p for p in Path(key).parent.iterdir() if p.name.endswith(".part")]
    with pytest.raises(intake.ArtifactStoreError):
        store.read(key, max_bytes=len(PDF) - 1)
    outside = tmp_path / "outside.pdf"
    outside.write_bytes(PDF)
    for bad in (
        str(outside),
        str(Path(key).parent / ".." / "outside.pdf"),
        "/etc/passwd",
    ):
        with pytest.raises(intake.ArtifactStoreError):
            store.read(bad, max_bytes=10_000)
    with pytest.raises(intake.ArtifactStoreError):
        store.read(str(Path(key).parent / "missing.pdf"), max_bytes=10)
    store.remove(key)
    assert not Path(key).exists()
    store.remove(str(outside))  # outside the store: never removed
    assert outside.exists()


def test_operator_upload_route_reuses_the_canonical_primitives():
    import api.field_assessment as fa

    assert fa._file_sha256 is intake.file_sha256
    assert fa._digests_match is intake.digests_match
    assert fa._artifact_store_path is intake.artifact_store_path
    assert fa._MIME_SUFFIX is intake.MIME_SUFFIX
    # The operator allowlist never admits the customer remediation type.
    assert RA.ARTIFACT_TYPE not in fa._ALLOWED_ARTIFACT_MIME_TYPES
    assert fa._REMEDIATION_ATTACHMENT_ARTIFACT_TYPE == RA.ARTIFACT_TYPE


def test_download_headers_never_render_inline():
    h = RA.download_headers(
        {"filename": 'x"\r\nSet-Cookie: a=b.pdf', "sha256": "f" * 64}
    )
    assert h["Content-Disposition"].startswith('attachment; filename="')
    assert "\r" not in h["Content-Disposition"] and "\n" not in h["Content-Disposition"]
    assert h["X-Content-Type-Options"] == "nosniff"
    assert "sandbox" in h["Content-Security-Policy"]
    assert h["Cache-Control"] == "no-store"


# ── route surface ───────────────────────────────────────────────────────────


def test_attachment_routes_are_registered_exactly():
    rel = f"{BASE}/e1/remediation/f1"
    assert CD.classify_portal_route("POST", f"{rel}/evidence-attachments").allowed
    assert CD.classify_portal_route("GET", f"{rel}/attachments/a1").allowed
    for method, path in (
        ("GET", f"{rel}/evidence-attachments"),
        ("POST", f"{rel}/attachments/a1"),
        ("DELETE", f"{rel}/attachments/a1"),
        ("GET", f"{rel}/attachments"),
        ("GET", f"{BASE}/e1/remediation-queue/r1/attachments/a1"),
        ("GET", f"{BASE}/e1/artifacts/a1"),
        ("POST", f"{BASE}/e1/artifacts/upload"),
    ):
        assert not CD.classify_portal_route(method, path).allowed, (method, path)
    assert (
        CD.classify_route_template(
            "GET",
            f"{BASE}/{{engagement_id}}/remediation-queue/{{remediation_id}}"
            "/attachments/{artifact_id}",
        )
        == CD.OPERATOR_ONLY
    )


def test_stream_screening_rejects_count_before_read_and_bounds_total(monkeypatch):
    import io

    class Tracked(io.BytesIO):
        def __init__(self, data):
            super().__init__(data)
            self.read_sizes = []

        def read(self, size=-1):
            self.read_sizes.append(size)
            return super().read(size)

    streams = [Tracked(b"x") for _ in range(RA.MAX_FILES + 1)]
    with pytest.raises(RA.AttachmentRejected, match="At most"):
        RA.screen_streams(
            [(str(i), "text/plain", f) for i, f in enumerate(streams)], []
        )
    assert all(not f.read_sizes for f in streams)
    monkeypatch.setattr(RA, "MAX_TOTAL_BYTES", 8)
    first, second, untouched = Tracked(b"123456"), Tracked(b"78900000"), Tracked(b"x")
    with pytest.raises(RA.AttachmentRejected) as exc:
        RA.screen_streams(
            [
                (str(i), "text/plain", f)
                for i, f in enumerate([first, second, untouched])
            ],
            [],
        )
    assert exc.value.code == "ATTACHMENT_OVERSIZED"
    assert first.read_sizes == [9] and second.read_sizes == [3]
    assert not untouched.read_sizes
    assert (
        RA.screen_streams([("a.txt", "text/plain", Tracked(b"12345678"))], [])[0].data
        == b"12345678"
    )
