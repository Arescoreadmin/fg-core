"""Stage C2.2: canonical register-head identity, anchor records and chain
verification (FG-PRODUCTION-RELEASE-AUTHORITY-001C2.2).

Positive: stable canonical encoding, pinned golden digests, round trips.
Negative: every malformed, unsupported, mis-scoped, re-ordered, re-linked or
re-encoded input is refused with its specific reason code (asserted exactly,
never "any exception").
"""

from __future__ import annotations

import json
import uuid
from typing import Any

import pytest

from api import release_anchor as ra
from api import release_protocol as rp
from api.release_state import RegisterHead, SecurityState
from tests.release_anchor_support import DB_ID, OTHER_DB_ID, REGISTER_ID, d

pytestmark = pytest.mark.security

SCOPE = ra.AnchorScope("production", "schema-migrator", DB_ID, REGISTER_ID)
RID = "3f1c2a4e-5b6d-4e7f-8a9b-0c1d2e3f4a5b"
RET = "governance-test"


def head(**over: Any) -> ra.RegisterHeadIdentity:
    base: dict[str, Any] = dict(
        scope=SCOPE,
        sequence=3,
        receipt_digest=d("r3"),
        epoch=1,
        security_epoch=2,
        security_state_digest=d("sec"),
        pending_release_id=None,
        pending_authorization_digest=None,
    )
    base.update(over)
    return ra.RegisterHeadIdentity(**base)


def code_of(fn: Any, *a: Any, **k: Any) -> str:
    with pytest.raises(ra.AnchorEvidenceError) as exc:
        fn(*a, **k)
    return exc.value.code


# -- canonical identity ------------------------------------------------------


def test_head_digest_golden_value_is_stable() -> None:
    # Pinned: a change here is a protocol version change, not a refactor.
    assert head().digest == GOLDEN_HEAD
    assert ra.empty_head(SCOPE).digest == GOLDEN_EMPTY


def test_head_digest_matches_independent_specification() -> None:
    """The encoding spec, computed without api.signed_artifacts: domain line,
    then compact JSON with sorted keys and explicit nulls."""
    import hashlib

    spec = (
        '{"database_id":"%s","environment":"production","epoch":1,'
        '"head_version":1,"namespace":"frostgate.release-authority/register-head",'
        '"pending_authorization_digest":null,"pending_release_id":null,'
        '"receipt_digest":"%s","register_id":"%s","security_epoch":2,'
        '"security_state_digest":"%s","sequence":3,"service":"schema-migrator"}'
    ) % (DB_ID, d("r3"), REGISTER_ID, d("sec"))
    expected = hashlib.sha256(b"FG-REGISTER-HEAD/v1\n" + spec.encode()).hexdigest()
    assert head().digest == "sha256:" + expected == GOLDEN_HEAD


def test_head_canonical_encoding_is_key_order_independent() -> None:
    h = head()
    c = h.canonical()
    shuffled = dict(reversed(list(c.items())))
    assert ra.parse_head(shuffled) == h
    assert ra.parse_head(json.loads(json.dumps(c))).digest == h.digest


def test_optional_fields_are_explicit_nulls() -> None:
    c = head().canonical()
    assert c["pending_release_id"] is None and "pending_release_id" in c
    assert ra.empty_head(SCOPE).canonical()["receipt_digest"] is None


@pytest.mark.parametrize(
    "field,value",
    [
        ("environment", "staging"),
        ("service", "other-service"),
        ("database_id", OTHER_DB_ID),
        ("register_id", "synthetic-file:other-register"),
    ],
)
def test_scope_separation_changes_identity(field: str, value: str) -> None:
    other = ra.AnchorScope(**{**SCOPE.canonical(), field: value})
    assert head(scope=other).digest != head().digest
    assert other.key != SCOPE.key


@pytest.mark.parametrize(
    "field,value",
    [
        ("sequence", 4),
        ("receipt_digest", d("other")),
        ("epoch", 2),
        ("security_epoch", 3),
        ("security_state_digest", d("sec2")),
    ],
)
def test_every_state_field_is_bound(field: str, value: Any) -> None:
    assert head(**{field: value}).digest != head().digest


def test_pending_fields_are_bound() -> None:
    a = head(pending_release_id=RID, pending_authorization_digest=d("a"))
    b = head(pending_release_id=RID, pending_authorization_digest=d("b"))
    assert a.digest != b.digest != head().digest


def test_digest_is_domain_separated_from_release_protocol_digests() -> None:
    c = head().canonical()
    assert head().digest not in {rp.digest(k, c) for k in rp.SIGNED_TYPES}


def test_patterns_match_release_protocol_grammar() -> None:
    assert ra.DIGEST_RE.pattern == rp._DIGEST.pattern
    assert ra.IDENT_RE.pattern == rp._IDENT.pattern
    assert ra.UUID_RE is rp.EXECUTED_RELEASE_ID  # one definition


def test_release_ids_are_those_the_canonical_executor_produces() -> None:
    """C2.3B: approvals carry v4 ids (release_protocol grammar); a governed
    trust update uses the executor's deterministic v5 id. Every protocol id
    is accepted, the v5 trust-update id is accepted, nothing else is."""
    import uuid as _uuid

    for _ in range(20):
        v4 = str(_uuid.uuid4())
        assert rp._UUID.match(v4) and ra.UUID_RE.match(v4)
    tu = str(
        _uuid.uuid5(_uuid.NAMESPACE_URL, "fg-trust-update:" + "sha256:" + "a" * 64)
    )
    assert ra.UUID_RE.match(tu) and not rp._UUID.match(tu)
    assert rp.EXECUTED_RELEASE_ID.match(tu)
    for bad in (
        str(_uuid.uuid1()),
        str(_uuid.uuid3(_uuid.NAMESPACE_URL, "x")),
        "00000000-0000-0000-0000-000000000000",
        str(_uuid.uuid4()).upper(),
    ):
        assert not ra.UUID_RE.match(bad), bad


@pytest.mark.parametrize(
    "over",
    [
        {"sequence": -1},
        {"sequence": True},
        {"sequence": 2**62 + 1},
        {"epoch": "1"},
        {"receipt_digest": "sha256:XYZ"},
        {"security_state_digest": None},
        {"pending_release_id": RID},  # half-set pending
        {"pending_authorization_digest": d("a")},
        {"pending_release_id": "not-a-uuid", "pending_authorization_digest": d("a")},
        {"sequence": 0},  # sequence 0 with a receipt
        {"receipt_digest": None},  # sequence > 0 without a receipt
    ],
)
def test_malformed_head_rejected(over: dict[str, Any]) -> None:
    assert code_of(head, **over) == "anchor_evidence_malformed"


@pytest.mark.parametrize(
    "field,value",
    [
        ("environment", ""),
        ("service", "bad service"),
        ("database_id", "db-a"),
        ("register_id", "x" * 200),
    ],
)
def test_malformed_scope_rejected(field: str, value: str) -> None:
    assert (
        code_of(ra.AnchorScope, **{**SCOPE.canonical(), field: value})
        == "anchor_evidence_malformed"
    )


def test_parse_head_rejects_unsupported_version_namespace_and_fields() -> None:
    c = head().canonical()
    assert (
        code_of(ra.parse_head, {**c, "head_version": 2}) == "anchor_unsupported_version"
    )
    assert (
        code_of(ra.parse_head, {**c, "namespace": "x"}) == "anchor_namespace_mismatch"
    )
    assert code_of(ra.parse_head, {**c, "extra": 1}) == "anchor_evidence_malformed"
    missing = dict(c)
    del missing["epoch"]
    assert code_of(ra.parse_head, missing) == "anchor_evidence_malformed"


def test_head_identity_refuses_torn_register_read() -> None:
    rh = RegisterHead(0, None, None, 0, None, 1)
    assert (
        code_of(ra.head_identity, SCOPE, rh, SecurityState(0, (), ()))
        == "anchor_register_read_inconsistent"
    )


def test_head_identity_binds_register_security_digest() -> None:
    sec = SecurityState(1, ({"payload": {"p": 1}},), ())
    h = ra.head_identity(SCOPE, RegisterHead(0, None, None, 0, None, 1), sec)
    assert h.security_state_digest == sec.digest


# -- transitions -------------------------------------------------------------


@pytest.mark.parametrize(
    "kind,fields",
    [
        (ra.RESERVE, {"release_id": RID}),  # missing authorization digest
        (ra.FINALIZE, {"release_id": RID, "authorization_digest": d("a")}),
        (ra.ADVANCE_SECURITY, {}),
        (ra.RECOVER_ACCEPT_RESTORED, {}),
        (ra.GENESIS, {"release_id": RID}),  # forbidden field
        (ra.ADVANCE_SECURITY, {"security_document_digest": d("s"), "release_id": RID}),
        ("delete_everything", {}),
    ],
)
def test_transition_field_rules(kind: str, fields: dict[str, Any]) -> None:
    assert code_of(ra.Transition, kind, **fields) == "anchor_evidence_malformed"


def _reserve(
    prev: ra.RegisterHeadIdentity,
) -> tuple[ra.RegisterHeadIdentity, ra.Transition]:
    cur = head(
        sequence=prev.sequence,
        receipt_digest=prev.receipt_digest,
        pending_release_id=RID,
        pending_authorization_digest=d("auth"),
    )
    return cur, ra.Transition(
        ra.RESERVE, release_id=RID, authorization_digest=d("auth")
    )


def test_transition_validity_binds_operation_to_head() -> None:
    prev = head()
    cur, t = _reserve(prev)
    assert ra.transition_refusal(prev, cur, t) is None
    wrong = ra.Transition(ra.RESERVE, release_id=RID, authorization_digest=d("other"))
    assert ra.transition_refusal(prev, cur, wrong) == "anchor_transition_invalid"
    # finalize must advance exactly one sequence and match the receipt
    fin = head(sequence=4, receipt_digest=d("r4"))
    ft = ra.Transition(
        ra.FINALIZE,
        release_id=RID,
        authorization_digest=d("auth"),
        receipt_digest=d("r4"),
    )
    assert ra.transition_refusal(cur, fin, ft) is None
    assert ra.transition_refusal(cur, head(sequence=5, receipt_digest=d("r4")), ft) == (
        "anchor_transition_invalid"
    )
    # an operation cannot rewrite the security state or epoch
    assert ra.transition_refusal(
        cur, head(sequence=4, receipt_digest=d("r4"), epoch=2), ft
    )


def test_accept_restored_requires_lower_sequence_and_new_epoch() -> None:
    prev = head(sequence=5, receipt_digest=d("r5"))
    t = ra.Transition(
        ra.RECOVER_ACCEPT_RESTORED,
        receipt_digest=d("r3"),
        recovery_authorization_digest=d("rec"),
    )
    ok = head(sequence=3, receipt_digest=d("r3"), epoch=2)
    assert ra.transition_refusal(prev, ok, t) is None
    assert ra.transition_refusal(prev, head(sequence=3, receipt_digest=d("r3")), t)
    assert ra.transition_refusal(
        prev, head(sequence=6, receipt_digest=d("r3"), epoch=2), t
    )


def test_security_never_regresses_through_a_transition() -> None:
    prev = head()
    t = ra.Transition(ra.ADVANCE_SECURITY, security_document_digest=d("doc"))
    assert (
        ra.transition_refusal(
            prev, head(security_epoch=3, security_state_digest=d("s3")), t
        )
        is None
    )
    assert ra.transition_refusal(
        prev, head(security_epoch=1, security_state_digest=d("s1")), t
    )
    assert ra.transition_refusal(prev, head(security_epoch=3), t)  # digest unchanged


def test_genesis_only_for_empty_head() -> None:
    g = ra.Transition(ra.GENESIS)
    assert ra.transition_refusal(None, ra.empty_head(SCOPE), g) is None
    assert ra.transition_refusal(None, head(), g) == "anchor_transition_invalid"
    assert (
        ra.transition_refusal(head(), ra.empty_head(SCOPE), g)
        == "anchor_transition_invalid"
    )


# -- records and chains ------------------------------------------------------


def chain(n_reserve_cycles: int = 2) -> list[ra.AnchorRecord]:
    """genesis, security, then reserve/finalize cycles."""
    out: list[ra.AnchorRecord] = []

    def add(t: ra.Transition, h: ra.RegisterHeadIdentity) -> None:
        prev = out[-1] if out else None
        out.append(
            ra.AnchorRecord(
                scope=SCOPE,
                anchor_sequence=len(out) + 1,
                predecessor_record_digest=prev.digest if prev else None,
                transition=t,
                head=h,
                retention_policy_id=RET,
            )
        )

    h = ra.empty_head(SCOPE)
    add(ra.Transition(ra.GENESIS), h)
    sec = SecurityState(1, ({"payload": {"p": 1}},), ())
    h = ra.RegisterHeadIdentity(SCOPE, 0, None, 0, 1, sec.digest, None, None)
    add(ra.Transition(ra.ADVANCE_SECURITY, security_document_digest=d("p1")), h)
    for i in range(n_reserve_cycles):
        rid = str(uuid.UUID(int=i + 1, version=4))
        a = d(f"a{i}")
        h = ra.RegisterHeadIdentity(
            SCOPE, h.sequence, h.receipt_digest, 0, 1, sec.digest, rid, a
        )
        add(ra.Transition(ra.RESERVE, release_id=rid, authorization_digest=a), h)
        r = d(f"r{i}")
        h = ra.RegisterHeadIdentity(
            SCOPE, h.sequence + 1, r, 0, 1, sec.digest, None, None
        )
        add(
            ra.Transition(
                ra.FINALIZE, release_id=rid, authorization_digest=a, receipt_digest=r
            ),
            h,
        )
    return out


def verify(raw: list[bytes], **k: Any) -> ra.ChainVerification:
    return ra.verify_chain(SCOPE, raw, expected_retention_policy_id=RET, **k)


def test_record_golden_digest_and_round_trip() -> None:
    recs = chain()
    assert recs[0].digest == GOLDEN_GENESIS_RECORD
    for r in recs:
        assert ra.parse_record(r.encode()) == r


def test_valid_chain_verifies() -> None:
    recs = chain()
    v = verify([r.encode() for r in recs])
    assert v.status == ra.CHAIN_VALID and v.latest == recs[-1]
    assert verify([]).status == ra.CHAIN_EMPTY


def _mutate(raw: bytes, fn: Any) -> bytes:
    obj = json.loads(raw)
    fn(obj)
    from api.signed_artifacts import canonical_json

    return canonical_json(obj)


@pytest.mark.parametrize(
    "index,mutation,code",
    [
        (2, lambda o: o["head"].__setitem__("epoch", 5), "anchor_head_digest_mismatch"),
        (
            2,
            lambda o: o.__setitem__("predecessor_record_digest", d("x")),
            "anchor_chain_broken",
        ),
        (2, lambda o: o.__setitem__("anchor_sequence", 9), "anchor_sequence_gap"),
        (
            2,
            lambda o: o.__setitem__("retention_policy_id", "other"),
            "anchor_retention_mismatch",
        ),
        (2, lambda o: o.__setitem__("record_version", 2), "anchor_unsupported_version"),
        (2, lambda o: o.__setitem__("namespace", "x"), "anchor_namespace_mismatch"),
        (2, lambda o: o.__setitem__("extra", 1), "anchor_evidence_malformed"),
        (
            3,
            lambda o: o["transition"].__setitem__("receipt_digest", d("forged")),
            "anchor_transition_invalid",
        ),
    ],
)
def test_tampered_record_invalidates_chain(
    index: int, mutation: Any, code: str
) -> None:
    raw = [r.encode() for r in chain()]
    raw[index] = _mutate(raw[index], mutation)
    v = verify(raw)
    assert v.status in (ra.CHAIN_INVALID, ra.CHAIN_UNSUPPORTED)
    assert v.reason == code
    assert v.records == ()


def test_scope_substitution_is_detected() -> None:
    raw = [r.encode() for r in chain()]
    other = ra.AnchorScope("production", "schema-migrator", OTHER_DB_ID, REGISTER_ID)
    v = ra.verify_chain(other, raw, expected_retention_policy_id=RET)
    assert v.reason == "anchor_scope_mismatch"


def test_deleted_or_reordered_record_is_detected() -> None:
    raw = [r.encode() for r in chain()]
    assert verify(raw[:2] + raw[3:]).reason == "anchor_sequence_gap"
    assert verify([raw[1], raw[0]] + raw[2:]).reason == "anchor_sequence_gap"
    assert verify(raw[1:]).reason == "anchor_sequence_gap"


def test_non_canonical_and_non_strict_encodings_rejected() -> None:
    r = chain()[0]
    pretty = json.dumps(r.canonical(), indent=2).encode()
    assert code_of(ra.parse_record, pretty) == "anchor_evidence_malformed"
    dup = r.encode()[:-1] + b',"anchor_sequence":1}'
    assert code_of(ra.parse_record, dup) == "anchor_evidence_malformed"
    assert code_of(ra.parse_record, b"[]") == "anchor_evidence_malformed"
    assert code_of(ra.parse_record, b"\xff") == "anchor_evidence_malformed"


def test_history_bound_is_enforced() -> None:
    raw = [r.encode() for r in chain()]
    assert verify(raw, max_records=len(raw) - 1).status == ra.CHAIN_EXCEEDS_BOUND
    assert code_of(verify, raw, max_records=0) == "anchor_misconfigured"


def test_genesis_must_be_first_and_only_first() -> None:
    assert (
        code_of(
            ra.AnchorRecord,
            SCOPE,
            2,
            d("p"),
            ra.Transition(ra.GENESIS),
            ra.empty_head(SCOPE),
            RET,
        )
        == "anchor_transition_invalid"
    )


GOLDEN_HEAD = "sha256:f6f49769097265ade207d720b5743a96e6a3da923f89c07b172b32ee37833612"
GOLDEN_EMPTY = "sha256:c6648394d884fa88185056714471d129f1a2c008b1f765ca2c966f599d81b605"
GOLDEN_GENESIS_RECORD = (
    "sha256:160ae78627d212794fdd5d81aa9954b471442547ddad3338c00a2f25de3fbc53"
)
