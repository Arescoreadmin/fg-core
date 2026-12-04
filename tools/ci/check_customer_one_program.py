#!/usr/bin/env python3
"""Customer One program integrity validator and next-work selector.

FG-CUSTOMER-ONE-ROADMAP-001 — program FG-CUSTOMER-ONE-001.

Validates customer_one/customer_one_program.yaml and
customer_one/customer_one_gap_register.json against
customer_one/roadmap_authority.yaml, which remains the only work-authorization
gate (tools/ci/check_customer_one_roadmap.py). Enforces: unique gap IDs, known
and acyclic dependencies, no silent gap removal (--base), no unsupported PASS
or acceptance transition, no completion without evidence, no production
acceptance without production evidence, no commercial GO while a mandatory
requirement is unresolved, no hidden scope exclusion, no security waiver
through prioritization, no invented findings before the audit, and a single
canonical execution state.

FG-C1-AUDIT-ACCEPTANCE-AUTHORITY-001 adds: a gap is AUTHORIZED only while its
directive is in next_sequence, and the program's proposed implementation
roadmap (planning only) agrees with the authority, has known and acyclic
dependencies, and places every gap.

--next prints the deterministically selected next directive as a PROPOSAL for
founder approval. It never creates a branch, PR or authorization.

Usage:
    python tools/ci/check_customer_one_program.py            # validate
    python tools/ci/check_customer_one_program.py --base origin/main
    python tools/ci/check_customer_one_program.py --next

Exit codes: 0 valid (or proposal printed); 1 violations or unreadable inputs.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import yaml

REPO = Path(__file__).resolve().parents[2]
PROGRAM = "customer_one/customer_one_program.yaml"
REGISTER = "customer_one/customer_one_gap_register.json"
AUTHORITY = "customer_one/roadmap_authority.yaml"

PHASE_IDS = [f"C1-{i:02d}" for i in range(12)]
MATURITY = [
    "MISSING",
    "DEFINED",
    "IMPLEMENTED",
    "TESTED",
    "INTEGRATED",
    "VERIFIED_END_TO_END",
    "PRODUCTION_ACCEPTED",
]
PRIORITIES = ["P0", "P1", "P2", "P3", "P4"]
LIFECYCLE = [
    "DISCOVERED",
    "TRIAGED",
    "AUTHORIZED",
    "IMPLEMENTING",
    "PR_OPEN",
    "MERGED",
    "INDEPENDENT_VALIDATION_PENDING",
    "ACCEPTED",
    "PRODUCTION_ACCEPTANCE_PENDING",
    "PRODUCTION_ACCEPTED",
    "COMMERCIAL_ACCEPTED",
]
STREAMS = [f"A{i:02d}" for i in range(1, 10)]
PHASE_STATES = {
    "NOT_STARTED",
    "REGISTERED",
    "IN_PROGRESS",
    "BLOCKED",
    "COMPLETE",
    "ACCEPTED",
}
DONE_PHASE = {"COMPLETE", "ACCEPTED"}
OUTCOMES = {
    "EFFECTIVE",
    "PARTIALLY_EFFECTIVE",
    "INEFFECTIVE",
    "NOT_IMPLEMENTED",
    "NOT_VERIFIED",
    "JUSTIFIED_NOT_APPLICABLE",
}
IMPACT = ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
EFFORT = ["XS", "S", "M", "L", "XL", "UNKNOWN"]
ROI = ["HIGH", "MEDIUM", "LOW", "UNKNOWN"]
GAP_ID = re.compile(r"^C1-GAP-[0-9]{4}$")
IMPLEMENTED_STATES = set(LIFECYCLE[LIFECYCLE.index("MERGED") :])
ACCEPTED_STATES = set(LIFECYCLE[LIFECYCLE.index("ACCEPTED") :])
SATISFIED_STATES = (
    ACCEPTED_STATES  # a dependency is met only when independently accepted
)


def _empty(v: Any) -> bool:
    return v is None or v == "" or v == [] or v == {}


def _cycle(edges: dict[str, list[str]]) -> list[str] | None:
    """Return one dependency cycle (as a path) or None."""
    state: dict[str, int] = {}
    stack: list[str] = []

    def visit(n: str) -> list[str] | None:
        state[n] = 1
        stack.append(n)
        for m in edges.get(n, []):
            if m not in edges:
                continue
            if state.get(m) == 1:
                return stack[stack.index(m) :] + [m]
            if state.get(m) is None:
                found = visit(m)
                if found:
                    return found
        stack.pop()
        state[n] = 2
        return None

    for n in sorted(edges):
        if state.get(n) is None:
            found = visit(n)
            if found:
                return found
    return None


def _authority_ids(authority: dict) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for section in ("next_sequence", "blocked", "deferred", "completed"):
        out[section] = {
            e["id"]
            for e in authority.get(section, []) or []
            if isinstance(e, dict) and "id" in e
        }
    return out


def validate(
    program: dict,
    register: dict,
    authority: dict,
    base_register: dict | None = None,
) -> list[str]:
    errs: list[str] = []
    e = errs.append

    # ---------------------------------------------------------------- program
    if program.get("program_id") != "FG-CUSTOMER-ONE-001":
        e("program: program_id must be FG-CUSTOMER-ONE-001")
    if [m.get("id") for m in program.get("maturity_levels", [])] != MATURITY:
        e("program: maturity_levels must be exactly " + ", ".join(MATURITY))
    if [p.get("id") for p in program.get("priorities", [])] != PRIORITIES:
        e("program: priorities must be exactly P0..P4")
    if [s.get("state") for s in program.get("lifecycle", [])] != LIFECYCLE:
        e("program: lifecycle states must match the registered progression")
    if [s.get("id") for s in program.get("audit", {}).get("streams", [])] != STREAMS:
        e("program: audit streams must be exactly A01..A09")

    phases = {p.get("id"): p for p in program.get("phases", [])}
    if sorted(phases) != PHASE_IDS or len(program.get("phases", [])) != len(PHASE_IDS):
        e("program: phases must be exactly C1-00..C1-11, each once")
    for pid, p in phases.items():
        if p.get("state") not in PHASE_STATES:
            e(f"program: phase {pid} has invalid state {p.get('state')!r}")
        for d in p.get("depends_on", []) or []:
            if d not in phases:
                e(f"program: phase {pid} depends on unknown phase {d}")
        if p.get("state") in DONE_PHASE:
            if _empty(p.get("evidence")):
                e(f"program: phase {pid} is {p['state']} without evidence")
            for d in p.get("depends_on", []) or []:
                if phases.get(d, {}).get("state") not in DONE_PHASE:
                    e(
                        f"program: phase {pid} is {p['state']} but dependency {d} is not complete"
                    )
    cyc = _cycle(
        {pid: list(p.get("depends_on", []) or []) for pid, p in phases.items()}
    )
    if cyc:
        e("program: phase dependency cycle " + " -> ".join(cyc))

    # ------------------------------------------------------- authority binding
    ids = _authority_ids(authority)
    known_authority = set().union(*ids.values()) if ids else set()
    if authority.get("customer_one_program") != PROGRAM:
        e(
            f"authority: roadmap_authority.yaml must reference the program at customer_one_program: {PROGRAM}"
        )
    audit_id = program.get("audit", {}).get("directive")
    if audit_id not in ids.get("next_sequence", set()) | ids.get("completed", set()):
        e(
            f"authority: master audit {audit_id} must be registered in next_sequence (or completed)"
        )
    level2: dict[str, Any] = next(
        (p for p in authority.get("precedence", []) if p.get("level") == 2), {}
    )
    if PROGRAM not in (level2.get("sources") or []):
        e("authority: precedence level 2 must list the program file")
    for key in ("execution_state", "execution_state_file", "current_phase"):
        if key in program:
            e(f"program: must not hold a competing execution state ({key})")

    # ---------------------------------------------------------------- register
    status = register.get("audit_status")
    if status not in {"UNAUDITED", "IN_PROGRESS", "AUDITED"}:
        e(f"register: invalid audit_status {status!r}")
    gaps = register.get("gaps", []) or []
    retired = register.get("retired_gaps", []) or []
    caps = register.get("capability_matrix", []) or []
    cov = register.get("coverage", {}) or {}
    if status == "UNAUDITED" and (gaps or caps or any(cov.get(k) for k in cov)):
        e(
            "register: UNAUDITED baseline must not contain gaps, capabilities or coverage (no invented findings)"
        )

    required = register.get("gap_schema", {}).get("required_fields", [])
    gap_ids: list[str] = [g.get("id") for g in gaps]
    retired_ids = [r.get("id") for r in retired]
    for dup in sorted(
        {i for i in gap_ids + retired_ids if (gap_ids + retired_ids).count(i) > 1}
    ):
        e(f"register: duplicate gap id {dup}")
    for r in retired:
        if _empty(r.get("reason")):
            e(f"register: retired gap {r.get('id')} needs a reason")

    known_deps = set(gap_ids) | set(phases) | known_authority
    for g in gaps:
        gid = g.get("id", "?")
        missing = [f for f in required if f not in g]
        if missing:
            e(f"{gid}: missing fields {missing}")
        if not GAP_ID.match(str(gid)):
            e(f"{gid}: id does not match C1-GAP-####")
        if g.get("program_id") != "FG-CUSTOMER-ONE-001":
            e(f"{gid}: program_id must be FG-CUSTOMER-ONE-001")
        checks = [
            ("audit_stream", STREAMS),
            ("milestone", PHASE_IDS),
            ("capability_state", MATURITY),
            ("priority", PRIORITIES),
            ("status", LIFECYCLE),
            ("security_impact", IMPACT),
            ("customer_impact", IMPACT),
            ("estimated_effort", EFFORT),
            (
                "independent_acceptance_status",
                ["NOT_STARTED", "PENDING", "ACCEPTED", "REJECTED"],
            ),
            (
                "production_acceptance_status",
                ["NOT_APPLICABLE", "NOT_STARTED", "PENDING", "ACCEPTED", "REJECTED"],
            ),
            (
                "scope_disposition",
                [
                    "IN_SCOPE",
                    "DEFERRED_WITH_FOUNDER_DECISION",
                    "JUSTIFIED_NOT_APPLICABLE",
                ],
            ),
        ]
        for field, allowed in checks:
            if field in g and g[field] not in allowed:
                e(f"{gid}: invalid {field} {g[field]!r}")
        if "expected_roi" in g and g["expected_roi"] not in ROI:
            e(f"{gid}: invalid expected_roi {g['expected_roi']!r}")
        for d in g.get("dependencies", []) or []:
            if d not in known_deps:
                e(f"{gid}: unknown dependency {d}")
        if _empty(g.get("source_evidence")):
            e(f"{gid}: a gap needs source evidence (no invented findings)")

        st = g.get("status")
        if st in IMPLEMENTED_STATES:
            if _empty(g.get("assigned_pr")):
                e(f"{gid}: {st} without assigned_pr")
            if _empty(g.get("required_evidence")):
                e(f"{gid}: {st} without required evidence")
        if st in ACCEPTED_STATES:
            if g.get("independent_acceptance_status") != "ACCEPTED" or _empty(
                g.get("independent_acceptance_evidence")
            ):
                e(
                    f"{gid}: {st} requires independent acceptance with evidence (merging never closes a gap)"
                )
        if (
            g.get("independent_acceptance_status") == "ACCEPTED"
            and st not in ACCEPTED_STATES
        ):
            e(f"{gid}: independently accepted but status {st}")
        if (
            st == "PRODUCTION_ACCEPTED"
            or g.get("production_acceptance_status") == "ACCEPTED"
        ):
            if g.get("production_acceptance_status") != "ACCEPTED" or _empty(
                g.get("production_evidence")
            ):
                e(f"{gid}: production acceptance requires production-specific evidence")
        if (
            g.get("capability_state") == "PRODUCTION_ACCEPTED"
            and g.get("production_acceptance_status") != "ACCEPTED"
        ):
            e(f"{gid}: capability PRODUCTION_ACCEPTED without production acceptance")
        if (
            st == "COMMERCIAL_ACCEPTED"
            and phases.get("C1-09", {}).get("state") != "ACCEPTED"
        ):
            e(f"{gid}: COMMERCIAL_ACCEPTED only through phase C1-09")

        if g.get("security_blocker") is True and g.get("priority") != "P0":
            e(f"{gid}: security blocker must be P0 (no waiver through prioritization)")
        disp = g.get("scope_disposition")
        if disp == "DEFERRED_WITH_FOUNDER_DECISION" and _empty(
            g.get("founder_decision_ref")
        ):
            e(f"{gid}: deferral requires founder_decision_ref")
        if (
            g.get("priority") in {"P0", "P1"}
            and disp not in {None, "IN_SCOPE"}
            and _empty(g.get("founder_decision_ref"))
        ):
            e(
                f"{gid}: mandatory ({g.get('priority')}) scope exclusion requires founder_decision_ref"
            )
        if disp == "JUSTIFIED_NOT_APPLICABLE" and _empty(g.get("applicable_scope")):
            e(
                f"{gid}: not-applicable disposition requires an applicability rule (applicable_scope)"
            )

        if st == "AUTHORIZED" and g.get("assigned_directive") not in (
            ids.get("next_sequence", set()) | ids.get("completed", set())
        ):
            e(
                f"{gid}: AUTHORIZED but assigned_directive {g.get('assigned_directive')!r} is not in roadmap_authority.yaml next_sequence"
            )

    cyc = _cycle(
        {
            g.get("id"): [d for d in g.get("dependencies", []) or [] if d in gap_ids]
            for g in gaps
        }
    )
    if cyc:
        e("register: gap dependency cycle " + " -> ".join(cyc))
    _validate_roadmap(program, gaps, ids, e)

    for section, rows in cov.items():
        for row in rows or []:
            o = row.get("outcome")
            rid = row.get("id", "?")
            if o not in OUTCOMES:
                e(f"coverage {section} {rid}: invalid outcome {o!r}")
            if o in {"EFFECTIVE", "PARTIALLY_EFFECTIVE"} and _empty(
                row.get("evidence")
            ):
                e(
                    f"coverage {section} {rid}: {o} without evidence (missing evidence never passes)"
                )
            if o == "JUSTIFIED_NOT_APPLICABLE" and _empty(
                row.get("applicability_rule")
            ):
                e(
                    f"coverage {section} {rid}: exclusion without a documented applicability rule"
                )
    for c in caps:
        lvl = c.get("maturity")
        if lvl not in MATURITY:
            e(f"capability {c.get('id', '?')}: invalid maturity {lvl!r}")
        elif MATURITY.index(lvl) >= MATURITY.index("TESTED") and _empty(
            c.get("evidence")
        ):
            e(f"capability {c.get('id', '?')}: {lvl} requires execution evidence")
        if lvl == "PRODUCTION_ACCEPTED" and _empty(c.get("production_evidence")):
            e(
                f"capability {c.get('id', '?')}: PRODUCTION_ACCEPTED requires production evidence"
            )

    # -------------------------------------------------- silent removal (--base)
    if base_register is not None:
        before = {g.get("id") for g in base_register.get("gaps", []) or []} | {
            r.get("id") for r in base_register.get("retired_gaps", []) or []
        }
        now = set(gap_ids) | set(retired_ids)
        for gid in sorted(before - now):
            e(f"register: gap {gid} removed silently (retire it with a reason instead)")

    # ------------------------------------------------------- commercial gate
    gate = program.get("readiness_reporting", {}).get("commercial_gate", {})
    if gate.get("verdict") not in {"NO_GO", "GO"}:
        e("program: commercial_gate verdict must be NO_GO or GO")
    if gate.get("verdict") == "GO":
        if status != "AUDITED":
            e("commercial gate: GO requires a completed master audit")
        if phases.get("C1-01", {}).get("state") not in DONE_PHASE:
            e("commercial gate: GO requires C1-01 production security containment")
        if phases.get("C1-09", {}).get("state") != "ACCEPTED":
            e("commercial gate: GO requires C1-09 independent commercial acceptance")
        for g in gaps:
            mandatory = g.get("priority") in {"P0", "P1"}
            resolved = g.get("status") in ACCEPTED_STATES or (
                g.get("scope_disposition")
                in {"DEFERRED_WITH_FOUNDER_DECISION", "JUSTIFIED_NOT_APPLICABLE"}
                and not _empty(g.get("founder_decision_ref"))
                and g.get("priority") != "P0"
            )
            if mandatory and not resolved:
                e(f"commercial gate: GO with unresolved mandatory gap {g.get('id')}")
    readiness = program.get("readiness_reporting", {})
    if readiness.get("status") == "NOT_ASSESSED" and any(
        isinstance(d, dict) and any(isinstance(v, (int, float)) for v in d.values())
        for d in readiness.get("dimensions", [])
    ):
        e("program: readiness values reported before assessment")
    return errs


def _validate_roadmap(
    program: dict, gaps: list[dict], ids: dict[str, set[str]], e: Any
) -> None:
    """Proposed implementation roadmap: planning only, never authorization."""
    rm = program.get("implementation_roadmap")
    if rm is None:
        return
    authorized = ids.get("next_sequence", set()) | ids.get("completed", set())
    gap_by_id: dict[str, dict] = {str(g.get("id")): g for g in gaps}
    decisions = {d.get("id") for d in rm.get("founder_decisions", []) or []}
    directives = rm.get("proposed_directives", []) or []
    refs = [d.get("ref") for d in directives]
    for dup in sorted({r for r in refs if refs.count(r) > 1}):
        e(f"roadmap: duplicate directive ref {dup}")
    planned: set[str] = set()
    for d in directives:
        ref, did = d.get("ref"), d.get("id")
        if (d.get("status") == "AUTHORIZED") != (did in authorized):
            e(
                f"roadmap: {ref} {did} status {d.get('status')} disagrees with roadmap_authority.yaml (authorized only through next_sequence)"
            )
        for dep in d.get("depends_on", []) or []:
            if dep not in refs:
                e(f"roadmap: {ref} depends on unknown directive {dep}")
        for fd in d.get("founder_decisions", []) or []:
            if fd not in decisions:
                e(f"roadmap: {ref} references unknown founder decision {fd}")
        if _empty(d.get("source_gaps")):
            e(f"roadmap: {ref} has no source gap")
        for gid in d.get("source_gaps", []) or []:
            if gid not in gap_by_id:
                e(f"roadmap: {ref} references unknown gap {gid}")
            elif _empty(gap_by_id[gid].get("acceptance_criteria")):
                e(f"roadmap: {ref} source gap {gid} has no acceptance criteria")
            planned.add(gid)
    cyc = _cycle(
        {d.get("ref"): list(d.get("depends_on", []) or []) for d in directives}
    )
    if cyc:
        e("roadmap: directive dependency cycle " + " -> ".join(cyc))
    for item in rm.get("operational_items", []) or []:
        if item.get("id") not in _authority_sections(ids, "blocked", "next_sequence"):
            e(
                f"roadmap: operational item {item.get('id')} must be registered in roadmap_authority.yaml"
            )
        planned.update(item.get("source_gaps", []) or [])
    for item in rm.get("authority_work", []) or []:
        planned.update(item.get("source_gaps", []) or [])
    for item in rm.get("founder_only_gaps", []) or []:
        planned.add(item.get("gap"))
    for item in rm.get("unscheduled_gaps", []) or []:
        g = gap_by_id.get(item.get("gap"), {})
        if g.get("priority") in {"P0", "P1"} and _empty(g.get("founder_decision_ref")):
            e(
                f"roadmap: mandatory gap {item.get('gap')} left unscheduled without a founder decision"
            )
        planned.add(item.get("gap"))
    for gid in sorted(set(gap_by_id) - planned):
        e(f"roadmap: gap {gid} is not placed in the implementation roadmap")


def _authority_sections(ids: dict[str, set[str]], *sections: str) -> set[str]:
    return set().union(*(ids.get(s, set()) for s in sections))


_RANK = {p: i for i, p in enumerate(PRIORITIES)}


def select_next(program: dict, register: dict, authority: dict) -> list[dict]:
    """Deterministic, proposal-only ordering of executable next work."""
    ids = _authority_ids(authority)
    phases = {p["id"]: p for p in program.get("phases", [])}
    gaps = {g["id"]: g for g in register.get("gaps", []) or []}
    out: list[dict] = []
    for r in program.get("selection", {}).get("active_emergency_repairs", []) or []:
        if r.get("id") not in ids["completed"]:
            out.append(
                {
                    "kind": "EMERGENCY_REPAIR",
                    "id": r["id"],
                    "pr": r.get("pr"),
                    "note": r.get("note", ""),
                }
            )
    audit_id = program.get("audit", {}).get("directive")
    if audit_id and audit_id not in ids["completed"]:
        out.append(
            {
                "kind": "AUDIT",
                "id": audit_id,
                "milestone": "C1-02",
                "authorized": audit_id in ids["next_sequence"],
                "source_gaps": [],
            }
        )

    def satisfied(d: str) -> bool:
        if d in gaps:
            return gaps[d].get("status") in SATISFIED_STATES
        if d in phases:
            return phases[d].get("state") in DONE_PHASE
        return d in ids["completed"]

    eligible = [
        g
        for g in gaps.values()
        if g.get("status") in {"TRIAGED", "AUTHORIZED"}
        and g.get("scope_disposition", "IN_SCOPE") == "IN_SCOPE"
        and all(satisfied(d) for d in g.get("dependencies", []) or [])
    ]
    eligible.sort(
        key=lambda g: (
            0 if g.get("security_blocker") else 1,
            _RANK.get(g.get("priority"), 9),
            0 if g.get("commercial_blocker") else 1,
            -IMPACT.index(g.get("security_impact", "NONE"))
            if g.get("security_impact") in IMPACT
            else 0,
            -IMPACT.index(g.get("customer_impact", "NONE"))
            if g.get("customer_impact") in IMPACT
            else 0,
            ROI.index(g.get("expected_roi", "UNKNOWN"))
            if g.get("expected_roi") in ROI
            else len(ROI),
            EFFORT.index(g.get("estimated_effort", "UNKNOWN"))
            if g.get("estimated_effort") in EFFORT
            else len(EFFORT),
            g["id"],
        )
    )
    for g in eligible:
        out.append(
            {
                "kind": "GAP",
                "id": g.get("assigned_directive")
                or f"(directive to be drafted for {g['id']})",
                "milestone": g.get("milestone"),
                "source_gaps": [g["id"]],
                "priority": g.get("priority"),
            }
        )
    return out


def _load(repo: Path) -> tuple[dict, dict, dict]:
    program = yaml.safe_load((repo / PROGRAM).read_text())
    register = json.loads((repo / REGISTER).read_text())
    authority = yaml.safe_load((repo / AUTHORITY).read_text())
    for name, obj in ((PROGRAM, program), (REGISTER, register), (AUTHORITY, authority)):
        if not isinstance(obj, dict):
            raise ValueError(f"{name} must be a mapping")
    return program, register, authority


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", type=Path, default=REPO)
    ap.add_argument("--base", help="git ref whose gap register must not lose gap IDs")
    ap.add_argument(
        "--next", action="store_true", help="print the proposed next directive"
    )
    args = ap.parse_args(argv)
    try:
        program, register, authority = _load(args.repo)
    except Exception as exc:  # noqa: BLE001 - report any unreadable input
        print(f"customer-one program: FAILED\n - unreadable inputs: {exc}")
        return 1
    base = None
    if args.base:
        shown = subprocess.run(
            ["git", "show", f"{args.base}:{REGISTER}"],
            cwd=args.repo,
            capture_output=True,
            text=True,
        )
        if shown.returncode == 0:
            base = json.loads(shown.stdout)
    errs = validate(program, register, authority, base)
    if errs:
        print("customer-one program: FAILED")
        for x in errs:
            print(f" - {x}")
        return 1
    if args.next:
        proposals = select_next(program, register, authority)
        print(
            "PROPOSED next work (founder approval required; nothing is created or authorized):"
        )
        for i, p in enumerate(proposals, 1):
            print(f" {i}. {json.dumps(p, sort_keys=True)}")
        return 0
    print(
        f"customer-one program: OK (audit_status={register.get('audit_status')}, "
        f"gaps={len(register.get('gaps', []))}, commercial_gate="
        f"{program.get('readiness_reporting', {}).get('commercial_gate', {}).get('verdict')})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
