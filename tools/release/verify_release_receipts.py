#!/usr/bin/env python3
"""Offline verification of FrostGate release receipts (FG-PRODUCTION-RELEASE-AUTHORITY-001B, 001B.1).

usage: verify_release_receipts.py --receipts EXPORT.json --policy P1.json [--policy P2.json ...]
           --root-fingerprints FP[,FP...] [--approval A.json ...] [--register-head sha256:...]
           [--revocation R.json ...] [--attestation RECEIPT_DIGEST=ATT.json ...]
           [--expect-environment ENV]

EXPORT.json is the output of ``python -m api.schema_migrator --export-receipts``.
Needs no database access. Prints one JSON verdict; exit 0 verified, 1 refused.
The verdict reports each claim separately (001B.1): structure, digest
integrity, chain continuity, approval authenticity (under each approval's own
policy version and the supplied revocation history), execution
authentication (dedicated execution_attest attestations only; receipts are
unsigned digest chains), external head binding, and never current authority.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from api.release_protocol import (
    ReleaseAuthorityError,
    load_document,
    verify_receipt_chain,
)  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--receipts", required=True)
    ap.add_argument("--policy", action="append", required=True)
    ap.add_argument("--root-fingerprints", required=True)
    ap.add_argument("--approval", action="append", default=[])
    ap.add_argument("--register-head")
    ap.add_argument("--revocation", action="append", default=[])
    ap.add_argument("--attestation", action="append", default=[])
    ap.add_argument("--expect-environment")
    a = ap.parse_args(argv)
    try:
        export = json.loads(Path(a.receipts).read_text())
        receipts = export["receipts"] if isinstance(export, dict) else export
        approvals = {}
        for path in a.approval:
            doc = load_document(path)
            approvals[doc["payload"]["release_id"]] = doc
        verdict = verify_receipt_chain(
            receipts,
            policy_chain=[load_document(p) for p in a.policy],
            pinned_root_fingerprints=frozenset(
                x.strip().lower() for x in a.root_fingerprints.split(",") if x.strip()
            ),
            approvals=approvals,
            register_head_digest=a.register_head,
            revocations=[load_document(p) for p in a.revocation]
            if a.revocation
            else None,
            attestations={
                item.partition("=")[0]: load_document(item.partition("=")[2])
                for item in a.attestation
            },
            expect_environment=a.expect_environment,
        )
    except ReleaseAuthorityError as exc:
        print(json.dumps({"verified": False, "code": exc.code}))
        return 1
    except (KeyError, ValueError, OSError):
        print(json.dumps({"verified": False, "code": "receipt_invalid"}))
        return 1
    print(json.dumps(verdict, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
