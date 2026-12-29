"""Offline two-layer verifier for Agentic-Soc exported forensic JSON bundles (stdlib only)."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


def _canonical_sha256(obj: dict[str, Any]) -> str:
    encoded = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _compute_entry_hash(entry: dict[str, Any]) -> str:
    canonical = json.dumps(
        {
            "seq_marker": entry["id"],
            "id": entry["id"],
            "tenant_id": entry["tenant_id"],
            "run_id": entry.get("run_id"),
            "case_id": entry.get("case_id"),
            "event_type": entry["event_type"],
            "actor": entry["actor"],
            "payload": entry.get("payload") or {},
            "prev_hash": entry["prev_hash"],
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_bundle(bundle: dict[str, Any]) -> tuple[bool, list[str]]:
    errors: list[str] = []
    if "bundle_sha256" not in bundle:
        return False, ["Missing bundle_sha256 digest."]

    recorded_digest = bundle["bundle_sha256"]
    payload = {k: v for k, v in bundle.items() if k != "bundle_sha256"}
    recomputed_digest = _canonical_sha256(payload)
    if recorded_digest != recomputed_digest:
        errors.append(
            f"Layer 1 FAILED: bundle_sha256 mismatch (expected {recorded_digest}, got {recomputed_digest})."
        )

    chain = bundle.get("tenant_ledger_chain")
    if not isinstance(chain, list):
        errors.append("Layer 2 FAILED: tenant_ledger_chain is missing or not a list.")
        return False, errors

    verified_by_id: dict[str, dict[str, Any]] = {}
    expected_prev = GENESIS_HASH
    for entry in chain:
        if entry.get("prev_hash") != expected_prev:
            errors.append(
                f"Layer 2 FAILED: prev_hash broken at seq={entry.get('seq')} id={entry.get('id')}."
            )
            break
        recomputed_entry = _compute_entry_hash(entry)
        if entry.get("entry_hash") != recomputed_entry:
            errors.append(
                f"Layer 2 FAILED: entry_hash tampered at seq={entry.get('seq')} id={entry.get('id')}."
            )
            break
        verified_by_id[entry["id"]] = entry
        expected_prev = entry["entry_hash"]

    case_ledger = bundle.get("case_ledger") or []
    for entry in case_ledger:
        matched = verified_by_id.get(entry.get("id"))
        if matched is None:
            errors.append(f"Layer 2 FAILED: case_ledger entry {entry.get('id')} absent from verified chain.")
        elif matched != entry:
            errors.append(f"Layer 2 FAILED: case_ledger entry {entry.get('id')} differs from verified chain.")

    return len(errors) == 0, errors


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("Usage: python3 tools/verify_bundle.py <case-bundle.json>", file=sys.stderr)
        return 2
    path = Path(argv[1])
    bundle = json.loads(path.read_text(encoding="utf-8"))
    ok, errors = verify_bundle(bundle)
    if ok:
        print(
            f"VALID: bundle_sha256={bundle['bundle_sha256']} "
            f"chain_entries={len(bundle.get('tenant_ledger_chain', []))}"
        )
        return 0
    for err in errors:
        print(err, file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
