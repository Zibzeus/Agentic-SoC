"""Offline 3-layer verifier for Agentic-Soc forensic JSON bundles (SHA-256/SHA3-512, ledger chain, ML-DSA-65)."""

from __future__ import annotations

import base64
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64
_NON_PAYLOAD_FIELDS = frozenset({"bundle_sha256", "bundle_sha3_512", "pqc_signature"})


def _canonical_hashes(obj: dict[str, Any]) -> tuple[str, str]:
    encoded = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest(), hashlib.sha3_512(encoded).hexdigest()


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


def _openssl_supports_ml_dsa() -> bool:
    exe = shutil.which("openssl")
    if not exe:
        return False
    proc = subprocess.run([exe, "list", "-public-key-algorithms"], capture_output=True, text=True, check=False)
    return "ML-DSA-65" in (proc.stdout or "")


def _verify_pqc_signature(bundle: dict[str, Any]) -> tuple[bool, str | None]:
    pqc_sig = bundle.get("pqc_signature")
    if not pqc_sig:
        return True, None
    if pqc_sig.get("alg") != "ML-DSA-65":
        return False, f"Layer 3 FAILED: unsupported PQC signature algorithm '{pqc_sig.get('alg')}'."
    if not _openssl_supports_ml_dsa():
        return False, "Layer 3 UNAVAILABLE: local OpenSSL lacks ML-DSA-65 (requires OpenSSL 3.5+)."

    digest_256 = bundle.get("bundle_sha256", "")
    digest_3_512 = bundle.get("bundle_sha3_512", "")
    message = f"agentic-soc-bundle:v1:{digest_256}:{digest_3_512}".encode()
    try:
        sig_bytes = base64.b64decode(pqc_sig.get("signature_b64", ""), validate=True)
    except ValueError:
        return False, "Layer 3 FAILED: invalid base64 in pqc_signature.signature_b64."

    with tempfile.TemporaryDirectory() as td:
        pub_file = Path(td) / "pub.pem"
        msg_file = Path(td) / "msg.bin"
        sig_file = Path(td) / "msg.sig"
        pub_file.write_text(str(pqc_sig.get("public_key_pem", "")), encoding="utf-8")
        msg_file.write_bytes(message)
        sig_file.write_bytes(sig_bytes)
        proc = subprocess.run(
            [
                shutil.which("openssl") or "openssl",
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                str(pub_file),
                "-rawin",
                "-in",
                str(msg_file),
                "-sigfile",
                str(sig_file),
            ],
            capture_output=True,
            timeout=15,
            check=False,
        )
        if proc.returncode != 0:
            return False, "Layer 3 FAILED: ML-DSA-65 signature verification failed."
    return True, None


def verify_bundle(bundle: dict[str, Any]) -> tuple[bool, list[str]]:
    errors: list[str] = []
    if "bundle_sha256" not in bundle:
        return False, ["Missing bundle_sha256 digest."]

    payload = {k: v for k, v in bundle.items() if k not in _NON_PAYLOAD_FIELDS}
    recomputed_256, recomputed_3_512 = _canonical_hashes(payload)
    if bundle["bundle_sha256"] != recomputed_256:
        errors.append(
            f"Layer 1 FAILED: bundle_sha256 mismatch (expected {bundle['bundle_sha256']}, got {recomputed_256})."
        )
    if "bundle_sha3_512" in bundle and bundle["bundle_sha3_512"] != recomputed_3_512:
        errors.append(
            f"Layer 1 FAILED: bundle_sha3_512 mismatch (expected {bundle['bundle_sha3_512']}, got {recomputed_3_512})."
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

    pqc_ok, pqc_err = _verify_pqc_signature(bundle)
    if not pqc_ok and pqc_err:
        errors.append(pqc_err)

    return len(errors) == 0, errors


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("Usage: python3 tools/verify_bundle.py <case-bundle.json>", file=sys.stderr)
        return 2
    bundle = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    ok, errors = verify_bundle(bundle)
    if ok:
        sig_label = bundle.get("pqc_signature", {}).get("alg", "none")
        print(
            f"VALID: bundle_sha256={bundle['bundle_sha256']} "
            f"chain_entries={len(bundle.get('tenant_ledger_chain', []))} "
            f"pqc_sig={sig_label}"
        )
        return 0
    for err in errors:
        print(err, file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
