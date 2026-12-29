#!/usr/bin/env python3
"""Encrypted backup, verify, and restore CLI for Agentic-Soc (PostgreSQL + PQC keys).

Archive format: MAGIC (8B 'ASOCBAK1') | salt (16B) | nonce (12B) | AES-256-GCM(tar.gz)
Key derivation: PBKDF2-HMAC-SHA512 (310,000 iterations)
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import io
import json
import os
import secrets
import subprocess
import sys
import tarfile
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"ASOCBAK1"
PBKDF2_ITERATIONS = 310_000


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    if not passphrase:
        raise ValueError("Backup passphrase cannot be empty.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA512(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(passphrase.encode())


def _get_passphrase(arg_value: str | None) -> str:
    if arg_value:
        return arg_value
    env_val = os.getenv("BACKUP_PASSPHRASE", "")
    if env_val:
        return env_val
    return getpass.getpass("Backup passphrase: ")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _encrypt_bytes(plaintext: bytes, passphrase: str) -> bytes:
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    key = _derive_key(passphrase, salt)
    ct = AESGCM(key).encrypt(nonce, plaintext, MAGIC + salt)
    return MAGIC + salt + nonce + ct


def _decrypt_bytes(blob: bytes, passphrase: str) -> bytes:
    if len(blob) < 37 or not blob.startswith(MAGIC):
        raise ValueError("Invalid archive format: missing ASOCBAK1 header.")
    salt = blob[8:24]
    nonce = blob[24:36]
    ct = blob[36:]
    key = _derive_key(passphrase, salt)
    try:
        return AESGCM(key).decrypt(nonce, ct, MAGIC + salt)
    except InvalidTag as exc:
        raise ValueError("Decryption failed: wrong passphrase or tampered backup archive.") from exc


def _extract_and_verify(tar_bytes: bytes) -> tuple[dict, dict[str, bytes]]:
    files: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            name = member.name.lstrip("./")
            if ".." in Path(name).parts or name.startswith("/"):
                raise ValueError(f"Unsafe path in backup archive: {member.name}")
            fobj = tf.extractfile(member)
            if fobj is None:
                continue
            files[name] = fobj.read()

    if "manifest.json" not in files:
        raise ValueError("Backup archive missing manifest.json.")
    manifest = json.loads(files["manifest.json"].decode())
    expected_hashes: dict[str, str] = manifest.get("sha256") or {}
    for rel_path, expected in expected_hashes.items():
        if rel_path not in files:
            raise ValueError(f"Missing file listed in manifest: {rel_path}")
        actual = _sha256_hex(files[rel_path])
        if actual != expected:
            raise ValueError(f"SHA-256 mismatch for {rel_path}: expected {expected}, got {actual}")
    return manifest, files


def create_backup(
    *,
    output_path: Path,
    passphrase: str,
    sql_bytes: bytes,
    pqc_dir: Path | None = None,
) -> dict:
    members: dict[str, bytes] = {"database.sql": sql_bytes}
    if pqc_dir and pqc_dir.exists():
        for fp in sorted(pqc_dir.iterdir()):
            if fp.is_file():
                members[f"pqc-keys/{fp.name}"] = fp.read_bytes()

    manifest = {
        "version": "1",
        "created_at_utc": datetime.now(UTC).isoformat(),
        "sha256": {name: _sha256_hex(data) for name, data in sorted(members.items())},
    }

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
        info = tarfile.TarInfo("manifest.json")
        info.size = len(manifest_bytes)
        tf.addfile(info, io.BytesIO(manifest_bytes))

        for name, data in sorted(members.items()):
            tinfo = tarfile.TarInfo(name)
            tinfo.size = len(data)
            tinfo.mode = 0o600
            tf.addfile(tinfo, io.BytesIO(data))

    encrypted = _encrypt_bytes(buf.getvalue(), passphrase)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(encrypted)
    os.chmod(output_path, 0o600)
    return manifest


def verify_backup(*, input_path: Path, passphrase: str) -> dict:
    blob = input_path.read_bytes()
    tar_bytes = _decrypt_bytes(blob, passphrase)
    manifest, _ = _extract_and_verify(tar_bytes)
    return manifest


def restore_backup(
    *,
    input_path: Path,
    passphrase: str,
    pqc_dir: Path | None = None,
    sql_out: Path | None = None,
    pg_container: str | None = None,
    pg_user: str = "agentic_soc",
    pg_db: str = "agentic_soc",
    confirm: bool = False,
) -> dict:
    blob = input_path.read_bytes()
    tar_bytes = _decrypt_bytes(blob, passphrase)
    manifest, files = _extract_and_verify(tar_bytes)
    pqc_files = sorted(k for k in files if k.startswith("pqc-keys/"))
    result = {
        "mode": "confirmed" if confirm else "dry_run",
        "created_at_utc": manifest.get("created_at_utc"),
        "database_sql_bytes": len(files.get("database.sql", b"")),
        "pqc_files": pqc_files,
    }
    if not confirm:
        return result

    if sql_out and "database.sql" in files:
        sql_out.parent.mkdir(parents=True, exist_ok=True)
        sql_out.write_bytes(files["database.sql"])
        os.chmod(sql_out, 0o600)
    if pg_container and "database.sql" in files:
        subprocess.run(
            ["docker", "exec", "-i", pg_container, "psql", "-U", pg_user, "-d", pg_db],
            input=files["database.sql"],
            check=True,
        )
    if pqc_dir and pqc_files:
        pqc_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(pqc_dir, 0o700)
        for rel in pqc_files:
            dest = pqc_dir / Path(rel).name
            dest.write_bytes(files[rel])
            os.chmod(dest, 0o600)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Agentic-Soc encrypted backup/restore CLI.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_bkp = sub.add_parser("backup", help="Create an encrypted .asocbak backup.")
    p_bkp.add_argument("--output", required=True, type=Path)
    p_bkp.add_argument("--passphrase", default=None)
    p_bkp.add_argument("--sql-file", type=Path, default=None)
    p_bkp.add_argument("--pg-container", default="agentic-soc-postgres-1")
    p_bkp.add_argument("--pg-user", default="agentic_soc")
    p_bkp.add_argument("--pg-db", default="agentic_soc")
    p_bkp.add_argument("--pqc-dir", type=Path, default=None)

    p_ver = sub.add_parser("verify", help="Decrypt and verify SHA-256 manifest integrity.")
    p_ver.add_argument("--input", required=True, type=Path)
    p_ver.add_argument("--passphrase", default=None)

    p_res = sub.add_parser("restore", help="Verify and restore backup (dry-run by default).")
    p_res.add_argument("--input", required=True, type=Path)
    p_res.add_argument("--passphrase", default=None)
    p_res.add_argument("--sql-out", type=Path, default=None)
    p_res.add_argument("--pg-container", default=None)
    p_res.add_argument("--pg-user", default="agentic_soc")
    p_res.add_argument("--pg-db", default="agentic_soc")
    p_res.add_argument("--pqc-dir", type=Path, default=None)
    p_res.add_argument("--confirm", action="store_true", help="Actually apply restore changes.")
    p_res.add_argument("--dry-run", action="store_true", help="Preview restore plan only (default).")

    args = parser.parse_args(argv)
    passphrase = _get_passphrase(args.passphrase)

    if args.cmd == "backup":
        if args.sql_file:
            sql_bytes = args.sql_file.read_bytes()
        else:
            proc = subprocess.run(
                ["docker", "exec", args.pg_container, "pg_dump", "-U", args.pg_user, args.pg_db],
                check=True,
                capture_output=True,
            )
            sql_bytes = proc.stdout
        manifest = create_backup(
            output_path=args.output,
            passphrase=passphrase,
            sql_bytes=sql_bytes,
            pqc_dir=args.pqc_dir,
        )
        print(json.dumps({"status": "ok", "output": str(args.output), "files": list(manifest["sha256"].keys())}))
        return 0

    if args.cmd == "verify":
        manifest = verify_backup(input_path=args.input, passphrase=passphrase)
        print(json.dumps({"status": "valid", "created_at_utc": manifest["created_at_utc"], "files": list(manifest["sha256"].keys())}))
        return 0

    if args.cmd == "restore":
        do_confirm = bool(args.confirm) and not bool(args.dry_run)
        res = restore_backup(
            input_path=args.input,
            passphrase=passphrase,
            pqc_dir=args.pqc_dir,
            sql_out=args.sql_out,
            pg_container=args.pg_container,
            pg_user=args.pg_user,
            pg_db=args.pg_db,
            confirm=do_confirm,
        )
        print(json.dumps(res))
        return 0

    return 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(json.dumps({"status": "error", "detail": str(exc)}), file=sys.stderr)
        raise SystemExit(1) from exc
