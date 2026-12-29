"""Native OpenSSL 3.5+ Post-Quantum Cryptography engine (NIST FIPS 203 ML-KEM-768 & FIPS 204 ML-DSA-65)."""

from __future__ import annotations

import base64
import functools
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any


class PqcUnavailableError(RuntimeError):
    """Raised when OpenSSL 3.5+ PQC algorithms are unavailable in this runtime."""


def _openssl_bin() -> str:
    return shutil.which("openssl") or "openssl"


@functools.lru_cache(maxsize=1)
def pqc_capabilities() -> dict[str, Any]:
    """Detect native OpenSSL PQC algorithm support in the current runtime."""
    exe = _openssl_bin()
    try:
        ver_proc = subprocess.run([exe, "version"], capture_output=True, text=True, timeout=5, check=False)
        openssl_version = (ver_proc.stdout or ver_proc.stderr).strip()
        alg_proc = subprocess.run(
            [exe, "list", "-public-key-algorithms"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        algs = alg_proc.stdout or ""
    except OSError:
        openssl_version = "unavailable"
        algs = ""

    return {
        "openssl_version": openssl_version,
        "ml_kem_768": "ML-KEM-768" in algs,
        "ml_dsa_65": "ML-DSA-65" in algs,
        "slh_dsa": "SLH-DSA" in algs,
        "tls_x25519_mlkem768": "X25519MLKEM768" in algs,
    }


def _keys_dir() -> Path:
    configured = (os.getenv("PQC_KEYS_DIR") or "").strip()
    target = Path(configured) if configured else Path("/var/lib/agentic-soc/pqc-keys")
    try:
        target.mkdir(parents=True, exist_ok=True)
        os.chmod(target, 0o700)
        return target
    except OSError:
        fallback = Path(tempfile.gettempdir()) / "agentic-soc-pqc-keys"
        fallback.mkdir(parents=True, exist_ok=True)
        os.chmod(fallback, 0o700)
        return fallback


def active_pqc_key_id() -> str:
    return (os.getenv("PQC_KEY_ID") or "pq1").strip() or "pq1"


def _ensure_keypair(alg: str, prefix: str, kid: str) -> tuple[Path, Path]:
    caps = pqc_capabilities()
    if alg == "ML-DSA-65" and not caps["ml_dsa_65"]:
        raise PqcUnavailableError("ML-DSA-65 requires OpenSSL 3.5+.")
    if alg == "ML-KEM-768" and not caps["ml_kem_768"]:
        raise PqcUnavailableError("ML-KEM-768 requires OpenSSL 3.5+.")

    directory = _keys_dir()
    priv_path = directory / f"{prefix}_{kid}.key"
    pub_path = directory / f"{prefix}_{kid}.pub"
    if not priv_path.exists() or not pub_path.exists():
        exe = _openssl_bin()
        subprocess.run(
            [exe, "genpkey", "-algorithm", alg, "-out", str(priv_path)],
            check=True,
            capture_output=True,
            timeout=15,
        )
        os.chmod(priv_path, 0o600)
        subprocess.run(
            [exe, "pkey", "-in", str(priv_path), "-pubout", "-out", str(pub_path)],
            check=True,
            capture_output=True,
            timeout=15,
        )
    return priv_path, pub_path


def get_ml_dsa_public_key_pem(kid: str | None = None) -> tuple[str, str]:
    key_id = kid or active_pqc_key_id()
    _, pub_path = _ensure_keypair("ML-DSA-65", "ml_dsa_65", key_id)
    return key_id, pub_path.read_text(encoding="utf-8")


def sign_ml_dsa_65(message: bytes, kid: str | None = None) -> dict[str, str]:
    key_id = kid or active_pqc_key_id()
    priv_path, pub_path = _ensure_keypair("ML-DSA-65", "ml_dsa_65", key_id)
    with tempfile.TemporaryDirectory() as td:
        msg_file = Path(td) / "msg.bin"
        sig_file = Path(td) / "msg.sig"
        msg_file.write_bytes(message)
        subprocess.run(
            [
                _openssl_bin(),
                "pkeyutl",
                "-sign",
                "-inkey",
                str(priv_path),
                "-rawin",
                "-in",
                str(msg_file),
                "-out",
                str(sig_file),
            ],
            check=True,
            capture_output=True,
            timeout=15,
        )
        sig_b64 = base64.b64encode(sig_file.read_bytes()).decode("ascii")
    return {
        "alg": "ML-DSA-65",
        "standard": "NIST FIPS 204",
        "key_id": key_id,
        "public_key_pem": pub_path.read_text(encoding="utf-8"),
        "signature_b64": sig_b64,
    }


def verify_ml_dsa_65(message: bytes, *, public_key_pem: str, signature_b64: str) -> bool:
    if not pqc_capabilities()["ml_dsa_65"]:
        raise PqcUnavailableError("ML-DSA-65 verification requires OpenSSL 3.5+.")
    try:
        sig_bytes = base64.b64decode(signature_b64, validate=True)
    except ValueError:
        return False
    with tempfile.TemporaryDirectory() as td:
        pub_file = Path(td) / "pub.pem"
        msg_file = Path(td) / "msg.bin"
        sig_file = Path(td) / "msg.sig"
        pub_file.write_text(public_key_pem, encoding="utf-8")
        msg_file.write_bytes(message)
        sig_file.write_bytes(sig_bytes)
        proc = subprocess.run(
            [
                _openssl_bin(),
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
        return proc.returncode == 0


def ml_kem_768_encapsulate(kid: str | None = None) -> tuple[str, bytes, bytes]:
    key_id = kid or active_pqc_key_id()
    _, pub_path = _ensure_keypair("ML-KEM-768", "ml_kem_768", key_id)
    with tempfile.TemporaryDirectory() as td:
        ct_file = Path(td) / "kem.ct"
        ss_file = Path(td) / "kem.ss"
        subprocess.run(
            [
                _openssl_bin(),
                "pkeyutl",
                "-encap",
                "-pubin",
                "-inkey",
                str(pub_path),
                "-out",
                str(ct_file),
                "-secret",
                str(ss_file),
            ],
            check=True,
            capture_output=True,
            timeout=15,
        )
        return key_id, ct_file.read_bytes(), ss_file.read_bytes()


def ml_kem_768_decapsulate(kid: str, kem_ct: bytes) -> bytes:
    priv_path = _keys_dir() / f"ml_kem_768_{kid}.key"
    if not priv_path.exists():
        raise PqcUnavailableError(f"ML-KEM-768 private key '{kid}' not found.")
    with tempfile.TemporaryDirectory() as td:
        ct_file = Path(td) / "kem.ct"
        ss_file = Path(td) / "kem.ss"
        ct_file.write_bytes(kem_ct)
        subprocess.run(
            [
                _openssl_bin(),
                "pkeyutl",
                "-decap",
                "-inkey",
                str(priv_path),
                "-in",
                str(ct_file),
                "-out",
                str(ss_file),
            ],
            check=True,
            capture_output=True,
            timeout=15,
        )
        return ss_file.read_bytes()
