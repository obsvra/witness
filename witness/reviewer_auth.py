"""Cryptographic per-reviewer decision signatures (Roadmap #8 / §2.4).

Allows individual stakeholders to sign review packets / decision payloads with
Ed25519 or ECDSA P-256 keys, verified against an out-of-band pinned reviewer
key registry. Reuses `witness.bundle`'s signing & verification primitives with
zero new dependencies.
"""

from __future__ import annotations

import base64
import hashlib
import json
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from witness.bundle import (
    _detect_openssl_key_alg,
    _dsse_pae,
    _extract_spki_der_from_pem,
    _verify_dsse_signature,
)

REVIEWER_SIGNATURE_FORMAT_VERSION = "1"
REVIEWER_DECISION_PAYLOAD_TYPE = "application/vnd.witness.reviewer-decision.v1+json"


def _normalize_decision_row(item: dict[str, Any], *, session_id: str = "", round_num: Any = None, spec_hash: Any = None) -> dict[str, Any]:
    verdict_raw = item.get("verdict")
    rc_raw = item.get("reason_code")
    return {
        "finding_id": str(item.get("finding_id") or ""),
        "is_resolution": bool(item.get("is_resolution", False)),
        "note": str(item.get("note") or ""),
        "pin": bool(item.get("pin", False)),
        "reason_code": (str(rc_raw).strip() if rc_raw else None),
        "round": item.get("round", round_num),
        "session_id": str(item.get("session_id") or session_id or ""),
        "spec_hash": item.get("spec_hash", spec_hash),
        "verdict": (str(verdict_raw).strip().lower() if verdict_raw is not None else None),
    }


def canonical_reviewer_decision_bytes(payload: dict[str, Any]) -> bytes:
    """Serialize a reviewer decision payload into canonical deterministic UTF-8 JSON bytes."""
    rows: list[dict[str, Any]] = []
    if isinstance(payload.get("decisions"), list):
        for d in payload["decisions"]:
            if isinstance(d, dict):
                rows.append(_normalize_decision_row(d))
    elif isinstance(payload.get("sessions"), list):
        for s in payload["sessions"]:
            if not isinstance(s, dict):
                continue
            sid = str(s.get("session_id") or "")
            rnum = s.get("round")
            shash = s.get("spec_hash")
            for f in s.get("findings") or []:
                if isinstance(f, dict):
                    rows.append(_normalize_decision_row(f, session_id=sid, round_num=rnum, spec_hash=shash))

    rows.sort(
        key=lambda r: (
            r["session_id"],
            str(r["round"] if r["round"] is not None else ""),
            r["finding_id"],
            r["is_resolution"],
        )
    )
    canonical = {
        "decisions": rows,
        "format_version": REVIEWER_SIGNATURE_FORMAT_VERSION,
        "packet_sha256": str(payload.get("packet_sha256") or ""),
        "reviewer_id": str(payload.get("reviewer_id") or ""),
        "role": str(payload.get("role") or "reviewer"),
    }
    return json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def public_key_fingerprint(public_key_path: Path) -> tuple[str, str, str]:
    """Return `(algorithm, spki_sha256_hex, key_hint_b64)` for a PEM public key."""
    pub_path = Path(public_key_path)
    if not pub_path.exists():
        raise FileNotFoundError(f"Public key not found: {pub_path}")
    spki_der = _extract_spki_der_from_pem(pub_path.read_text(encoding="utf-8"))
    fp_hex = hashlib.sha256(spki_der).hexdigest()
    hint = base64.b64encode(hashlib.sha256(spki_der).digest()[:4]).decode("ascii")

    if b"\x06\x03\x2b\x65\x70" in spki_der:
        alg = "ed25519"
    elif b"\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07" in spki_der:
        alg = "ecdsa-p256"
    else:
        raise TypeError(f"Unsupported public key algorithm in {pub_path} (expected Ed25519 or ECDSA P-256)")
    return alg, fp_hex, hint


def sign_reviewer_decision(
    payload: dict[str, Any],
    private_key_path: Path,
    *,
    reviewer_id: str | None = None,
) -> dict[str, Any]:
    """Sign a canonical reviewer decision payload with Ed25519 or ECDSA P-256."""
    key_path = Path(private_key_path)
    if not key_path.exists():
        raise FileNotFoundError(f"Signing key not found: {key_path}")

    effective_payload = dict(payload)
    clean_reviewer_id = str(reviewer_id or payload.get("reviewer_id") or "").strip()
    if not clean_reviewer_id:
        raise ValueError("reviewer_id must be non-empty when signing a decision")
    effective_payload["reviewer_id"] = clean_reviewer_id

    canon_bytes = canonical_reviewer_decision_bytes(effective_payload)
    pae_bytes = _dsse_pae(REVIEWER_DECISION_PAYLOAD_TYPE, canon_bytes)

    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        if isinstance(key, Ed25519PrivateKey):
            alg = "ed25519"
            sig_bytes = key.sign(pae_bytes)
        elif isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, ec.SECP256R1):
            alg = "ecdsa-p256"
            sig_bytes = key.sign(pae_bytes, ec.ECDSA(hashes.SHA256()))
        else:
            raise TypeError(f"Signing key {key_path} must be Ed25519 or ECDSA P-256")
        spki_der = key.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    except ImportError:
        openssl_bin = shutil.which("openssl")
        if not openssl_bin:
            raise RuntimeError("Neither `cryptography` nor `openssl` is available to sign.")
        alg = _detect_openssl_key_alg(openssl_bin, key_path, is_public=False)
        with tempfile.TemporaryDirectory(prefix="witness_rev_sign_") as tmp:
            tmp_path = Path(tmp)
            pae_file = tmp_path / "pae.bin"
            sig_file = tmp_path / "sig.bin"
            pae_file.write_bytes(pae_bytes)
            if alg == "ed25519":
                cmd = [openssl_bin, "pkeyutl", "-sign", "-inkey", str(key_path), "-rawin", "-in", str(pae_file), "-out", str(sig_file)]
            else:
                cmd = [openssl_bin, "dgst", "-sha256", "-sign", str(key_path), "-out", str(sig_file), str(pae_file)]
            subprocess.run(cmd, check=True, capture_output=True)
            pub_res = subprocess.run(
                [openssl_bin, "pkey", "-in", str(key_path), "-pubout", "-outform", "DER"],
                check=True,
                capture_output=True,
            )
            sig_bytes = sig_file.read_bytes()
            spki_der = pub_res.stdout

    fp_hex = hashlib.sha256(spki_der).hexdigest()
    hint = base64.b64encode(hashlib.sha256(spki_der).digest()[:4]).decode("ascii")
    return {
        "format_version": REVIEWER_SIGNATURE_FORMAT_VERSION,
        "payload_type": REVIEWER_DECISION_PAYLOAD_TYPE,
        "algorithm": alg,
        "reviewer_id": clean_reviewer_id,
        "key_fingerprint": fp_hex,
        "key_hint": hint,
        "payload_sha256": hashlib.sha256(canon_bytes).hexdigest(),
        "signature_b64": base64.b64encode(sig_bytes).decode("ascii"),
        "signed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def verify_reviewer_signature(
    payload: dict[str, Any],
    signature_obj: dict[str, Any],
    public_key_path: Path,
) -> tuple[bool, list[str]]:
    """Verify a reviewer decision signature against a pinned PEM public key."""
    if not isinstance(signature_obj, dict):
        return False, ["reviewer_signature must be a JSON object"]
    if str(signature_obj.get("format_version") or "") != REVIEWER_SIGNATURE_FORMAT_VERSION:
        return False, [f"Unsupported reviewer signature format_version: {signature_obj.get('format_version')!r}"]
    sig_b64 = signature_obj.get("signature_b64")
    claimed_fp = str(signature_obj.get("key_fingerprint") or "").strip().lower()
    claimed_payload_sha = str(signature_obj.get("payload_sha256") or "").strip().lower()
    if not sig_b64 or not claimed_fp or not claimed_payload_sha:
        return False, ["reviewer_signature missing required fields (signature_b64, key_fingerprint, payload_sha256)"]

    effective_payload = dict(payload)
    if signature_obj.get("reviewer_id"):
        effective_payload["reviewer_id"] = str(signature_obj["reviewer_id"]).strip()

    canon_bytes = canonical_reviewer_decision_bytes(effective_payload)
    actual_payload_sha = hashlib.sha256(canon_bytes).hexdigest()
    if actual_payload_sha != claimed_payload_sha:
        return False, [
            f"Reviewer decision payload digest mismatch: expected {claimed_payload_sha[:12]}..., got {actual_payload_sha[:12]}..."
        ]

    pub_path = Path(public_key_path)
    try:
        _alg, actual_fp, _hint = public_key_fingerprint(pub_path)
    except (OSError, ValueError, TypeError) as exc:
        return False, [str(exc)]

    if actual_fp != claimed_fp:
        return False, [
            f"Pinned public key fingerprint ({actual_fp[:12]}...) does not match signature ({claimed_fp[:12]}...)"
        ]

    try:
        sig_bytes = base64.b64decode(sig_b64)
    except Exception as exc:
        return False, [f"Invalid base64 signature_b64: {exc}"]

    pae_bytes = _dsse_pae(REVIEWER_DECISION_PAYLOAD_TYPE, canon_bytes)
    errs = _verify_dsse_signature(
        payload=pae_bytes,
        sig_bytes=sig_bytes,
        public_key_path=pub_path,
        expected_hint=signature_obj.get("key_hint"),
    )
    return (len(errs) == 0), errs


def load_reviewer_key_registry(registry_or_dir: Path | dict[str, str | Path]) -> dict[str, Path]:
    """Load a mapping `{reviewer_id: public_key_pem_path}` from a dict, JSON file, or directory."""
    if isinstance(registry_or_dir, dict):
        return {str(k).strip(): Path(v) for k, v in registry_or_dir.items() if str(k).strip()}

    p = Path(registry_or_dir)
    if not p.exists():
        raise FileNotFoundError(f"Reviewer key registry not found: {p}")

    if p.is_file():
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"Reviewer key registry JSON must be an object: {p}")
        out: dict[str, Path] = {}
        for reviewer_id, raw_key in data.items():
            rid = str(reviewer_id).strip()
            if not rid:
                continue
            kp = Path(str(raw_key))
            out[rid] = kp if kp.is_absolute() else (p.parent / kp).resolve()
        return out

    # Directory convention: `<reviewer_id>.pub.pem` or `<reviewer_id>.pem`
    out = {}
    for item in sorted(p.iterdir()):
        if not item.is_file():
            continue
        if item.name.endswith(".pub.pem"):
            rid = item.name[: -len(".pub.pem")]
            out[rid] = item.resolve()
        elif item.suffix == ".pem":
            rid = item.stem
            out.setdefault(rid, item.resolve())
    return out
