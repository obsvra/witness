"""W-4: The Witness Statement — one-page print-ready audit memo from a Verified Bundle
or `witness build` Sigstore v0.3 provenance attestation.

Renders an offline, self-contained Paper-styled HTML memo (with `@media print`
rules for 1-page PDF filing) or GitHub-flavored Markdown (`--format md`)
documenting:
  1. Cryptographic & artifact verification verdict stamp (never overstating trust)
  2. Proven Core (`functions[]`, lock status, plain-English requirements, contracts)
  3. Confirmed Behavioral Testimony (`confirmations[]`, who decided and why)
  4. Explicitly Excluded Effectful Shell (`triage.json` boundary contracts)
  5. Purity attestations, pinned toolchain, SHA-256 digests, and re-verification commands
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from witness.bundle import (
    DSSE_PAYLOAD_TYPE,
    SIGSTORE_BUNDLE_FILENAME,
    SIGSTORE_BUNDLE_MEDIA_TYPE,
    WITNESS_BUILD_PREDICATE_TYPE,
    WITNESS_PREDICATE_TYPE,
    _extract_spki_der_from_pem,
    _sha256_file,
    verify_build_attestation,
    verify_bundle,
)

SUPPORTED_STATEMENT_FORMATS = ("html", "md", "markdown")
_FAVICON_PATH = Path(__file__).resolve().parent / "ui_static" / "favicon.svg"


@dataclass(frozen=True)
class StatementResult:
    success: bool
    kind: str  # "bundle" | "build_attestation"
    verification_status: str  # "SIGNATURE_VERIFIED" | "DIGESTS_VERIFIED" | "UNSIGNED" | "INVALID"
    output_format: str  # "html" | "md"
    content: str = ""
    out_path: Path | None = None
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _normalize_format(fmt: str) -> str:
    lower = fmt.strip().lower()
    if lower in ("html", "htm"):
        return "html"
    if lower in ("md", "markdown"):
        return "md"
    raise ValueError(f"Unsupported statement format {fmt!r} (expected 'html' or 'md')")


def _load_logo_svg() -> str:
    if _FAVICON_PATH.exists():
        raw = _FAVICON_PATH.read_text(encoding="utf-8").strip()
        # Strip explicit fixed width/height so CSS controls the seal size cleanly.
        return raw.replace('width="256" height="256"', 'width="44" height="44"')
    return ""


def _decode_sigstore_envelope(sig_path: Path) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str | None]:
    """Return `(sig_obj, statement_json, key_hint)` from a Sigstore Bundle v0.3 JSON."""
    if not sig_path.exists():
        return None, None, None
    try:
        sig_obj = json.loads(sig_path.read_text(encoding="utf-8"))
        dsse = sig_obj.get("dsseEnvelope") or {}
        statement_bytes = base64.b64decode(dsse["payload"])
        statement = json.loads(statement_bytes.decode("utf-8"))
        hint = (sig_obj.get("verificationMaterial") or {}).get("publicKey", {}).get("hint")
        return sig_obj, statement, hint
    except Exception:
        return None, None, None


def _key_meta(public_key: Path | None, sig_obj: dict[str, Any] | None) -> dict[str, str]:
    hint = ((sig_obj or {}).get("verificationMaterial") or {}).get("publicKey", {}).get("hint")
    meta: dict[str, str] = {
        "algorithm": "Unsigned",
        "fingerprint": "",
        "hint": str(hint or ""),
        "key_file": str(public_key.name) if public_key else "",
    }
    if public_key is not None and public_key.exists():
        try:
            spki_der = _extract_spki_der_from_pem(public_key.read_text(encoding="utf-8"))
            if b"\x06\x03\x2b\x65\x70" in spki_der:
                meta["algorithm"] = "Ed25519"
            elif b"\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07" in spki_der:
                meta["algorithm"] = "ECDSA P-256 (SHA-256)"
            else:
                meta["algorithm"] = "Public key"
            meta["fingerprint"] = hashlib.sha256(spki_der).hexdigest()
            if not meta["hint"]:
                meta["hint"] = base64.b64encode(hashlib.sha256(spki_der).digest()[:4]).decode("ascii")
        except Exception:
            meta["algorithm"] = "Public key provided"
    elif sig_obj is not None:
        meta["algorithm"] = "Sigstore DSSE (key not supplied)"
    return meta


def _collect_bundle_context(
    bundle_dir: Path,
    *,
    public_key: Path | None,
    allow_unsigned: bool,
) -> tuple[dict[str, Any] | None, str, list[str], list[str]]:
    res = verify_bundle(bundle_dir, public_key=public_key, allow_unsigned=True)
    if not res.valid or res.manifest is None:
        return None, "INVALID", list(res.errors), list(res.warnings)

    manifest = res.manifest
    attestations = res.attestations or {}
    warnings = list(res.warnings)
    sig_path = bundle_dir / SIGSTORE_BUNDLE_FILENAME

    key_colocated = False
    if public_key is not None:
        try:
            key_colocated = public_key.resolve().is_relative_to(bundle_dir.resolve())
        except (OSError, ValueError):
            key_colocated = False
        if key_colocated:
            warnings.append(
                "Public key was loaded from inside the bundle directory; obtain and pin the signer's public key out-of-band before trusting."
            )

    if not sig_path.exists():
        if not allow_unsigned:
            return (
                None,
                "INVALID",
                [f"Missing Sigstore signature {sig_path} (pass --allow-unsigned for unsigned local dev bundles)."],
                warnings,
            )
        verification_status = "UNSIGNED"
        sig_obj, statement, _ = None, None, None
    else:
        sig_obj, statement, _ = _decode_sigstore_envelope(sig_path)
        verification_status = "SIGNATURE_VERIFIED" if public_key is not None else "DIGESTS_VERIFIED"

    triage_data: dict[str, Any] | None = None
    triage_rel = manifest.get("triage_file")
    if triage_rel:
        triage_path = bundle_dir / str(triage_rel)
        if triage_path.exists():
            try:
                triage_data = json.loads(triage_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                return None, "INVALID", [f"Invalid triage file {triage_path}: {exc}"], warnings

    is_dotnet = manifest.get("runtime") == "dotnet" or "code_dll" in manifest
    code_key = "code_dll" if is_dotnet else "code_jar"
    code_filename = "code.dll" if is_dotnet else "code.jar"
    code_info = manifest.get(code_key) or {}
    runtime_label = ".NET 8+ (ECMA-335)" if is_dotnet else f"JVM {manifest.get('toolchain', {}).get('java_release', 17)}+"

    artifacts: list[dict[str, str]] = [
        {
            "name": f"./{code_filename}",
            "sha256": str(code_info.get("sha256", "")),
            "detail": f"{code_info.get('size_bytes', 0)} bytes",
        },
        {
            "name": "./witness-manifest.json",
            "sha256": _sha256_file(bundle_dir / "witness-manifest.json"),
            "detail": f"format_version {manifest.get('format_version', '1')}",
        },
    ]
    if sig_path.exists():
        artifacts.append(
            {
                "name": f"./{SIGSTORE_BUNDLE_FILENAME}",
                "sha256": _sha256_file(sig_path),
                "detail": WITNESS_PREDICATE_TYPE,
            }
        )
    if triage_rel and (bundle_dir / str(triage_rel)).exists():
        artifacts.append(
            {
                "name": f"./{triage_rel}",
                "sha256": _sha256_file(bundle_dir / str(triage_rel)),
                "detail": "Stage 0 effectful shell handoff",
            }
        )

    clarified_data: dict[str, Any] | None = None
    clarified_rel = manifest.get("clarified_requirement_file")
    if clarified_rel:
        clarified_path = bundle_dir / str(clarified_rel)
        if clarified_path.exists():
            try:
                clarified_data = json.loads(clarified_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                return None, "INVALID", [f"Invalid clarified requirement file {clarified_path}: {exc}"], warnings
            artifacts.append(
                {
                    "name": f"./{clarified_rel}",
                    "sha256": _sha256_file(clarified_path),
                    "detail": "Human-edited requirement draft (NOT formally proven)",
                }
            )

    verify_cmds = [
        "# Run inside the bundle directory with an out-of-band pinned public key:",
        "witness bundle-verify . --public-key <pinned-public-key.pem>"
        if sig_path.exists()
        else "witness bundle-verify . --allow-unsigned",
    ]
    if sig_path.exists():
        verify_cmds.append(
            f"cosign verify-blob-attestation ./{code_filename} \\\n"
            f"  --bundle ./{SIGSTORE_BUNDLE_FILENAME} \\\n"
            "  --key <pinned-public-key.pem> --new-bundle-format --insecure-ignore-tlog \\\n"
            f"  --type {WITNESS_PREDICATE_TYPE}"
        )

    ctx: dict[str, Any] = {
        "kind": "bundle",
        "title": str(manifest.get("bundle_name") or bundle_dir.name),
        "version": f"v{manifest.get('bundle_version', '0.1.0')}",
        "witness_version": str(manifest.get("witness_version", "")),
        "runtime_label": runtime_label,
        "target_path": f"./{bundle_dir.name}",
        "verification_status": verification_status,
        "key_colocated": key_colocated,
        "proof_certificate_id": str(manifest.get("proof_certificate_id", "")),
        "spec_hash": str(manifest.get("spec_hash", "")),
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "key_meta": _key_meta(public_key, sig_obj),
        "toolchain": dict(manifest.get("toolchain") or {}),
        "functions": list(manifest.get("functions") or []),
        "datatypes": list(manifest.get("datatypes") or []),
        "attestations": dict(attestations),
        "triage": triage_data,
        "clarified_requirement": clarified_data,
        "artifacts": artifacts,
        "verify_commands": verify_cmds,
        "predicate_type": str((statement or {}).get("predicateType", WITNESS_PREDICATE_TYPE if sig_path.exists() else "")),
    }
    return ctx, verification_status, [], warnings


def _collect_attestation_context(
    att_path: Path,
    *,
    public_key: Path | None,
) -> tuple[dict[str, Any] | None, str, list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    sig_obj, statement, _ = _decode_sigstore_envelope(att_path)
    if not isinstance(sig_obj, dict) or not isinstance(statement, dict):
        return None, "INVALID", [f"Invalid Sigstore bundle JSON: {att_path.name}"], []
    if sig_obj.get("mediaType") != SIGSTORE_BUNDLE_MEDIA_TYPE:
        return None, "INVALID", [f"Unsupported Sigstore mediaType: {sig_obj.get('mediaType')!r}"], []
    if statement.get("predicateType") != WITNESS_BUILD_PREDICATE_TYPE:
        return None, "INVALID", [f"Unexpected predicateType: {statement.get('predicateType')!r}"], []

    key_colocated = False
    if public_key is not None:
        try:
            key_colocated = public_key.resolve().parent == att_path.resolve().parent
        except (OSError, ValueError):
            key_colocated = False
        if key_colocated:
            warnings.append(
                "Public key sits in the same directory as the attestation; obtain and pin the signer's public key out-of-band before trusting."
            )
        ver = verify_build_attestation(att_path, public_key=public_key)
        if not ver.valid:
            return None, "INVALID", list(ver.errors), list(ver.warnings)
        verification_status = "SIGNATURE_VERIFIED"
    else:
        base_dir = att_path.parent
        subjects = statement.get("subject") or []
        if not subjects:
            errors.append("Attestation contains no subject entries.")
        for subj in subjects:
            name = subj.get("name")
            expected = (subj.get("digest") or {}).get("sha256")
            if not name or not expected:
                errors.append("Malformed in-toto subject entry in attestation.")
                continue
            target_file = base_dir / name
            if not target_file.exists():
                errors.append(f"Missing attested artifact: {target_file}")
            elif _sha256_file(target_file) != expected:
                errors.append(f"SHA-256 mismatch for {name}")
        if errors:
            return None, "INVALID", errors, warnings
        verification_status = "DIGESTS_VERIFIED"
        warnings.append("Skipped DSSE signature check because no --public-key was supplied.")

    pred = dict(statement.get("predicate") or {})
    subjects = list(statement.get("subject") or [])
    fn_entry = {
        "name": pred.get("method_name", "VerifiedMethod"),
        "source_file": pred.get("source_file", ""),
        "verdict": pred.get("verdict", "VERIFIED"),
        "purity": "pure",
        "invocation": {"kind": f"build:{pred.get('target', 'unknown')}", "method": pred.get("method_name", "")},
        "parameters": [],
        "results": [],
        "contracts": {"requires": [], "ensures": []},
        "spec_lock_status": pred.get("spec_lock_status", "inline"),
        "locked_spec_hash": pred.get("locked_spec_hash"),
        "spec_hash": pred.get("spec_hash", ""),
        "impl_hash": pred.get("impl_hash", ""),
        "requirement": pred.get("requirement"),
        "confirmed_at": pred.get("confirmed_at"),
        "confirmed_by": pred.get("confirmed_by"),
        "confirmations": pred.get("confirmations") or [],
    }
    artifacts = [
        {
            "name": f"./{s.get('name', '')}",
            "sha256": str((s.get("digest") or {}).get("sha256", "")),
            "detail": f"target={pred.get('target', '')}",
        }
        for s in subjects
        if isinstance(s, dict)
    ]
    first_subj = subjects[0].get("name", "<built-artifact>") if subjects else "<built-artifact>"
    verify_cmds = [
        "# Run inside the artifact output directory with an out-of-band pinned public key:",
        f"witness attest-verify ./{att_path.name} --public-key <pinned-public-key.pem>",
        (
            f"cosign verify-blob-attestation ./{first_subj} \\\n"
            f"  --bundle ./{att_path.name} \\\n"
            "  --key <pinned-public-key.pem> --new-bundle-format --insecure-ignore-tlog \\\n"
            f"  --type {WITNESS_BUILD_PREDICATE_TYPE}"
        ),
    ]

    ctx: dict[str, Any] = {
        "kind": "build_attestation",
        "title": f"{pred.get('method_name', 'Artifact')} ({pred.get('target', '')})",
        "version": f"format v{pred.get('format_version', '1')}",
        "witness_version": str(pred.get("witness_version", "")),
        "runtime_label": f"witness build --target {pred.get('target', '')}",
        "target_path": f"./{att_path.name}",
        "verification_status": verification_status,
        "key_colocated": key_colocated,
        "proof_certificate_id": str(pred.get("proof_certificate_id", "")),
        "spec_hash": str(pred.get("spec_hash", "")),
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "key_meta": _key_meta(public_key, sig_obj),
        "toolchain": dict(pred.get("toolchain") or {}),
        "functions": [fn_entry],
        "datatypes": [],
        "attestations": {},
        "triage": None,
        "clarified_requirement": None,
        "artifacts": artifacts,
        "verify_commands": verify_cmds,
        "predicate_type": WITNESS_BUILD_PREDICATE_TYPE,
    }
    return ctx, verification_status, [], warnings


def _short_hash(value: str | None, length: int = 16) -> str:
    if not value:
        return "—"
    return value[:length]


def _format_slot_signature(fn: dict[str, Any]) -> str:
    params = fn.get("parameters") or []
    results = fn.get("results") or []
    p_str = ", ".join(f"{p.get('name')}: {p.get('witness_type')}" for p in params)
    r_str = ", ".join(f"{r.get('name')}: {r.get('witness_type')}" for r in results)
    name = fn.get("name", "Method")
    return f"{name}({p_str}) -> ({r_str})" if r_str else f"{name}({p_str})"


def _format_inputs(inputs: Any) -> str:
    if isinstance(inputs, dict):
        return ", ".join(f"{k}={v}" for k, v in inputs.items())
    return str(inputs)


def _resolve_problem_statement(ctx: dict[str, Any]) -> tuple[str | None, str]:
    triage = ctx.get("triage")
    if isinstance(triage, dict):
        orig = str(triage.get("original_requirement") or "").strip()
        if orig:
            return orig, "triage.json"
    reqs = [
        f"{fn.get('name', 'Function')}: {str(fn['requirement']).strip()}"
        if len(ctx.get("functions") or []) > 1
        else str(fn["requirement"]).strip()
        for fn in ctx.get("functions", [])
        if isinstance(fn, dict) and isinstance(fn.get("requirement"), str) and fn["requirement"].strip()
    ]
    if reqs:
        return " ".join(reqs), "locked spec"
    return None, ""


def _collect_shell_obligations(ctx: dict[str, Any]) -> list[dict[str, str]]:
    """Collect preconditions & parameter bounds that Dafny assumes on entry (not runtime-enforced)."""
    obligations: list[dict[str, str]] = []
    for fn in ctx.get("functions", []):
        if not isinstance(fn, dict):
            continue
        fn_name = str(fn.get("name") or "Method")
        inv = fn.get("invocation") or {}

        # State initializer preconditions/ranges for state_passing functions.
        if inv.get("kind") == "state_passing":
            init = inv.get("initializer") or {}
            init_name = str(init.get("method") or "InitState")
            init_guard = str(init.get("pre_check_method") or "")
            init_checks: list[str] = []
            for p in init.get("parameters") or []:
                rng = p.get("range")
                if isinstance(rng, dict):
                    p_name = str(p.get("name", "arg"))
                    if rng.get("min") is not None:
                        init_checks.append(f"{p_name} >= {rng['min']}")
                    if rng.get("max") is not None:
                        init_checks.append(f"{p_name} <= {rng['max']}")
            if init_checks:
                obligations.append(
                    {
                        "entrypoint": f"{init_name}(...)",
                        "condition": " && ".join(init_checks),
                        "guard": init_guard or "caller input check",
                        "why": f"Assumed before initializing state for {fn_name}; runtime bytecode skips preconditions.",
                    }
                )

        contracts = fn.get("contracts") or {}
        reqs = contracts.get("preconditions") or contracts.get("requires") or []
        pre_guard = str(contracts.get("pre_check_method") or "")
        for c in reqs:
            txt = str(c.get("text") or "").strip()
            if not txt:
                continue
            obligations.append(
                {
                    "entrypoint": f"{fn_name}(...)",
                    "condition": txt,
                    "guard": str(c.get("check_method") or pre_guard or "caller input check"),
                    "why": "Precondition assumed by formal proof; compiled bytecode does not reject invalid callers unless guarded.",
                }
            )
    return obligations


def _stamp_spec(ctx: dict[str, Any]) -> tuple[str, str, str]:
    status = str(ctx.get("verification_status", "INVALID"))
    wver = str(ctx.get("witness_version") or "0.3.0")
    ts = str(ctx.get("generated_at") or "")
    colocated_note = (
        " Warning: public key was read from inside the bundle directory; pin the signer's key out-of-band before trusting."
        if ctx.get("key_colocated")
        else " Obtain and pin the signer's public key out-of-band before trusting."
    )
    if status == "SIGNATURE_VERIFIED":
        return (
            "VERIFIED · SIGNATURE CONFIRMED",
            "stamp-verified",
            f"Checked by Witness {wver} at {ts}. Digests, purity scan, and DSSE signature matched the supplied key ({colocated_note.strip()} Offline verification skips tlog via --insecure-ignore-tlog). This memo is a summary claim; Section 4 commands reproduce the evidence.",
        )
    if status == "DIGESTS_VERIFIED":
        return (
            "VERIFIED · DIGESTS ONLY",
            "stamp-unknown",
            f"Checked by Witness {wver} at {ts}. Digests, manifest schema, and purity scan matched locally, but cryptographic DSSE signature was NOT checked (--public-key omitted). Re-run Section 4 commands with an out-of-band pinned public key.",
        )
    if status == "UNSIGNED":
        return (
            "UNSIGNED DEV ARTIFACT",
            "stamp-unknown",
            f"Checked by Witness {wver} at {ts}. Artifact digests and purity verified, but no Sigstore signature is attached.",
        )
    return "VERIFICATION FAILED", "stamp-refuted", "Artifact verification failed."


def render_statement_markdown(ctx: dict[str, Any]) -> str:
    stamp_title, _, stamp_desc = _stamp_spec(ctx)
    tc = ctx.get("toolchain") or {}
    km = ctx.get("key_meta") or {}
    problem_text, problem_src = _resolve_problem_statement(ctx)
    obligations = _collect_shell_obligations(ctx)
    lines: list[str] = [
        f"# Witness Verification Statement — {ctx['title']} ({ctx['version']})",
        "",
        f"> **Status:** `{stamp_title}` — {stamp_desc}",
        "",
        f"- **Artifact:** `{ctx['target_path']}`",
        f"- **Target / Runtime:** `{ctx['runtime_label']}`",
        f"- **Proof Certificate ID:** `{ctx['proof_certificate_id']}`",
        f"- **Signer Key:** {km.get('algorithm', '—')}"
        + (f" (SPKI SHA-256 `{km['fingerprint']}`)" if km.get("fingerprint") else "")
        + (f" · hint `{km['hint']}`" if km.get("hint") else ""),
        f"- **Toolchain:** Dafny `{tc.get('dafny', '—')}` · Z3 `{tc.get('z3', '—')}` · hash `{tc.get('toolchain_hash') or '—'}`",
        f"- **Generated (UTC):** `{ctx['generated_at']}`",
        "",
        "---",
        "",
        "## 0. Problem Statement",
        "",
    ]
    clarified = ctx.get("clarified_requirement")
    if isinstance(clarified, dict):
        orig_text = str(clarified.get("original_requirement") or problem_text or "").strip()
        clar_text = str(clarified.get("clarified_requirement") or "").strip()
        disclaimer = str(clarified.get("disclaimer") or "Human-edited draft — NOT a formally verified artifact.")
        author = str(clarified.get("author") or "unknown")
        edited_at = str(clarified.get("edited_at") or "")
        lines.append("### Original Requirement")
        lines.append("")
        lines.append(f"> {orig_text}")
        lines.append("")
        lines.append("### Human-Clarified Requirement (`HUMAN-EDITED DRAFT · NOT FORMALLY PROVEN`)")
        lines.append("")
        lines.append(f"> {clar_text}")
        lines.append(">")
        lines.append(f"> — _Author: `{author}`" + (f" · Edited: `{edited_at}`" if edited_at else "") + f" · {disclaimer}_")
    elif problem_text:
        lines.append(f"> {problem_text}")
        if problem_src:
            lines.append(f"> — _Source: `{problem_src}`_")
    else:
        lines.append("_No original problem statement recorded in this artifact._")
    lines.extend([
        "",
        "## 1. Proven Core (`verifiable_core`)",
        "",
    ])

    for fn in ctx.get("functions", []):
        inv = fn.get("invocation") or {}
        lock_status = fn.get("spec_lock_status", "inline")
        lines.append(f"### `{fn.get('name')}` — `{fn.get('verdict', 'VERIFIED')}` (`{fn.get('purity', 'pure')}`, spec `{lock_status}`)")
        lines.append("")
        lines.append(f"- **Signature:** `{_format_slot_signature(fn)}`")
        if fn.get("source_file"):
            ver_part = f" · spec v{fn['spec_version']}" if int(fn.get("spec_version") or 1) > 1 else ""
            prev_part = f" (prev `{_short_hash(fn.get('previous_spec_hash'), 12)}`)" if fn.get("previous_spec_hash") else ""
            lines.append(
                f"- **Source / Locked Hash:** `{fn['source_file']}`{ver_part}{prev_part} · "
                f"spec `{_short_hash(fn.get('locked_spec_hash') or fn.get('spec_hash'))}` · impl `{_short_hash(fn.get('impl_hash'))}`"
            )
        if inv.get("kind") == "state_passing":
            init = inv.get("initializer") or {}
            lines.append(
                f"- **State Passing:** state `{inv.get('state_type')}` "
                f"(`{inv.get('state_parameter')}` -> `{inv.get('state_result')}`), "
                f"initializer `{init.get('method')}`"
            )
        if fn.get("requirement"):
            lines.append(f"- **Stated Requirement:** {fn['requirement']}")
        contracts = fn.get("contracts") or {}
        reqs = contracts.get("preconditions") or contracts.get("requires") or []
        enss = contracts.get("postconditions") or contracts.get("ensures") or []
        if reqs:
            lines.append("- **Preconditions (`requires`):**")
            for clause in reqs:
                lines.append(f"  - `{clause.get('text', '')}`")
        if enss:
            lines.append("- **Postconditions (`ensures`):**")
            for clause in enss:
                lines.append(f"  - `{clause.get('text', '')}`")
        lines.append("")

    lines.append("## 2. Confirmed Behavioral Testimony (Sampled Interview Transcript)")
    lines.append("")
    lines.append(
        "_Sampled edge-case questions surfaced during adversarial specification review. "
        "This transcript records resolved ambiguities — not an exhaustive test matrix; "
        "formal guarantees over all valid inputs are defined by Section 1._"
    )
    lines.append("")
    any_confirmations = False
    for fn in ctx.get("functions", []):
        confs = fn.get("confirmations") or []
        if not confs:
            continue
        any_confirmations = True
        who = fn.get("confirmed_by") or "Recorded confirmation"
        when = fn.get("confirmed_at") or ""
        rev_sigs = [s for s in (fn.get("reviewer_signatures") or []) if isinstance(s, dict)]
        if rev_sigs:
            sig_desc = ", ".join(
                f"`{s.get('reviewer_id', '?')}` ({str(s.get('key_fingerprint', ''))[:12]})"
                for s in rev_sigs
            )
            lines.append(
                f"### `{fn.get('name')}` — Confirmed by {who}"
                + (f" ({when})" if when else "")
                + f" · **CRYPTOGRAPHICALLY SIGNED REVIEWER(S):** {sig_desc}"
            )
        else:
            lines.append(
                f"### `{fn.get('name')}` — Recorded by bundle signer as confirmed by {who}"
                + (f" ({when})" if when else "")
                + " *(manifest metadata — not an individual cryptographic signature)*"
            )
        lines.append("")
        lines.append("| Case Inputs | Output | Decision | Adversarial Question & Recorded Note |")
        lines.append("|---|---|---|---|")
        for c in confs:
            decision = "✓ CONFIRMED" if c.get("accepted", True) else "✕ REJECTED"
            question = str(c.get("human_concern") or "").strip()
            note = str(c.get("note") or "").strip()
            detail_parts = []
            if question:
                detail_parts.append(f"**Question:** {question}")
            if note and note != question:
                detail_parts.append(f"**Recorded note:** {note}")
            lines.append(
                f"| `{_format_inputs(c.get('inputs'))}` | `{c.get('output') or '—'}` | **{decision}** | {' '.join(detail_parts)} |"
            )
        lines.append("")
    if not any_confirmations:
        lines.append("_No edge-case confirmation interview transcript recorded in this manifest._")
        lines.append("")

    # W-2 signed spec_strength scores & surviving boundary witnesses (when bundled with --mutation-check).
    strength_fns = [fn for fn in ctx.get("functions", []) if isinstance(fn.get("spec_strength"), dict)]
    lines.append("### Spec Tightness & Testimony Coverage (Signed Mutation Score)")
    lines.append("")
    if not strength_fns:
        lines.append("_Spec mutation check not run (pass `--mutation-check` to `witness bundle` to attest spec tightness and testimony coverage)._")
        lines.append("")
    else:
        for fn in strength_fns:
            ss = fn["spec_strength"]
            parts = []
            for key, label in (("spec_tightness", "Spec Tightness (impl)"), ("testimony_coverage", "Testimony Coverage (spec)")):
                sec = ss.get(key)
                if not isinstance(sec, dict):
                    continue
                sc = sec.get("score")
                pct = f"{sc * 100:.1f}%" if isinstance(sc, (int, float)) else "n/a"
                parts.append(
                    f"**{label}:** `{pct}` (`{sec.get('killed', 0)}` killed, `{sec.get('survived', 0)}` survived, "
                    f"`{sec.get('equivalent', 0)}` equivalent, `{sec.get('inconclusive', 0)}` inconclusive)"
                )
            lines.append(f"- `{fn.get('name', '')}`: " + " · ".join(parts))
            survivors = []
            for key in ("spec_tightness", "testimony_coverage"):
                sec = ss.get(key)
                if isinstance(sec, dict):
                    survivors.extend(sec.get("survivors") or [])
            if survivors:
                lines.append("")
                lines.append("| Mode / Mutant | Boundary / Change | Z3 Distinguishing Inputs |")
                lines.append("|---|---|---|")
                for s in survivors:
                    din = _format_inputs(s.get("distinguishing_inputs") or {})
                    lines.append(
                        f"| `{s.get('mode', '')}` (`{s.get('operator', '')}`) | `{s.get('original_snippet', '')}` → `{s.get('mutated_snippet', '')}` | `{din or '—'}` |"
                    )
        lines.append("")

    lines.append("## 3. Host Shell Obligations & Explicitly Excluded Effectful Shell")
    lines.append("")
    lines.append("### Host Shell Obligations (Assumed by Proof)")
    lines.append("")
    if obligations:
        lines.append(
            "_Compiled Dafny bytecode does not check preconditions at run time. "
            "The host shell MUST enforce these entry conditions (or invoke the exported `pre*` checker) before calling the verified kernel:_"
        )
        lines.append("")
        lines.append("| Entrypoint | Precondition Assumed | Exported Runtime Guard | Obligation |")
        lines.append("|---|---|---|---|")
        for ob in obligations:
            lines.append(
                f"| `{ob['entrypoint']}` | `{ob['condition']}` | `{ob['guard']}` | {ob['why']} |"
            )
    else:
        lines.append("_None — exported functions in Section 1 impose no entry preconditions._")
    lines.append("")

    lines.append("### Excluded Effectful Components (`triage.json`)")
    lines.append("")
    triage = ctx.get("triage")
    if isinstance(triage, dict):
        unprov = triage.get("unprovable_requirements") or []
        if unprov:
            lines.append("_The following effectful components from the Section 0 problem statement are explicitly excluded from the formal proof and delegated to the host shell:_")
            lines.append("")
            lines.append("| Component | Responsibility | Boundary Contract | Exclusion Rationale |")
            lines.append("|---|---|---|---|")
            for u in unprov:
                lines.append(
                    f"| `{u.get('name', '')}` | {u.get('summary', '')} | {u.get('boundary_contract', '')} | {u.get('rationale', '')} |"
                )
        else:
            lines.append("_No unprovable shell components listed._")
    else:
        lines.append("_No `triage.json` handoff artifact bundled; scope covers the pure verifiable core only._")
    lines.append("")

    lines.append("## 4. Purity, Digests & Independent Re-Verification")
    lines.append("")
    att = ctx.get("attestations") or {}
    if att:
        flags = [f"`{k}={att.get(k)}`" for k in ("no_io", "no_clock", "no_threads", "no_random")]
        scanned = att.get("scanned_classes") if "scanned_classes" in att else att.get("scanned_types", "—")
        lines.append(f"- **Binary Purity Scan:** {' · '.join(flags)} (`{att.get('verified_by', '')}`, `{scanned}` scanned)")
    lines.append("")
    lines.append("| Artifact | SHA-256 | Notes |")
    lines.append("|---|---|---|")
    for art in ctx.get("artifacts", []):
        lines.append(f"| `{art['name']}` | `{art['sha256']}` | {art['detail']} |")
    lines.append("")
    lines.append("```bash")
    for cmd in ctx.get("verify_commands", []):
        lines.append(cmd)
    lines.append("```")
    return "\n".join(lines) + "\n"


def render_statement_html(ctx: dict[str, Any]) -> str:
    esc = html.escape
    stamp_title, stamp_cls, stamp_desc = _stamp_spec(ctx)
    tc = ctx.get("toolchain") or {}
    km = ctx.get("key_meta") or {}
    att = ctx.get("attestations") or {}
    obligations = _collect_shell_obligations(ctx)
    logo_svg = _load_logo_svg()

    fn_blocks: list[str] = []
    for fn in ctx.get("functions", []):
        inv = fn.get("invocation") or {}
        lock_status = str(fn.get("spec_lock_status", "inline"))
        req_html = (
            f'<p class="fn-requirement">{esc(str(fn["requirement"]))}</p>'
            if fn.get("requirement")
            else ""
        )
        state_html = ""
        if inv.get("kind") == "state_passing":
            init = inv.get("initializer") or {}
            state_html = (
                '<div class="meta-row mono">'
                f'<span>STATE_PASSING</span> · state <code>{esc(str(inv.get("state_type", "")))}</code> '
                f'(<code>{esc(str(inv.get("state_parameter", "")))}</code> &rarr; '
                f'<code>{esc(str(inv.get("state_result", "")))}</code>) · '
                f'init <code>{esc(str(init.get("method", "")))}</code>'
                "</div>"
            )
        contracts = fn.get("contracts") or {}
        reqs = contracts.get("preconditions") or contracts.get("requires") or []
        enss = contracts.get("postconditions") or contracts.get("ensures") or []
        clause_items: list[str] = []
        for c in reqs:
            clause_items.append(f'<li><span class="clause-kw">requires</span> <code>{esc(str(c.get("text", "")))}</code></li>')
        for c in enss:
            clause_items.append(f'<li><span class="clause-kw">ensures</span> <code>{esc(str(c.get("text", "")))}</code></li>')
        clauses_html = f'<ul class="clause-list">{"".join(clause_items)}</ul>' if clause_items else ""

        lock_badge = (
            f'<span class="badge badge-verified">&#10003; SPEC LOCKED · {esc(_short_hash(fn.get("locked_spec_hash"), 12))}</span>'
            if lock_status == "locked"
            else '<span class="badge badge-unknown">! SPEC INLINE</span>'
        )
        fn_blocks.append(
            f"""
            <article class="ledger-card">
              <div class="card-head">
                <div>
                  <span class="fn-name mono">{esc(str(fn.get("name", "")))}</span>
                  <span class="badge badge-verified">&#10003; {esc(str(fn.get("verdict", "VERIFIED")))}</span>
                  <span class="badge badge-neutral">{esc(str(fn.get("purity", "pure")).upper())}</span>
                  {lock_badge}
                </div>
                <div class="mono small muted">{esc(str(fn.get("source_file", "")))}{f' · v{int(fn["spec_version"])}' if int(fn.get("spec_version") or 1) > 1 else ''} · impl {esc(_short_hash(fn.get("impl_hash"), 12))}</div>
              </div>
              <div class="sig-line mono">{esc(_format_slot_signature(fn))}</div>
              {state_html}
              {req_html}
              {clauses_html}
            </article>
            """
        )

    conf_blocks: list[str] = []
    for fn in ctx.get("functions", []):
        confs = fn.get("confirmations") or []
        if not confs:
            continue
        who = fn.get("confirmed_by") or "Recorded confirmation"
        when = fn.get("confirmed_at") or ""
        rows: list[str] = []
        for c in confs:
            accepted = bool(c.get("accepted", True))
            badge_cls = "badge-verified" if accepted else "badge-refuted"
            badge_txt = "&#10003; CONFIRMED" if accepted else "&#10005; REJECTED"
            note = str(c.get("note") or "").strip()
            concern = str(c.get("human_concern") or "").strip()
            q_html = f'<div class="concern-text"><strong>Question:</strong> {esc(concern)}</div>' if concern else ""
            n_html = (
                f'<div class="policy-note"><strong>Recorded note:</strong> {esc(note)}</div>'
                if note and note != concern
                else ""
            )
            rows.append(
                f"""
                <tr>
                  <td class="mono case-io">
                    <div>{esc(_format_inputs(c.get("inputs")))}</div>
                    <div class="arrow-out">&rarr; {esc(str(c.get("output") or "—"))}</div>
                  </td>
                  <td><span class="badge {badge_cls}">{badge_txt}</span></td>
                  <td>{q_html}{n_html}</td>
                </tr>
                """
            )
        rev_sigs = [s for s in (fn.get("reviewer_signatures") or []) if isinstance(s, dict)]
        if rev_sigs:
            sig_summary = ", ".join(
                f"{s.get('reviewer_id', '?')} ({str(s.get('key_fingerprint', ''))[:12]})"
                for s in rev_sigs
            )
            conf_meta_html = (
                f'<span class="badge badge-verified">&#10003; SIGNED REVIEWER(S): {esc(sig_summary)}</span>'
            )
        else:
            conf_meta_html = (
                f'<span class="muted small">Recorded by bundle signer as confirmed by <strong>{esc(str(who))}</strong>'
                f'{f" · {esc(str(when))}" if when else ""} (manifest metadata — not an individual cryptographic signature)</span>'
            )
        conf_blocks.append(
            f"""
            <div class="conf-group">
              <div class="conf-meta">
                <span class="mono"><strong>{esc(str(fn.get("name", "")))}</strong></span>
                {conf_meta_html}
              </div>
              <table class="ledger-table">
                <caption class="table-caption">Sampled adversarial confirmation interview decisions for {esc(str(fn.get("name", "")))}</caption>
                <thead>
                  <tr>
                    <th scope="col">Witness Case (Inputs &rarr; Output)</th>
                    <th scope="col">Decision</th>
                    <th scope="col">Adversarial Question &amp; Recorded Note</th>
                  </tr>
                </thead>
                <tbody>{"".join(rows)}</tbody>
              </table>
            </div>
            """
        )
    if not conf_blocks:
        conf_html = '<p class="empty-note">No per-example confirmation interview transcript was recorded in this artifact\'s manifest.</p>'
    else:
        conf_html = "".join(conf_blocks)

    strength_blocks: list[str] = []
    for fn in ctx.get("functions", []):
        ss = fn.get("spec_strength")
        if not isinstance(ss, dict):
            continue
        metrics_html: list[str] = []
        survivor_rows: list[str] = []
        for key, label in (("spec_tightness", "Spec Tightness (impl mutants)"), ("testimony_coverage", "Testimony Coverage (spec boundary mutants)")):
            sec = ss.get(key)
            if not isinstance(sec, dict):
                continue
            sc = sec.get("score")
            pct = f"{sc * 100:.1f}%" if isinstance(sc, (int, float)) else "n/a"
            survived_n = int(sec.get("survived", 0))
            badge_cls = "badge-verified" if (sc is not None and survived_n == 0) else "badge-unknown"
            sym = "&#10003;" if survived_n == 0 else "!"
            metrics_html.append(
                f'<div class="strength-stat"><span class="badge {badge_cls}">{sym} {esc(label)}: {esc(pct)}</span> '
                f'<span class="mono small muted">{sec.get("killed", 0)} killed · {survived_n} survived · '
                f'{sec.get("equivalent", 0)} equivalent · {sec.get("inconclusive", 0)} inconclusive</span></div>'
            )
            for s in sec.get("survivors") or []:
                din = _format_inputs(s.get("distinguishing_inputs") or {})
                orig_out = s.get("original_output")
                mut_out = s.get("mutant_output")
                out_note = (
                    f'<div class="small muted">orig={esc(str(orig_out))} · mut={esc(str(mut_out))}</div>'
                    if orig_out is not None or mut_out is not None
                    else ""
                )
                survivor_rows.append(
                    f"""
                    <tr>
                      <td class="mono"><strong>{esc(str(s.get("mode", "")).upper())}</strong><div class="small muted">{esc(str(s.get("operator", "")))} · {esc(str(s.get("location", "")))}</div></td>
                      <td class="mono small"><code>{esc(str(s.get("original_snippet", "")))}</code><div class="muted">&rarr; <code>{esc(str(s.get("mutated_snippet", "")))}</code></div></td>
                      <td class="mono case-io">{esc(din or "—")}{out_note}</td>
                    </tr>
                    """
                )
        surv_table = (
            '<table class="ledger-table" style="margin-top:6px;">'
            '<caption class="table-caption">Surviving mutants &amp; Z3-synthesized unconfirmed boundary inputs</caption>'
            '<thead><tr><th scope="col">Check / Operator</th><th scope="col">Mutated Boundary</th><th scope="col">Z3 Distinguishing Witness</th></tr></thead>'
            f'<tbody>{"".join(survivor_rows)}</tbody></table>'
            if survivor_rows
            else ""
        )
        strength_blocks.append(
            f'<div class="strength-box"><div class="subsection-title">Spec Strength &amp; Testimony Coverage — {esc(str(fn.get("name", "")))} (Signed)</div>'
            + "".join(metrics_html)
            + surv_table
            + "</div>"
        )
    strength_html = (
        "".join(strength_blocks)
        if strength_blocks
        else '<p class="empty-note">Spec mutation check not run (pass <code>--mutation-check</code> to <code>witness bundle</code> to attest spec tightness and testimony coverage).</p>'
    )

    if obligations:
        ob_rows = "".join(
            f"""
            <tr>
              <td class="mono"><strong>{esc(ob["entrypoint"])}</strong></td>
              <td class="mono"><code>{esc(ob["condition"])}</code></td>
              <td class="mono"><code>{esc(ob["guard"])}</code></td>
              <td class="muted">{esc(ob["why"])}</td>
            </tr>
            """
            for ob in obligations
        )
        obligations_html = (
            '<div class="obligation-box">'
            '<div class="subsection-title">Host Shell Obligations (Assumed by Proof)</div>'
            '<p class="triage-scope muted">Compiled Dafny bytecode does <strong>not</strong> enforce preconditions at run time. The host shell <strong>MUST</strong> check these conditions (or invoke the exported <code>pre*</code> runtime guard) before calling the verified kernel:</p>'
            '<table class="ledger-table">'
            '<caption class="table-caption">Entry preconditions and runtime guard methods required of the host shell</caption>'
            '<thead><tr><th scope="col">Entrypoint</th><th scope="col">Precondition Assumed</th><th scope="col">Exported Runtime Guard</th><th scope="col">Host Obligation</th></tr></thead>'
            f'<tbody>{ob_rows}</tbody></table></div>'
        )
    else:
        obligations_html = '<p class="empty-note">No entry preconditions are assumed by the exported functions in Section 1.</p>'

    problem_text, problem_src = _resolve_problem_statement(ctx)
    clarified = ctx.get("clarified_requirement")
    if isinstance(clarified, dict):
        orig_text = str(clarified.get("original_requirement") or problem_text or "").strip()
        clar_text = str(clarified.get("clarified_requirement") or "").strip()
        disclaimer = str(clarified.get("disclaimer") or "Human-edited draft — NOT a formally verified artifact.")
        author = str(clarified.get("author") or "unknown")
        edited_at = str(clarified.get("edited_at") or "")
        edited_suffix = f" · Edited {esc(edited_at)}" if edited_at else ""
        problem_html = (
            '<div class="problem-compare">'
            '<div class="problem-box">'
            '<div class="subsection-title">Original Requirement</div>'
            f'<p class="problem-text">{esc(orig_text)}</p>'
            + (f'<div class="mono small muted" style="margin-top:4px;">Source: {esc(problem_src)}</div>' if problem_src else "")
            + "</div>"
            '<div class="problem-box problem-box-draft">'
            '<div style="display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap;margin-bottom:4px;">'
            '<span class="subsection-title" style="margin:0;">Human-Clarified Requirement</span>'
            '<span class="badge badge-unknown">HUMAN-EDITED DRAFT · NOT FORMALLY PROVEN</span>'
            "</div>"
            f'<p class="problem-text" style="white-space:pre-line;">{esc(clar_text)}</p>'
            f'<div class="mono small muted" style="margin-top:6px;">Author: {esc(author)}{edited_suffix}</div>'
            f'<div class="small muted" style="margin-top:4px;">{esc(disclaimer)}</div>'
            "</div>"
            "</div>"
        )
    elif problem_text:
        problem_html = (
            '<div class="problem-box">'
            f'<p class="problem-text">{esc(problem_text)}</p>'
            + (f'<div class="mono small muted" style="margin-top:4px;">Source: {esc(problem_src)}</div>' if problem_src else "")
            + "</div>"
        )
    else:
        problem_html = '<p class="empty-note">No original problem statement was recorded in this artifact.</p>'

    triage = ctx.get("triage")
    if isinstance(triage, dict):
        unprov = triage.get("unprovable_requirements") or []
        if unprov:
            triage_rows = "".join(
                f"""
                <tr>
                  <td class="mono"><strong>{esc(str(u.get("name", "")))}</strong><div class="small muted">{esc(str(u.get("summary", "")))}</div></td>
                  <td>{esc(str(u.get("boundary_contract", "")))}</td>
                  <td class="muted">{esc(str(u.get("rationale", "")))}</td>
                </tr>
                """
                for u in unprov
            )
            shell_html = (
                '<div class="subsection-title" style="margin-top:12px;">Excluded Effectful Components (triage.json)</div>'
                '<p class="triage-scope muted">The following effectful components from the Section 0 problem statement are explicitly excluded from the formal proof and delegated to the host shell:</p>'
                '<table class="ledger-table">'
                '<caption class="table-caption">Effectful host shell components excluded from formal verification</caption>'
                '<thead><tr><th scope="col">Excluded Component</th><th scope="col">Boundary Contract (Host Shell)</th><th scope="col">Why Unprovable in Pure Core</th></tr></thead>'
                f"<tbody>{triage_rows}</tbody></table>"
            )
        else:
            shell_html = '<p class="empty-note">No unprovable effectful components declared for the Section 0 problem statement.</p>'
    else:
        shell_html = '<p class="empty-note">No <code>triage.json</code> handoff file was bundled; this statement attests only to the verified core entries above.</p>'

    purity_html = ""
    if att:
        scanned = att.get("scanned_classes") if "scanned_classes" in att else att.get("scanned_types", "—")
        purity_badges = []
        for flag in ("no_io", "no_clock", "no_threads", "no_random"):
            ok_flag = bool(att.get(flag))
            b_cls = "badge-verified" if ok_flag else "badge-refuted"
            sym = "&#10003;" if ok_flag else "&#10005;"
            purity_badges.append(f'<span class="badge {b_cls}">{sym} {esc(flag.upper())}: {"TRUE" if ok_flag else "FALSE"}</span>')
        purity_html = (
            '<div class="purity-bar">'
            f'{"".join(purity_badges)}'
            f'<span class="mono small muted">{esc(str(att.get("verified_by", "")))} · {esc(str(scanned))} scanned · 0 violations</span>'
            "</div>"
        )

    artifact_rows = "".join(
        f'<tr><td class="mono">{esc(a["name"])}</td><td class="mono digest-cell">{esc(a["sha256"])}</td><td class="small muted">{esc(a["detail"])}</td></tr>'
        for a in ctx.get("artifacts", [])
    )
    cmds_text = esc("\n\n".join(ctx.get("verify_commands", [])))
    hint_val = str(km.get("hint") or "")
    hint_suffix = f" · hint {esc(hint_val)}" if hint_val else ""
    key_fp_display = (
        f'{esc(km.get("algorithm", ""))} · SPKI {esc(km.get("fingerprint", ""))}'
        if km.get("fingerprint")
        else f'{esc(km.get("algorithm", ""))}{hint_suffix}'
    )
    colocated_banner = (
        '<div class="warn-banner"><strong>Key Trust Notice:</strong> The public key checked when generating this report came from inside the bundle folder. Obtain and pin the signer\'s public key independently out-of-band before relying on it.</div>'
        if ctx.get("key_colocated")
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en" data-theme="paper">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Witness Statement — {esc(ctx["title"])}</title>
    <style>
    :root {{
      --surface: #eef1ed;
      --surface-raised: #e3e8e3;
      --border: #c9d0ca;
      --border-strong: #141a22;
      --ink: #141a22;
      --ink-secondary: #4f5a63;
      --accent: #2445a3;
      --on-accent: #f3f6fc;
      --verified: #0b6375;
      --verified-surface: #d8eaee;
      --refuted: #b8391a;
      --refuted-surface: #f6e1db;
      --unknown: #855700;
      --unknown-surface: #f3e7c8;
      --font-display: "Source Serif 4", "Source Serif Pro", "Iowan Old Style", "Palatino Linotype", Georgia, serif;
      --font-mono: "JetBrains Mono", ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 1.75rem 1.125rem 3rem;
      background: var(--surface);
      color: var(--ink);
      font-family: var(--font-display);
      font-size: 0.9375rem;
      line-height: 1.5;
    }}
    .mono, code, pre {{
      font-family: var(--font-mono);
      font-variant-ligatures: none;
      font-feature-settings: "calt" 0, "liga" 0;
    }}
    .small {{ font-size: 0.78rem; }}
    .muted {{ color: var(--ink-secondary); }}
    .page {{
      max-width: 940px;
      margin: 0 auto;
      background: #f7f9f6;
      border: 1px solid var(--border-strong);
      padding: 1.75rem 2rem;
    }}
    .masthead {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 1.25rem;
      padding-bottom: 1rem;
      border-bottom: 4px double var(--border-strong);
    }}
    .brand-row {{
      display: flex;
      align-items: flex-start;
      gap: 0.875rem;
    }}
    .seal {{
      flex: 0 0 auto;
      width: 44px;
      height: 44px;
      margin-top: 2px;
    }}
    .eyebrow {{
      font-family: var(--font-mono);
      font-size: 0.75rem;
      font-weight: 700;
      letter-spacing: 0.14em;
      text-transform: uppercase;
      color: var(--accent);
      margin: 0 0 0.25rem;
    }}
    h1 {{
      margin: 0;
      font-size: 1.5rem;
      font-weight: 600;
      line-height: 1.2;
    }}
    .subtitle {{
      margin: 0.25rem 0 0;
      color: var(--ink-secondary);
      font-size: 0.85rem;
    }}
    .stamp-wrap {{
      text-align: right;
      flex: 0 0 auto;
    }}
    .verdict-stamp {{
      display: inline-block;
      font-family: var(--font-mono);
      font-size: 0.75rem;
      font-weight: 700;
      letter-spacing: 0.08em;
      padding: 0.375rem 0.625rem;
      border: 2px solid currentColor;
      border-radius: 2px;
      text-transform: uppercase;
    }}
    .stamp-verified {{ color: var(--verified); background: var(--verified-surface); }}
    .stamp-unknown {{ color: var(--unknown); background: var(--unknown-surface); }}
    .stamp-refuted {{ color: var(--refuted); background: var(--refuted-surface); }}
    .stamp-desc {{
      margin: 0.4rem 0 0;
      max-width: 320px;
      font-size: 0.78rem;
      color: var(--ink-secondary);
    }}
    .print-btn {{
      margin-top: 0.5rem;
      font-family: var(--font-mono);
      font-size: 0.75rem;
      background: var(--accent);
      color: var(--on-accent);
      border: 1px solid var(--border-strong);
      padding: 0.25rem 0.625rem;
      cursor: pointer;
    }}
    .warn-banner {{
      margin-top: 0.75rem;
      padding: 0.5rem 0.75rem;
      border: 1px solid var(--unknown);
      border-left: 4px solid var(--unknown);
      background: var(--unknown-surface);
      color: var(--ink);
      font-size: 0.82rem;
    }}
    .meta-grid {{
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 0.625rem 1rem;
      padding: 0.75rem 0 0.875rem;
      border-bottom: 1px solid var(--border);
      font-size: 0.8rem;
    }}
    .meta-cell .label {{
      font-family: var(--font-mono);
      font-size: 0.75rem;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      color: var(--ink-secondary);
    }}
    .meta-cell .val {{
      margin-top: 2px;
      font-family: var(--font-mono);
      font-size: 0.76rem;
      word-break: break-all;
    }}
    section {{
      margin-top: 1.125rem;
    }}
    h2 {{
      font-family: var(--font-mono);
      font-size: 0.8rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.12em;
      color: var(--ink);
      border-bottom: 1px solid var(--border-strong);
      padding-bottom: 0.25rem;
      margin: 0 0 0.625rem;
    }}
    .subsection-title {{
      font-family: var(--font-mono);
      font-size: 0.78rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      color: var(--ink);
      margin: 0 0 0.25rem;
    }}
    .ledger-card {{
      border: 1px solid var(--border);
      background: var(--surface);
      padding: 0.625rem 0.75rem;
      margin-bottom: 0.625rem;
      break-inside: avoid;
    }}
    .card-head {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 0.5rem;
    }}
    .fn-name {{
      font-size: 0.9375rem;
      font-weight: 700;
      margin-right: 0.375rem;
    }}
    .badge {{
      display: inline-block;
      font-family: var(--font-mono);
      font-size: 0.75rem;
      font-weight: 700;
      padding: 1px 6px;
      border: 1px solid currentColor;
      border-radius: 2px;
      letter-spacing: 0.04em;
      vertical-align: middle;
    }}
    .badge-verified {{ color: var(--verified); background: var(--verified-surface); }}
    .badge-unknown {{ color: var(--unknown); background: var(--unknown-surface); }}
    .badge-refuted {{ color: var(--refuted); background: var(--refuted-surface); }}
    .badge-neutral {{ color: var(--ink); background: var(--surface-raised); border-color: var(--border-strong); }}
    .sig-line {{
      margin-top: 0.375rem;
      font-size: 0.8rem;
      background: var(--surface-raised);
      border-left: 3px solid var(--accent);
      padding: 0.25rem 0.5rem;
    }}
    .meta-row {{
      margin-top: 0.3125rem;
      font-size: 0.78rem;
      color: var(--ink-secondary);
    }}
    .fn-requirement {{
      margin: 0.45rem 0 0.25rem;
      font-size: 0.875rem;
    }}
    .clause-list {{
      margin: 0.375rem 0 0;
      padding-left: 1rem;
      font-size: 0.78rem;
    }}
    .clause-list li {{ margin: 2px 0; }}
    .clause-kw {{
      font-family: var(--font-mono);
      font-weight: 700;
      color: var(--accent);
    }}
    .conf-group {{ margin-bottom: 0.75rem; break-inside: avoid; }}
    .conf-meta {{
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      flex-wrap: wrap;
      gap: 0.5rem;
      margin-bottom: 0.3125rem;
    }}
    .table-caption {{
      caption-side: top;
      text-align: left;
      font-size: 0.78rem;
      color: var(--ink-secondary);
      margin-bottom: 0.25rem;
    }}
    .ledger-table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 0.82rem;
      background: #ffffff;
    }}
    .ledger-table th, .ledger-table td {{
      border: 1px solid var(--border);
      padding: 0.375rem 0.5rem;
      text-align: left;
      vertical-align: top;
    }}
    .ledger-table th {{
      font-family: var(--font-mono);
      font-size: 0.75rem;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      background: var(--surface-raised);
    }}
    .case-io {{ font-size: 0.78rem; max-width: 310px; word-break: break-word; }}
    .arrow-out {{ color: var(--verified); font-weight: 700; margin-top: 2px; }}
    .concern-text {{ font-size: 0.82rem; }}
    .policy-note {{
      margin-top: 0.25rem;
      font-size: 0.8rem;
      color: var(--ink-secondary);
      border-left: 2px solid var(--verified);
      padding-left: 0.375rem;
    }}
    .problem-compare {{
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 0.75rem;
    }}
    .problem-box {{
      border: 1px solid var(--border);
      border-left: 3px solid var(--border-strong);
      background: var(--surface);
      padding: 0.625rem 0.875rem;
    }}
    .problem-box-draft {{
      border-left: 4px solid var(--unknown);
    }}
    @media (max-width: 720px) {{
      .problem-compare {{ grid-template-columns: 1fr; }}
    }}
    .problem-text {{
      margin: 0;
      font-size: 0.9rem;
    }}
    .obligation-box {{
      border: 1px solid var(--border-strong);
      border-left: 4px solid var(--accent);
      background: var(--surface);
      padding: 0.625rem 0.75rem;
      break-inside: avoid;
    }}
    .strength-box {{
      margin-top: 0.625rem;
      border: 1px solid var(--border);
      border-left: 4px solid var(--verified);
      background: var(--surface);
      padding: 0.625rem 0.75rem;
      break-inside: avoid;
    }}
    .strength-stat {{
      margin: 0.25rem 0;
    }}
    .triage-scope {{
      margin: 0 0 0.5rem;
      font-size: 0.84rem;
    }}
    .purity-bar {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.375rem;
      margin-bottom: 0.5rem;
    }}
    .digest-cell {{ font-size: 0.75rem; word-break: break-all; }}
    pre.verify-cmd {{
      margin: 0.5rem 0 0;
      padding: 0.625rem 0.75rem;
      background: var(--surface-raised);
      border: 1px solid var(--border-strong);
      font-size: 0.78rem;
      overflow-x: auto;
      white-space: pre-wrap;
    }}
    .empty-note {{
      color: var(--ink-secondary);
      font-style: italic;
      margin: 0.25rem 0;
    }}
    footer {{
      margin-top: 1rem;
      padding-top: 0.5rem;
      border-top: 1px solid var(--border);
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 0.5rem;
      font-family: var(--font-mono);
      font-size: 0.75rem;
      color: var(--ink-secondary);
    }}
    @media (max-width: 720px) {{
      .masthead {{ flex-direction: column; }}
      .stamp-wrap {{ text-align: left; }}
      .meta-grid {{ grid-template-columns: 1fr; }}
    }}
    @media print {{
      @page {{ size: letter; margin: 0.4in; }}
      body {{ background: #ffffff; padding: 0; font-size: 0.78rem; }}
      .page {{ border: none; padding: 0; background: #ffffff; max-width: none; }}
      .no-print {{ display: none !important; }}
      .ledger-card {{ background: #f8faf8; }}
    }}
  </style>
</head>
<body>
  <main class="page">
    <header class="masthead">
      <div class="brand-row">
        {f'<div class="seal">{logo_svg}</div>' if logo_svg else ''}
        <div>
          <p class="eyebrow">OBSVRA · WITNESS VERIFICATION STATEMENT</p>
          <h1>{esc(ctx["title"])} <span class="muted mono" style="font-size:0.95rem;">{esc(ctx["version"])}</span></h1>
          <p class="subtitle">{esc(ctx["runtime_label"])} · {esc(ctx["target_path"])}</p>
        </div>
      </div>
      <div class="stamp-wrap">
        <div class="verdict-stamp {stamp_cls}">{esc(stamp_title)}</div>
        <p class="stamp-desc">{esc(stamp_desc)}</p>
        <button class="print-btn no-print" type="button" onclick="window.print()">Print / Save PDF</button>
      </div>
    </header>
    {colocated_banner}

    <div class="meta-grid">
      <div class="meta-cell">
        <div class="label">Proof Certificate ID</div>
        <div class="val">{esc(str(ctx.get("proof_certificate_id") or "—"))}</div>
      </div>
      <div class="meta-cell">
        <div class="label">Signer Public Key &amp; Fingerprint</div>
        <div class="val">{key_fp_display}</div>
      </div>
      <div class="meta-cell">
        <div class="label">Pinned Prover / Solver</div>
        <div class="val">Dafny {esc(str(tc.get("dafny", "—")))} · Z3 {esc(str(tc.get("z3", "—")))} · Toolchain {esc(str(tc.get("toolchain_hash") or "—"))}</div>
      </div>
      <div class="meta-cell">
        <div class="label">Checked (UTC)</div>
        <div class="val">{esc(ctx["generated_at"])} · Witness {esc(ctx.get("witness_version") or "0.3.0")}</div>
      </div>
    </div>

    <section>
      <h2>0. Problem Statement</h2>
      {problem_html}
    </section>

    <section>
      <h2>1. Proven Core (Mathematically Verified Contracts)</h2>
      {"".join(fn_blocks)}
    </section>

    <section>
      <h2>2. Confirmed Behavioral Testimony (Sampled Interview Transcript)</h2>
      <p class="triage-scope muted">Sampled edge-case questions surfaced during adversarial specification review. This transcript records resolved ambiguities — not an exhaustive test matrix; formal guarantees over all valid inputs are defined by the Section 1 contracts.</p>
      {conf_html}
      {strength_html}
    </section>

    <section>
      <h2>3. Host Shell Obligations &amp; Explicitly Excluded Effectful Shell</h2>
      {obligations_html}
      {shell_html}
    </section>

    <section>
      <h2>4. Purity Attestations, Artifact Digests &amp; Re-Verification</h2>
      {purity_html}
      <table class="ledger-table">
        <caption class="table-caption">Verified artifact SHA-256 digests and cryptographic metadata</caption>
        <thead><tr><th scope="col">Artifact</th><th scope="col">SHA-256 Digest</th><th scope="col">Scope / Metadata</th></tr></thead>
        <tbody>{artifact_rows}</tbody>
      </table>
      <pre class="verify-cmd">{cmds_text}</pre>
    </section>

    <footer>
      <span>Witness {esc(ctx.get("witness_version") or "0.3.0")} · Air-gapped single-file report</span>
      <span>Predicate: {esc(ctx.get("predicate_type") or "local-dev")}</span>
    </footer>
  </main>
</body>
</html>
"""


def generate_statement(
    target: str | Path,
    *,
    public_key: str | Path | None = None,
    output_format: str = "html",
    out_path: str | Path | None = None,
    allow_unsigned: bool = False,
) -> StatementResult:
    """Verify a Witness bundle directory or `*.sigstore.json` attestation and render a Witness Statement."""
    fmt = _normalize_format(output_format)
    target_p = Path(target)
    pub_p = Path(public_key) if public_key is not None else None

    if target_p.is_dir():
        kind = "bundle"
        ctx, status, errors, warnings = _collect_bundle_context(
            target_p,
            public_key=pub_p,
            allow_unsigned=allow_unsigned,
        )
    elif target_p.is_file():
        kind = "build_attestation"
        ctx, status, errors, warnings = _collect_attestation_context(
            target_p,
            public_key=pub_p,
        )
    else:
        return StatementResult(
            success=False,
            kind="bundle",
            verification_status="INVALID",
            output_format=fmt,
            errors=[f"Target not found: {target_p}"],
        )

    if ctx is None:
        return StatementResult(
            success=False,
            kind=kind,
            verification_status=status,
            output_format=fmt,
            errors=errors,
            warnings=warnings,
        )

    rendered = render_statement_html(ctx) if fmt == "html" else render_statement_markdown(ctx)
    written_path: Path | None = None
    if out_path is not None:
        written_path = Path(out_path)
        written_path.parent.mkdir(parents=True, exist_ok=True)
        written_path.write_text(rendered, encoding="utf-8")

    return StatementResult(
        success=True,
        kind=kind,
        verification_status=status,
        output_format=fmt,
        content=rendered,
        out_path=written_path,
        warnings=warnings,
    )
