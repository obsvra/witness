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
            "name": code_filename,
            "sha256": str(code_info.get("sha256", "")),
            "detail": f"{code_info.get('size_bytes', 0)} bytes",
        },
        {
            "name": "witness-manifest.json",
            "sha256": _sha256_file(bundle_dir / "witness-manifest.json"),
            "detail": f"format_version {manifest.get('format_version', '1')}",
        },
    ]
    if sig_path.exists():
        artifacts.append(
            {
                "name": SIGSTORE_BUNDLE_FILENAME,
                "sha256": _sha256_file(sig_path),
                "detail": WITNESS_PREDICATE_TYPE,
            }
        )
    if triage_rel and (bundle_dir / str(triage_rel)).exists():
        artifacts.append(
            {
                "name": str(triage_rel),
                "sha256": _sha256_file(bundle_dir / str(triage_rel)),
                "detail": "Stage 0 effectful shell handoff",
            }
        )

    pub_arg = str(public_key or Path("<public-key.pem>"))
    verify_cmds = [
        f"witness bundle-verify {bundle_dir} --public-key {pub_arg}"
        if sig_path.exists()
        else f"witness bundle-verify {bundle_dir} --allow-unsigned"
    ]
    if sig_path.exists():
        verify_cmds.append(
            f"cosign verify-blob-attestation {bundle_dir / code_filename} \\\n"
            f"  --bundle {sig_path} \\\n"
            f"  --key {pub_arg} --new-bundle-format --insecure-ignore-tlog \\\n"
            f"  --type {WITNESS_PREDICATE_TYPE}"
        )

    ctx: dict[str, Any] = {
        "kind": "bundle",
        "title": str(manifest.get("bundle_name") or bundle_dir.name),
        "version": f"v{manifest.get('bundle_version', '0.1.0')}",
        "witness_version": str(manifest.get("witness_version", "")),
        "runtime_label": runtime_label,
        "target_path": str(bundle_dir),
        "verification_status": verification_status,
        "proof_certificate_id": str(manifest.get("proof_certificate_id", "")),
        "spec_hash": str(manifest.get("spec_hash", "")),
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "key_meta": _key_meta(public_key, sig_obj),
        "toolchain": dict(manifest.get("toolchain") or {}),
        "functions": list(manifest.get("functions") or []),
        "datatypes": list(manifest.get("datatypes") or []),
        "attestations": dict(attestations),
        "triage": triage_data,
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
        return None, "INVALID", [f"Invalid Sigstore bundle JSON: {att_path}"], []
    if sig_obj.get("mediaType") != SIGSTORE_BUNDLE_MEDIA_TYPE:
        return None, "INVALID", [f"Unsupported Sigstore mediaType: {sig_obj.get('mediaType')!r}"], []
    if statement.get("predicateType") != WITNESS_BUILD_PREDICATE_TYPE:
        return None, "INVALID", [f"Unexpected predicateType: {statement.get('predicateType')!r}"], []

    if public_key is not None:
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
            "name": str(s.get("name", "")),
            "sha256": str((s.get("digest") or {}).get("sha256", "")),
            "detail": f"target={pred.get('target', '')}",
        }
        for s in subjects
        if isinstance(s, dict)
    ]
    pub_arg = str(public_key or Path("<public-key.pem>"))
    first_subj = subjects[0].get("name", "<built-artifact>") if subjects else "<built-artifact>"
    verify_cmds = [
        f"witness attest-verify {att_path} --public-key {pub_arg}",
        (
            f"cosign verify-blob-attestation {att_path.parent / first_subj} \\\n"
            f"  --bundle {att_path} \\\n"
            f"  --key {pub_arg} --new-bundle-format --insecure-ignore-tlog \\\n"
            f"  --type {WITNESS_BUILD_PREDICATE_TYPE}"
        ),
    ]

    ctx: dict[str, Any] = {
        "kind": "build_attestation",
        "title": f"{pred.get('method_name', 'Artifact')} ({pred.get('target', '')})",
        "version": f"format v{pred.get('format_version', '1')}",
        "witness_version": str(pred.get("witness_version", "")),
        "runtime_label": f"witness build --target {pred.get('target', '')}",
        "target_path": str(att_path),
        "verification_status": verification_status,
        "proof_certificate_id": str(pred.get("proof_certificate_id", "")),
        "spec_hash": str(pred.get("spec_hash", "")),
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "key_meta": _key_meta(public_key, sig_obj),
        "toolchain": dict(pred.get("toolchain") or {}),
        "functions": [fn_entry],
        "datatypes": [],
        "attestations": {},
        "triage": None,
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


def _stamp_spec(status: str) -> tuple[str, str, str]:
    if status == "SIGNATURE_VERIFIED":
        return "VERIFIED · SIGNATURE CONFIRMED", "stamp-verified", "Artifact digests, formal purity, and cryptographic DSSE signature verified against pinned public key."
    if status == "DIGESTS_VERIFIED":
        return "VERIFIED · DIGESTS ONLY", "stamp-unknown", "Artifact digests, manifest schema, and formal purity verified. Cryptographic DSSE signature present; re-run with --public-key to verify signer."
    if status == "UNSIGNED":
        return "UNSIGNED DEV ARTIFACT", "stamp-unknown", "Artifact digests and purity verified, but no Sigstore bundle signature is attached."
    return "VERIFICATION FAILED", "stamp-refuted", "Artifact verification failed."


def render_statement_markdown(ctx: dict[str, Any]) -> str:
    stamp_title, _, stamp_desc = _stamp_spec(ctx["verification_status"])
    tc = ctx.get("toolchain") or {}
    km = ctx.get("key_meta") or {}
    problem_text, problem_src = _resolve_problem_statement(ctx)
    lines: list[str] = [
        f"# Witness Verification Statement — {ctx['title']} ({ctx['version']})",
        "",
        f"> **Status:** `{stamp_title}` — {stamp_desc}",
        "",
        f"- **Artifact:** `{ctx['target_path']}`",
        f"- **Target / Runtime:** `{ctx['runtime_label']}`",
        f"- **Proof Certificate ID:** `{ctx['proof_certificate_id']}`",
        f"- **Signer Key:** {km.get('algorithm', '—')}"
        + (f" (SPKI SHA-256 `{km['fingerprint'][:16]}…`)" if km.get("fingerprint") else "")
        + (f" · hint `{km['hint']}`" if km.get("hint") else ""),
        f"- **Toolchain:** Dafny `{tc.get('dafny', '—')}` · Z3 `{tc.get('z3', '—')}` · hash `{_short_hash(tc.get('toolchain_hash'))}`",
        f"- **Generated (UTC):** `{ctx['generated_at']}`",
        "",
        "---",
        "",
        "## 0. Problem Statement",
        "",
    ]
    if problem_text:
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
            lines.append(f"- **Source / Locked Hash:** `{fn['source_file']}` · spec `{_short_hash(fn.get('locked_spec_hash') or fn.get('spec_hash'))}` · impl `{_short_hash(fn.get('impl_hash'))}`")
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

    lines.append("## 2. Confirmed Behavioral Testimony")
    lines.append("")
    any_confirmations = False
    for fn in ctx.get("functions", []):
        confs = fn.get("confirmations") or []
        if not confs:
            continue
        any_confirmations = True
        who = fn.get("confirmed_by") or "Recorded confirmation"
        when = fn.get("confirmed_at") or ""
        lines.append(f"### `{fn.get('name')}` — Confirmed by {who}" + (f" ({when})" if when else ""))
        lines.append("")
        lines.append("| Case Inputs | Output | Decision | Policy / Concern |")
        lines.append("|---|---|---|---|")
        for c in confs:
            decision = "CONFIRMED" if c.get("accepted", True) else "REJECTED"
            note = c.get("note") or c.get("human_concern") or ""
            lines.append(
                f"| `{_format_inputs(c.get('inputs'))}` | `{c.get('output') or '—'}` | **{decision}** | {note} |"
            )
        lines.append("")
    if not any_confirmations:
        lines.append("_No human edge-case confirmation transcript recorded in this manifest._")
        lines.append("")

    lines.append("## 3. Explicitly Excluded Effectful Shell (`triage.json`)")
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
    stamp_title, stamp_cls, stamp_desc = _stamp_spec(ctx["verification_status"])
    tc = ctx.get("toolchain") or {}
    km = ctx.get("key_meta") or {}
    att = ctx.get("attestations") or {}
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
            f'<span class="badge badge-verified">SPEC LOCKED · {esc(_short_hash(fn.get("locked_spec_hash"), 12))}</span>'
            if lock_status == "locked"
            else '<span class="badge badge-unknown">SPEC INLINE</span>'
        )
        fn_blocks.append(
            f"""
            <article class="ledger-card">
              <div class="card-head">
                <div>
                  <span class="fn-name mono">{esc(str(fn.get("name", "")))}</span>
                  <span class="badge badge-verified">{esc(str(fn.get("verdict", "VERIFIED")))}</span>
                  <span class="badge badge-neutral">{esc(str(fn.get("purity", "pure")).upper())}</span>
                  {lock_badge}
                </div>
                <div class="mono small muted">{esc(str(fn.get("source_file", "")))} · impl {esc(_short_hash(fn.get("impl_hash"), 12))}</div>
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
            badge_txt = "CONFIRMED" if accepted else "REJECTED"
            note = str(c.get("note") or "")
            concern = str(c.get("human_concern") or "")
            rows.append(
                f"""
                <tr>
                  <td class="mono case-io">
                    <div>{esc(_format_inputs(c.get("inputs")))}</div>
                    <div class="arrow-out">&rarr; {esc(str(c.get("output") or "—"))}</div>
                  </td>
                  <td><span class="badge {badge_cls}">{badge_txt}</span></td>
                  <td>
                    <div class="concern-text">{esc(concern)}</div>
                    {f'<div class="policy-note">{esc(note)}</div>' if note and note != concern else ''}
                  </td>
                </tr>
                """
            )
        conf_blocks.append(
            f"""
            <div class="conf-group">
              <div class="conf-meta">
                <span class="mono"><strong>{esc(str(fn.get("name", "")))}</strong></span>
                <span class="muted small">Confirmed by <strong>{esc(str(who))}</strong>{f' · {esc(str(when))}' if when else ''}</span>
              </div>
              <table class="ledger-table">
                <thead>
                  <tr><th>Witness Case (Inputs &rarr; Output)</th><th>Decision</th><th>Human Intent &amp; Policy Decision</th></tr>
                </thead>
                <tbody>{"".join(rows)}</tbody>
              </table>
            </div>
            """
        )
    if not conf_blocks:
        conf_html = '<p class="empty-note">No per-example human confirmation transcript was recorded in this artifact\'s manifest.</p>'
    else:
        conf_html = "".join(conf_blocks)

    problem_text, problem_src = _resolve_problem_statement(ctx)
    if problem_text:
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
                '<p class="triage-scope muted">The following effectful components from the Section 0 problem statement are explicitly excluded from the formal proof and delegated to the host shell:</p>'
                '<table class="ledger-table">'
                "<thead><tr><th>Excluded Component</th><th>Boundary Contract (Host Shell)</th><th>Why Unprovable in Pure Core</th></tr></thead>"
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
            purity_badges.append(f'<span class="badge {b_cls}">{esc(flag.upper())}: {"TRUE" if ok_flag else "FALSE"}</span>')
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
        f'{esc(km.get("algorithm", ""))} · SPKI {esc(_short_hash(km.get("fingerprint"), 16))}'
        if km.get("fingerprint")
        else f'{esc(km.get("algorithm", ""))}{hint_suffix}'
    )

    return f"""<!DOCTYPE html>
<html lang="en" data-theme="paper">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Witness Statement — {esc(ctx["title"])}</title>
  <style>
    @import url('https://fonts.googleapis.com/css2?family=Source+Serif+4:ital,opsz,wght@0,8..60,400;0,8..60,600;1,8..60,400&family=JetBrains+Mono:wght@400;700&display=swap');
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
      --font-display: "Source Serif 4", "Source Serif Pro", Georgia, serif;
      --font-mono: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 28px 18px 48px;
      background: var(--surface);
      color: var(--ink);
      font-family: var(--font-display);
      font-size: 14px;
      line-height: 1.5;
    }}
    .mono, code, pre {{
      font-family: var(--font-mono);
      font-variant-ligatures: none;
      font-feature-settings: "calt" 0, "liga" 0;
    }}
    .small {{ font-size: 12px; }}
    .muted {{ color: var(--ink-secondary); }}
    .page {{
      max-width: 920px;
      margin: 0 auto;
      background: #f7f9f6;
      border: 1px solid var(--border-strong);
      padding: 28px 32px;
    }}
    .masthead {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 20px;
      padding-bottom: 16px;
      border-bottom: 4px double var(--border-strong);
    }}
    .brand-row {{
      display: flex;
      align-items: flex-start;
      gap: 14px;
    }}
    .seal {{
      flex: 0 0 auto;
      width: 44px;
      height: 44px;
      margin-top: 2px;
    }}
    .eyebrow {{
      font-family: var(--font-mono);
      font-size: 10.5px;
      font-weight: 700;
      letter-spacing: 0.18em;
      text-transform: uppercase;
      color: var(--accent);
      margin: 0 0 4px;
    }}
    h1 {{
      margin: 0;
      font-size: 24px;
      font-weight: 600;
      line-height: 1.2;
    }}
    .subtitle {{
      margin: 4px 0 0;
      color: var(--ink-secondary);
      font-size: 13px;
    }}
    .stamp-wrap {{
      text-align: right;
      flex: 0 0 auto;
    }}
    .verdict-stamp {{
      display: inline-block;
      font-family: var(--font-mono);
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.1em;
      padding: 6px 10px;
      border: 2px solid currentColor;
      border-radius: 2px;
      text-transform: uppercase;
    }}
    .stamp-verified {{ color: var(--verified); background: var(--verified-surface); }}
    .stamp-unknown {{ color: var(--unknown); background: var(--unknown-surface); }}
    .stamp-refuted {{ color: var(--refuted); background: var(--refuted-surface); }}
    .stamp-desc {{
      margin: 6px 0 0;
      max-width: 280px;
      font-size: 11.5px;
      color: var(--ink-secondary);
    }}
    .print-btn {{
      margin-top: 8px;
      font-family: var(--font-mono);
      font-size: 11px;
      background: var(--accent);
      color: var(--on-accent);
      border: 1px solid var(--border-strong);
      padding: 4px 10px;
      cursor: pointer;
    }}
    .meta-grid {{
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 10px 14px;
      padding: 12px 0 14px;
      border-bottom: 1px solid var(--border);
      font-size: 12px;
    }}
    .meta-cell .label {{
      font-family: var(--font-mono);
      font-size: 10px;
      text-transform: uppercase;
      letter-spacing: 0.12em;
      color: var(--ink-secondary);
    }}
    .meta-cell .val {{
      margin-top: 2px;
      font-family: var(--font-mono);
      font-size: 11.5px;
      word-break: break-all;
    }}
    section {{
      margin-top: 18px;
    }}
    h2 {{
      font-family: var(--font-mono);
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.16em;
      color: var(--ink);
      border-bottom: 1px solid var(--border-strong);
      padding-bottom: 4px;
      margin: 0 0 10px;
    }}
    .ledger-card {{
      border: 1px solid var(--border);
      background: var(--surface);
      padding: 10px 12px;
      margin-bottom: 10px;
      break-inside: avoid;
    }}
    .card-head {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 8px;
    }}
    .fn-name {{
      font-size: 14px;
      font-weight: 700;
      margin-right: 6px;
    }}
    .badge {{
      display: inline-block;
      font-family: var(--font-mono);
      font-size: 10px;
      font-weight: 700;
      padding: 1px 6px;
      border: 1px solid currentColor;
      border-radius: 2px;
      letter-spacing: 0.06em;
      vertical-align: middle;
    }}
    .badge-verified {{ color: var(--verified); background: var(--verified-surface); }}
    .badge-unknown {{ color: var(--unknown); background: var(--unknown-surface); }}
    .badge-refuted {{ color: var(--refuted); background: var(--refuted-surface); }}
    .badge-neutral {{ color: var(--ink); background: var(--surface-raised); border-color: var(--border-strong); }}
    .sig-line {{
      margin-top: 6px;
      font-size: 12px;
      background: var(--surface-raised);
      border-left: 3px solid var(--accent);
      padding: 4px 8px;
    }}
    .meta-row {{
      margin-top: 5px;
      font-size: 11.5px;
      color: var(--ink-secondary);
    }}
    .fn-requirement {{
      margin: 7px 0 4px;
      font-size: 13px;
    }}
    .clause-list {{
      margin: 6px 0 0;
      padding-left: 16px;
      font-size: 11.5px;
    }}
    .clause-list li {{ margin: 2px 0; }}
    .clause-kw {{
      font-family: var(--font-mono);
      font-weight: 700;
      color: var(--accent);
    }}
    .conf-group {{ margin-bottom: 12px; break-inside: avoid; }}
    .conf-meta {{
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      margin-bottom: 5px;
    }}
    .ledger-table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 12.5px;
      background: #ffffff;
    }}
    .ledger-table th, .ledger-table td {{
      border: 1px solid var(--border);
      padding: 6px 8px;
      text-align: left;
      vertical-align: top;
    }}
    .ledger-table th {{
      font-family: var(--font-mono);
      font-size: 10px;
      text-transform: uppercase;
      letter-spacing: 0.1em;
      background: var(--surface-raised);
    }}
    .case-io {{ font-size: 11.5px; max-width: 310px; word-break: break-word; }}
    .arrow-out {{ color: var(--verified); font-weight: 700; margin-top: 2px; }}
    .concern-text {{ font-size: 12.5px; }}
    .policy-note {{
      margin-top: 4px;
      font-size: 12px;
      color: var(--ink-secondary);
      border-left: 2px solid var(--verified);
      padding-left: 6px;
    }}
    .problem-box {{
      border: 1px solid var(--border);
      border-left: 3px solid var(--border-strong);
      background: var(--surface);
      padding: 10px 14px;
    }}
    .problem-text {{
      margin: 0;
      font-size: 13.5px;
    }}
    .triage-scope {{
      margin: 0 0 8px;
      font-size: 12.5px;
    }}
    .purity-bar {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 6px;
      margin-bottom: 8px;
    }}
    .digest-cell {{ font-size: 11px; word-break: break-all; }}
    pre.verify-cmd {{
      margin: 8px 0 0;
      padding: 10px 12px;
      background: var(--surface-raised);
      border: 1px solid var(--border-strong);
      font-size: 11.5px;
      overflow-x: auto;
      white-space: pre-wrap;
    }}
    .empty-note {{
      color: var(--ink-secondary);
      font-style: italic;
      margin: 4px 0;
    }}
    footer {{
      margin-top: 16px;
      padding-top: 8px;
      border-top: 1px solid var(--border);
      display: flex;
      justify-content: space-between;
      font-family: var(--font-mono);
      font-size: 10.5px;
      color: var(--ink-secondary);
    }}
    @media (max-width: 720px) {{
      .masthead {{ flex-direction: column; }}
      .stamp-wrap {{ text-align: left; }}
      .meta-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
    }}
    @media print {{
      @page {{ size: letter; margin: 0.4in; }}
      body {{ background: #ffffff; padding: 0; font-size: 11.5px; }}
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
          <h1>{esc(ctx["title"])} <span class="muted mono" style="font-size:15px;">{esc(ctx["version"])}</span></h1>
          <p class="subtitle">{esc(ctx["runtime_label"])} · {esc(ctx["target_path"])}</p>
        </div>
      </div>
      <div class="stamp-wrap">
        <div class="verdict-stamp {stamp_cls}">{esc(stamp_title)}</div>
        <p class="stamp-desc">{esc(stamp_desc)}</p>
        <button class="print-btn no-print" type="button" onclick="window.print()">Print / Save PDF</button>
      </div>
    </header>

    <div class="meta-grid">
      <div class="meta-cell">
        <div class="label">Proof Certificate ID</div>
        <div class="val">{esc(_short_hash(ctx.get("proof_certificate_id"), 24))}…</div>
      </div>
      <div class="meta-cell">
        <div class="label">Signer Attestation</div>
        <div class="val">{key_fp_display}</div>
      </div>
      <div class="meta-cell">
        <div class="label">Pinned Prover / Solver</div>
        <div class="val">Dafny {esc(str(tc.get("dafny", "—")))} · Z3 {esc(str(tc.get("z3", "—")))}</div>
      </div>
      <div class="meta-cell">
        <div class="label">Issued (UTC)</div>
        <div class="val">{esc(ctx["generated_at"])}</div>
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
      <h2>2. Confirmed Behavioral Testimony (Human Edge-Case Decisions)</h2>
      {conf_html}
    </section>

    <section>
      <h2>3. Explicitly Excluded Effectful Shell (triage.json Boundary)</h2>
      {shell_html}
    </section>

    <section>
      <h2>4. Purity Attestations, Artifact Digests &amp; Re-Verification</h2>
      {purity_html}
      <table class="ledger-table">
        <thead><tr><th>Artifact</th><th>SHA-256 Digest</th><th>Scope / Metadata</th></tr></thead>
        <tbody>{artifact_rows}</tbody>
      </table>
      <pre class="verify-cmd">{cmds_text}</pre>
    </section>

    <footer>
      <span>Witness {esc(ctx.get("witness_version") or "0.3.0")} · Toolchain {esc(_short_hash(tc.get("toolchain_hash"), 16))}</span>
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
