"""Verified JVM Bundle exporter & verifier (`witness bundle`, format v1).

Emits a self-contained, tool-neutral bundle of unmodified Dafny-compiled JVM
bytecode paired with a structured contract manifest, deterministic bytecode
attestations, an Ed25519 signature, and optional Stage 0 triage handoff notes:

  <bundle_dir>/
    code.jar               Proven Dafny-translated Java compiled for JDK 17+
                           (`--enforce-determinism`), isolated into
                           `witness.bundle.<snake>.*` with bundled `dafny/`
                           runtime (`package dafny;` preserved verbatim) and
                           boolean contract checkers (`pre<Method>`, `post<Method>`).
    witness-manifest.json  Format v1 schema describing toolchain versions,
                           hashes, exports list, per-function verdicts, locked
                           spec hashes, proof certificate ID, attestations,
                           datatypes, parameter/result types & ranges, numeric
                           semantics, and contract checker method names.
    bundle.sigstore.json   Sigstore Bundle v0.3 JSON wrapping a DSSE Ed25519
                           envelope over an in-toto Statement v1 covering
                           `code.jar`, `witness-manifest.json`, and optional
                           `triage.json` (verifiable via `cosign` or pure JDK 17+).
    triage.json (optional) Stage 0 unprovable / effectful requirements carried
                           through for downstream simulation or runtime checks.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
import tomllib
import zipfile
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from witness.build import (
    DEFAULT_TOOLCHAIN_LOCK,
    BuildResult,
    DatatypeDef,
    ExportedSignature,
    _extract_balanced_parens,
    _parse_param_list,
    _parse_tuple_types,
    _to_camel_case,
    _to_snake_case,
    parse_datatypes,
    parse_primary_signature,
)
from witness.contract_bind import check_contract_binding
from witness.dafny_runner import (
    DEFAULT_DAFNY_PATH,
    dafny_binary_fingerprint,
    default_dafny_timeout,
    resolve_dafny_bin,
    run_dafny,
)
from witness.clarify import CLARIFIED_REQUIREMENT_FILENAME, validate_clarified_requirement
from witness.lock import load_locked_spec
from witness.sanity_gate import check_anti_cheat, run_dafny_audit

BUNDLE_FORMAT_VERSION = "1"
SIGSTORE_BUNDLE_MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json"
IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
WITNESS_PREDICATE_TYPE = "https://witness.obsvra.com/attestation/bundle/v1"
WITNESS_BUILD_PREDICATE_TYPE = "https://witness.obsvra.com/attestation/build/v1"
SIGSTORE_BUNDLE_FILENAME = "bundle.sigstore.json"
DEFAULT_JAVA_RELEASE = 17
DEFAULT_DOTNET_TFM = "net8.0"
SUPPORTED_KEY_ALGORITHMS = ("ed25519", "ecdsa-p256")
SUPPORTED_BUNDLE_RUNTIMES = ("jvm", "dotnet")
_FIXED_ZIP_TIME = (2026, 1, 1, 0, 0, 0)

_REQUIRES_LINE_RE = re.compile(r"^\s*requires\s+(.+)$")
_ENSURES_LINE_RE = re.compile(r"^\s*ensures\s+(.+)$")


@dataclass(frozen=True)
class BundleResult:
    success: bool
    bundle_dir: Path
    runtime: str = "jvm"
    code_jar_path: Path | None = None
    code_artifact_path: Path | None = None
    manifest_path: Path | None = None
    sig_path: Path | None = None
    triage_path: Path | None = None
    clarified_requirement_path: Path | None = None
    code_jar_sha256: str = ""
    code_artifact_sha256: str = ""
    manifest_sha256: str = ""
    proof_certificate_id: str = ""
    functions: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    error: str | None = None


@dataclass(frozen=True)
class BundleVerifyResult:
    valid: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    manifest: dict[str, Any] | None = None
    attestations: dict[str, Any] | None = None


def _extract_locked_spec_audit_meta(locked_path: Path) -> dict[str, Any]:
    """Extract optional plain-English requirement & confirmation transcript from `.locked.json`."""
    try:
        data = json.loads(locked_path.read_text())
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(data, dict):
        return {}
    meta: dict[str, Any] = {}
    if isinstance(data.get("requirement"), str) and data["requirement"].strip():
        meta["requirement"] = data["requirement"]
    if isinstance(data.get("confirmed_at"), str) and data["confirmed_at"].strip():
        meta["confirmed_at"] = data["confirmed_at"]
    if isinstance(data.get("confirmed_by"), str) and data["confirmed_by"].strip():
        meta["confirmed_by"] = data["confirmed_by"]
    confirmations = data.get("confirmations")
    if isinstance(confirmations, list) and confirmations:
        meta["confirmations"] = [c for c in confirmations if isinstance(c, dict)]
    if isinstance(data.get("spec_version"), int):
        meta["spec_version"] = data["spec_version"]
    if isinstance(data.get("previous_spec_hash"), str) and data["previous_spec_hash"].strip():
        meta["previous_spec_hash"] = data["previous_spec_hash"]
    if isinstance(data.get("history"), list) and data["history"]:
        meta["history"] = [h for h in data["history"] if isinstance(h, dict)]
    if isinstance(data.get("reviewer_signatures"), list) and data["reviewer_signatures"]:
        meta["reviewer_signatures"] = [s for s in data["reviewer_signatures"] if isinstance(s, dict)]
    return meta


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _witness_version() -> str:
    try:
        from importlib.metadata import version

        return version("witness-verify")
    except Exception:
        pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
        if pyproject.exists():
            with open(pyproject, "rb") as f:
                data = tomllib.load(f)
            return str(data.get("project", {}).get("version", "0.3.0"))
        return "0.3.0"


def _load_toolchain_info(lock_path: Path = DEFAULT_TOOLCHAIN_LOCK) -> dict[str, Any]:
    if not lock_path.exists():
        return {"dafny": "4.11.0", "z3": "4.12.1", "toolchain_hash": "", "java_release": DEFAULT_JAVA_RELEASE}
    raw = lock_path.read_bytes()
    data = tomllib.loads(raw.decode("utf-8"))
    return {
        "dafny": str(data.get("dafny_version", "4.11.0")),
        "z3": str(data.get("z3_version", "4.12.1")),
        "toolchain_hash": _sha256_bytes(raw),
        "java_release": DEFAULT_JAVA_RELEASE,
    }


def _dafny_type_to_jvm_runtime(dafny_type: str | None, internal_pkg: str, dt_names: set[str]) -> str:
    if not dafny_type:
        return "void"
    t = dafny_type.strip()
    tup = _parse_tuple_types(t)
    if tup is not None:
        return f"dafny.Tuple{len(tup)}"
    if t in ("nat", "int"):
        return "java.math.BigInteger"
    if t == "bool":
        return "boolean"
    if t == "real":
        return "dafny.BigRational"
    if t == "string" or (t.startswith("seq<") and t.endswith(">")):
        return "dafny.DafnySequence"
    if t in dt_names:
        return f"{internal_pkg}.{t}"
    return "java.lang.Object"


def _parse_method_details(dfy_source: str, method_name: str) -> tuple[list[tuple[str, str]], list[str], list[str]]:
    """Extract full `returns (...)` list, `requires` clauses, and `ensures` clauses."""
    method_re = re.compile(
        rf"\bmethod\s+(?:\{{[^}}]*\}}\s*)*{re.escape(method_name)}\s*\(",
        re.MULTILINE,
    )
    m = method_re.search(dfy_source)
    if not m:
        raise ValueError(f"Method {method_name!r} not found in source")

    _, close_params = _extract_balanced_parens(dfy_source, m.end() - 1)
    cursor = close_params + 1
    rest = dfy_source[cursor:]
    returns: list[tuple[str, str]] = []
    ret_match = re.match(r"\s*returns\s*\(", rest)
    if ret_match:
        ret_open = cursor + ret_match.end() - 1
        ret_raw, ret_close = _extract_balanced_parens(dfy_source, ret_open)
        returns = _parse_param_list(ret_raw)
        cursor = ret_close + 1

    # Extract spec header between method signature and opening `{`.
    header_tail = dfy_source[cursor:]
    brace_idx = header_tail.find("{")
    spec_section = header_tail[:brace_idx] if brace_idx != -1 else header_tail

    requires: list[str] = []
    ensures: list[str] = []
    current_kind: str | None = None
    buf: list[str] = []

    def _flush() -> None:
        nonlocal current_kind, buf
        if current_kind is None or not buf:
            current_kind = None
            buf = []
            return
        expr = " ".join(part.strip() for part in buf if part.strip()).strip()
        if expr:
            if current_kind == "requires":
                requires.append(expr)
            elif current_kind == "ensures":
                ensures.append(expr)
        current_kind = None
        buf = []

    for raw_line in spec_section.splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if not line:
            continue
        rm = _REQUIRES_LINE_RE.match(line)
        if rm:
            _flush()
            current_kind = "requires"
            buf = [rm.group(1)]
            continue
        em = _ENSURES_LINE_RE.match(line)
        if em:
            _flush()
            current_kind = "ensures"
            buf = [em.group(1)]
            continue
        if line.startswith(("modifies ", "reads ", "decreases ")):
            _flush()
            continue
        if current_kind is not None:
            buf.append(line)

    _flush()
    return returns, requires, ensures


def _infer_declared_range(name: str, dafny_type: str, requires: list[str]) -> dict[str, int | None] | None:
    t = dafny_type.strip()
    if t not in ("nat", "int"):
        return None
    low: int | None = 0 if t == "nat" else None
    high: int | None = None

    esc = re.escape(name)
    for clause in requires:
        for m in re.finditer(rf"\b{esc}\s*(>=|>|<=|<)\s*(-?\d+)\b", clause):
            op, val = m.group(1), int(m.group(2))
            if op == ">=":
                low = val if low is None else max(low, val)
            elif op == ">":
                low = (val + 1) if low is None else max(low, val + 1)
            elif op == "<=":
                high = val if high is None else min(high, val)
            elif op == "<":
                high = (val - 1) if high is None else min(high, val - 1)
        for m in re.finditer(rf"\b(-?\d+)\s*(<=|<)\s*{esc}\b", clause):
            val, op = int(m.group(1)), m.group(2)
            cand = val if op == "<=" else val + 1
            low = cand if low is None else max(low, cand)
        for m in re.finditer(rf"\b{esc}\s*(<=|<)\s*(-?\d+)\b", clause):
            pass  # handled above

    return {"min": low, "max": high}


def _infer_numeric_semantics(sig: ExportedSignature, returns: list[tuple[str, str]]) -> str:
    types = [dt for _, dt in sig.params] + [rt for _, rt in returns]
    for dt in sig.datatypes:
        for v in dt.variants:
            types.extend(ft for _, ft in v.fields)
    joined = " ".join(types)
    uses_int = bool(re.search(r"\b(?:int|nat)\b", joined))
    uses_real = bool(re.search(r"\breal\b", joined))
    if uses_int and uses_real:
        return "BigInteger+IEEE_double"
    if uses_int:
        return "BigInteger"
    if uses_real:
        return "IEEE_double"
    return "none"


def _dafny_jvm_ident(dafny_ident: str) -> str:
    """Map a Dafny identifier to the exact JVM method name Dafny emits (`_` -> `__`)."""
    return dafny_ident.replace("_", "__")


@dataclass(frozen=True)
class _StatePassingInfo:
    state_datatype: str
    state_parameter: str
    state_result: str
    init_sig: ExportedSignature
    init_returns: list[tuple[str, str]]
    init_requires: list[str]
    init_ensures: list[str]


_BUNDLE_METHOD_HEAD_RE = re.compile(
    r"\bmethod\s+(?:\{[^}]*\}\s*)*(?P<name>[A-Za-z_][A-Za-z0-9_']*)\s*\(",
    re.MULTILINE,
)


def _detect_state_passing_info(
    dfy_source: str,
    sig: ExportedSignature,
    returns: list[tuple[str, str]],
) -> _StatePassingInfo | None:
    """Detect Dafny functional state-passing methods `(state: S, ...) -> (nextState: S, ...)` with an `Init*` method."""
    dt_names = {dt.name for dt in sig.datatypes}
    if not dt_names:
        return None

    matched_pair: tuple[str, str, str] | None = None
    for pname, ptype in sig.params:
        dt = ptype.strip()
        if dt not in dt_names:
            continue
        for rname, rtype in returns:
            if rtype.strip() == dt:
                matched_pair = (dt, pname, rname)
                break
        if matched_pair is not None:
            break
    if matched_pair is None:
        return None

    state_dt, state_param, state_ret = matched_pair
    candidates = [
        m.group("name")
        for m in _BUNDLE_METHOD_HEAD_RE.finditer(dfy_source)
        if m.group("name") != sig.method_name and not m.group("name").startswith(("Check", "WitnessCheck"))
    ]
    candidates.sort(key=lambda n: (0 if n.startswith("Init") else 1))
    for cand_name in candidates:
        init_sig = parse_primary_signature(dfy_source, method_name=cand_name)
        init_returns, init_requires, init_ensures = _parse_method_details(dfy_source, cand_name)
        if len(init_returns) == 1 and init_returns[0][1].strip() == state_dt:
            if all(pt.strip() != state_dt for _, pt in init_sig.params):
                return _StatePassingInfo(
                    state_datatype=state_dt,
                    state_parameter=state_param,
                    state_result=state_ret,
                    init_sig=init_sig,
                    init_returns=init_returns,
                    init_requires=init_requires,
                    init_ensures=init_ensures,
                )
    return None


def _normalize_req_text(text: str) -> str:
    return " ".join(str(text or "").split())


def _check_triage_consistency(
    triage_data: Any,
    fn_entries: list[dict[str, Any]],
    *,
    allow_triage_drift: bool = False,
    strict_triage: bool = False,
) -> tuple[list[str], list[str]]:
    """Verify `triage.json` matches bundled functions without breaking open formats.

    - Structural drift (unknown `verifiable_core` entry not in exports/initializers,
      or exported function missing from `verifiable_core[]`) is a hard error by
      default (`allow_triage_drift=True` downgrades it to warnings).
    - Requirement text drift (`verifiable_core[].requirement` differing from the
      manifest function's `requirement`) is a warning by default (`strict_triage=True`
      upgrades it to errors).
    """
    if not isinstance(triage_data, dict):
        return ["triage.json must be a JSON object"], []
    raw_core = triage_data.get("verifiable_core", [])
    if not isinstance(raw_core, list):
        return ["triage.json verifiable_core must be an array"], []

    errors: list[str] = []
    warnings: list[str] = []

    exports = [str(fn["name"]) for fn in fn_entries]
    export_set = set(exports)
    initializers: set[str] = set()
    manifest_reqs: dict[str, str] = {}
    for fn in fn_entries:
        fname = str(fn["name"])
        manifest_reqs[fname] = str(fn.get("requirement") or "")
        inv = fn.get("invocation")
        if isinstance(inv, dict):
            init_obj = inv.get("initializer")
            if isinstance(init_obj, dict) and init_obj.get("method"):
                initializers.add(str(init_obj["method"]))

    valid_targets = export_set | initializers
    core_names: list[str] = []
    core_reqs: dict[str, str] = {}
    for item in raw_core:
        if not isinstance(item, dict):
            continue
        cname = str(item.get("name") or "").strip()
        if not cname:
            continue
        core_names.append(cname)
        core_reqs[cname] = str(item.get("requirement") or "")

    structural_msgs: list[str] = []
    for cname in core_names:
        if cname not in valid_targets:
            structural_msgs.append(
                f"Triage structural drift: verifiable_core entry {cname!r} is not an exported function or initializer "
                f"(valid: {sorted(valid_targets)})."
            )

    core_name_set = set(core_names)
    for exp_name in exports:
        if exp_name not in core_name_set:
            structural_msgs.append(
                f"Triage structural drift: exported function {exp_name!r} is missing from triage.json verifiable_core[]."
            )

    if allow_triage_drift:
        warnings.extend(structural_msgs)
    else:
        errors.extend(structural_msgs)

    for cname in core_names:
        if cname not in manifest_reqs:
            continue
        t_req = _normalize_req_text(core_reqs.get(cname, ""))
        m_req = _normalize_req_text(manifest_reqs.get(cname, ""))
        if t_req and m_req and t_req != m_req:
            msg = (
                f"Triage requirement drift for {cname!r}: "
                f"triage.json has {t_req!r}, while witness-manifest.json has {m_req!r}."
            )
            if strict_triage:
                errors.append(msg)
            else:
                warnings.append(msg)

    return errors, warnings


def _build_checkers_for_method(
    sig: ExportedSignature,
    returns: list[tuple[str, str]],
    requires: list[str],
    ensures: list[str],
    *,
    include_pre: bool = True,
    include_post: bool = True,
    include_individual: bool = True,
    independent_individual: bool = True,
    wrap_multi_return_tuple: bool = True,
) -> tuple[list[str], dict[str, Any]]:
    """Synthesize Dafny boolean `pre<Method>` / `post<Method>` function declarations and metadata.

    `post<Method>` encodes `(preconditions) ==> (postconditions)` so when a
    precondition fails `post<Method>` returns `true` (matching Dafny's `ensures`
    semantics; hosts wanting the narrower obligation can compute `pre && post`).
    """
    pascal = "".join(p[:1].upper() + p[1:] for p in sig.python_name.split("_") if p) or sig.method_name
    # Widen top-level `nat` params to `int` inside contract checkers so untrusted
    # host inputs (e.g. negative integers) are explicitly rejected by returning false.
    widened_params: list[str] = []
    nat_guards: list[str] = []
    for pname, ptype in sig.params:
        pt = ptype.strip()
        if pt == "nat":
            widened_params.append(f"{pname}: int")
            nat_guards.append(f"({pname} >= 0)")
        else:
            widened_params.append(f"{pname}: {pt}")

    pre_terms = nat_guards + [f"({c})" for c in requires]
    pre_expr = " && ".join(pre_terms) if pre_terms else "true"
    param_sig = ", ".join(widened_params)

    widened_rets: list[str] = []
    ret_nat_guards: list[str] = []
    for rname, rtype in returns:
        rt = rtype.strip()
        if rt == "nat":
            widened_rets.append(f"{rname}: int")
            ret_nat_guards.append(f"({rname} >= 0)")
        else:
            widened_rets.append(f"{rname}: {rt}")
    ret_bindings = ""
    if len(returns) > 1 and wrap_multi_return_tuple:
        used_names = {p for p, _ in sig.params} | {r for r, _ in returns}
        res_param = "witnessResult"
        if res_param in used_names:
            idx_suffix = 0
            while f"witnessResult{idx_suffix}" in used_names:
                idx_suffix += 1
            res_param = f"witnessResult{idx_suffix}"
        widened_tuple_types = ["int" if rt.strip() == "nat" else rt.strip() for _, rt in returns]
        tuple_type = f"({', '.join(widened_tuple_types)})"
        post_param_sig = ", ".join(widened_params + [f"{res_param}: {tuple_type}"])
        ret_bindings = "\n  ".join(
            f"var {rname} := {res_param}.{idx};" for idx, (rname, _) in enumerate(returns)
        )
    else:
        post_param_sig = ", ".join(widened_params + widened_rets)
    body_prefix = f"{ret_bindings}\n  " if ret_bindings else ""

    decls: list[str] = []
    pre_name: str | None = f"pre{pascal}" if include_pre else None
    post_name: str | None = f"post{pascal}" if (include_post and returns) else None

    if pre_name is not None:
        decls.append(f"function {pre_name}({param_sig}): bool\n{{\n  {pre_expr}\n}}")

    pre_clause_names: list[str | None] = []
    if include_individual and requires:
        if len(requires) == 1 and pre_name is not None and not nat_guards:
            pre_clause_names.append(_dafny_jvm_ident(pre_name))
        else:
            for idx, clause in enumerate(requires):
                cname = f"pre{pascal}{idx}"
                pre_clause_names.append(_dafny_jvm_ident(cname))
                guard_prefix = (" && ".join(nat_guards) + " && ") if nat_guards else ""
                decls.append(f"function {cname}({param_sig}): bool\n{{\n  {guard_prefix}({clause})\n}}")
    else:
        pre_clause_names = [None for _ in requires]

    if post_name is not None:
        post_terms = ret_nat_guards + [f"({c})" for c in ensures]
        post_body = " && ".join(post_terms) if post_terms else "true"
        if pre_terms:
            post_expr = f"({pre_expr}) ==> ({post_body})"
        else:
            post_expr = post_body
        decls.append(f"function {post_name}({post_param_sig}): bool\n{{\n  {body_prefix}{post_expr}\n}}")

    post_clause_names: list[str | None] = []
    if include_individual and ensures and returns:
        if len(ensures) == 1 and post_name is not None:
            post_clause_names.append(_dafny_jvm_ident(post_name))
        else:
            for idx, clause in enumerate(ensures):
                cname = f"post{pascal}{idx}"
                post_clause_names.append(_dafny_jvm_ident(cname))
                clause_terms = ret_nat_guards + [f"({clause})"]
                clause_body = " && ".join(clause_terms)
                if independent_individual:
                    guard_terms = list(pre_terms)
                else:
                    # Guard each later postcondition with earlier postconditions when
                    # needed so sequence bounds (e.g. `|shares| == numRecipients`) hold.
                    guard_terms = pre_terms + ret_nat_guards + [f"({c})" for c in ensures[:idx]]
                if guard_terms:
                    expr = f"({' && '.join(guard_terms)}) ==> ({clause_body})"
                else:
                    expr = clause_body
                decls.append(f"function {cname}({post_param_sig}): bool\n{{\n  {body_prefix}{expr}\n}}")
    else:
        post_clause_names = [None for _ in ensures]

    meta = {
        "pre_check_method": _dafny_jvm_ident(pre_name) if pre_name is not None else None,
        "post_check_method": _dafny_jvm_ident(post_name) if post_name is not None else None,
        "preconditions": [{"text": txt, "check_method": cm} for txt, cm in zip(requires, pre_clause_names)],
        "postconditions": [{"text": txt, "check_method": cm} for txt, cm in zip(ensures, post_clause_names)],
    }
    return decls, meta


def _equivalence_lemmas_for_method(
    sig: ExportedSignature,
    returns: list[tuple[str, str]],
    meta: dict[str, Any],
    *,
    independent_individual: bool,
    wrap_multi_return_tuple: bool,
) -> list[str]:
    """Build Dafny ghost lemmas proving compiled `pre*`/`post*` checkers are
    logically equivalent to every printed precondition/postcondition in `meta`."""
    pascal = "".join(p[:1].upper() + p[1:] for p in sig.python_name.split("_") if p) or sig.method_name
    widened_params: list[str] = []
    nat_guards: list[str] = []
    for pname, ptype in sig.params:
        pt = ptype.strip()
        if pt == "nat":
            widened_params.append(f"{pname}: int")
            nat_guards.append(f"({pname} >= 0)")
        else:
            widened_params.append(f"{pname}: {pt}")
    param_sig = ", ".join(widened_params)
    param_names = [pname for pname, _ in sig.params]

    printed_reqs = [str(c["text"]) for c in meta.get("preconditions", [])]
    printed_enss = [str(c["text"]) for c in meta.get("postconditions", [])]
    pre_terms = nat_guards + [f"({c})" for c in printed_reqs]
    pre_expr = " && ".join(pre_terms) if pre_terms else "true"

    lemmas: list[str] = []
    if meta.get("pre_check_method"):
        pre_name = f"pre{pascal}"
        lemmas.append(
            f"lemma WitnessVerifyPre_{pascal}({param_sig})\n"
            f"  ensures {pre_name}({', '.join(param_names)}) <==> ({pre_expr})\n"
            "{}"
        )

    if meta.get("post_check_method") and returns:
        widened_rets: list[str] = []
        ret_nat_guards: list[str] = []
        for rname, rtype in returns:
            rt = rtype.strip()
            if rt == "nat":
                widened_rets.append(f"{rname}: int")
                ret_nat_guards.append(f"({rname} >= 0)")
            else:
                widened_rets.append(f"{rname}: {rt}")
        if len(returns) > 1 and wrap_multi_return_tuple:
            used_names = {p for p, _ in sig.params} | {r for r, _ in returns}
            res_param = "witnessResult"
            if res_param in used_names:
                idx_suffix = 0
                while f"witnessResult{idx_suffix}" in used_names:
                    idx_suffix += 1
                res_param = f"witnessResult{idx_suffix}"
            widened_tuple_types = ["int" if rt.strip() == "nat" else rt.strip() for _, rt in returns]
            post_param_sig = ", ".join(widened_params + [f"{res_param}: ({', '.join(widened_tuple_types)})"])
            post_args = param_names + [res_param]
            bindings = "\n    ".join(
                f"var {rname} := {res_param}.{idx};" for idx, (rname, _) in enumerate(returns)
            )
            binding_prefix = f"{bindings}\n    " if bindings else ""
        else:
            post_param_sig = ", ".join(widened_params + widened_rets)
            post_args = param_names + [rname for rname, _ in returns]
            binding_prefix = ""

        post_name = f"post{pascal}"
        post_terms = ret_nat_guards + [f"({c})" for c in printed_enss]
        post_body = " && ".join(post_terms) if post_terms else "true"
        expected_post = f"({pre_expr}) ==> ({post_body})" if pre_terms else post_body
        lemmas.append(
            f"lemma WitnessVerifyPost_{pascal}({post_param_sig})\n"
            f"  ensures {post_name}({', '.join(post_args)}) <==> (\n"
            f"    {binding_prefix}{expected_post}\n"
            f"  )\n"
            "{}"
        )

        # Also prove each individual `post<Method><i>` matches its printed clause
        post_clauses = meta.get("postconditions", [])
        if len(post_clauses) > 1:
            for idx, clause_obj in enumerate(post_clauses):
                if not clause_obj.get("check_method"):
                    continue
                cname = f"post{pascal}{idx}"
                c_body = " && ".join(ret_nat_guards + [f"({clause_obj['text']})"])
                if independent_individual:
                    g_terms = list(pre_terms)
                else:
                    g_terms = pre_terms + ret_nat_guards + [f"({c['text']})" for c in post_clauses[:idx]]
                expected_c = f"({' && '.join(g_terms)}) ==> ({c_body})" if g_terms else c_body
                lemmas.append(
                    f"lemma WitnessVerifyPostClause_{pascal}_{idx}({post_param_sig})\n"
                    f"  ensures {cname}({', '.join(post_args)}) <==> (\n"
                    f"    {binding_prefix}{expected_c}\n"
                    f"  )\n"
                    "{}"
                )

    return lemmas


def _verify_checkers_encode_contracts(
    src_with_checkers: str,
    *,
    binary: Path | str,
    verify_path: Path,
    sig: ExportedSignature,
    returns: list[tuple[str, str]],
    meta: dict[str, Any],
    independent_individual: bool,
    wrap_multi_return_tuple: bool,
    state_info: _StatePassingInfo | None = None,
    init_meta: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    """Run `dafny verify` with temporary ghost lemmas checking `pre*`/`post*` equivalence."""
    lemmas = _equivalence_lemmas_for_method(
        sig,
        returns,
        meta,
        independent_individual=independent_individual,
        wrap_multi_return_tuple=wrap_multi_return_tuple,
    )
    if state_info is not None and init_meta is not None:
        lemmas.extend(
            _equivalence_lemmas_for_method(
                state_info.init_sig,
                state_info.init_returns,
                init_meta,
                independent_individual=independent_individual,
                wrap_multi_return_tuple=wrap_multi_return_tuple,
            )
        )
    if not lemmas:
        return True, ""

    verify_path.write_text(src_with_checkers.rstrip() + "\n\n" + "\n\n".join(lemmas) + "\n")
    proc = run_dafny("verify", [str(verify_path)], dafny_bin=binary)
    if proc.returncode == 0 and not proc.timed_out:
        return True, ""
    return False, proc.combined.strip()


def _build_contract_checkers_source(
    dfy_source: str,
    sig: ExportedSignature,
    returns: list[tuple[str, str]],
    requires: list[str],
    ensures: list[str],
    *,
    include_pre: bool = True,
    include_post: bool = True,
    include_individual: bool = True,
    wrap_multi_return_tuple: bool = True,
) -> tuple[str, dict[str, Any]]:
    """Append pure Dafny boolean `pre<Method>` / `post<Method>` functions to `dfy_source`."""
    decls, meta = _build_checkers_for_method(
        sig,
        returns,
        requires,
        ensures,
        include_pre=include_pre,
        include_post=include_post,
        include_individual=include_individual,
        wrap_multi_return_tuple=wrap_multi_return_tuple,
    )
    augmented = dfy_source.rstrip() + "\n\n" + "\n\n".join(decls) + "\n" if decls else dfy_source
    return augmented, meta


# ===========================================================================
# Pure-Python JVMS §4.4 ClassFile constant-pool bytecode scanner
# ===========================================================================

_FORBIDDEN_ANY_EXACT_CLASSES = frozenset({
    "java/io/File",
    "java/io/RandomAccessFile",
    "java/lang/Process",
    "java/lang/ProcessBuilder",
    "java/lang/Runtime",
    "java/lang/Thread",
    "java/util/Date",
    "java/util/Calendar",
    "java/util/Timer",
    "java/util/Random",
    "java/security/SecureRandom",
    "java/util/SplittableRandom",
    "sun/misc/Unsafe",
    "jdk/internal/misc/Unsafe",
})

_FORBIDDEN_ANY_CLASS_PREFIXES = (
    "java/nio/file/",
    "java/nio/channels/",
    "java/net/",
    "javax/net/",
    "java/time/Clock",
    "java/time/Instant",
    "java/time/LocalDate",
    "java/time/LocalTime",
    "java/time/LocalDateTime",
    "java/time/ZonedDateTime",
    "java/time/OffsetDateTime",
    "java/util/concurrent/",
)

_FORBIDDEN_ANY_MEMBERS = {
    ("java/lang/System", "currentTimeMillis"),
    ("java/lang/System", "nanoTime"),
    ("java/lang/System", "getenv"),
    ("java/lang/Math", "random"),
    ("java/util/UUID", "randomUUID"),
}

_FORBIDDEN_PROVEN_CLASS_PREFIXES = (
    "java/io/",
    "java/nio/",
    "java/lang/reflect/",
)

_FORBIDDEN_PROVEN_MEMBERS = {
    ("java/lang/System", "out"),
    ("java/lang/System", "err"),
    ("java/lang/System", "in"),
    ("java/lang/System", "exit"),
    ("java/lang/System", "getProperty"),
    ("java/lang/System", "getProperties"),
    ("dafny/Helpers", "print"),
}


def _classify_violation(cls_name: str, member: str | None) -> str | None:
    if any(k in cls_name for k in ("java/io/", "java/nio/", "java/net/", "javax/net/", "Process", "Runtime")):
        return "io"
    if "time/" in cls_name or "Date" in cls_name or "Calendar" in cls_name or member in ("currentTimeMillis", "nanoTime"):
        return "clock"
    if "Thread" in cls_name or "concurrent" in cls_name or "Timer" in cls_name:
        return "threads"
    if "Random" in cls_name or member in ("random", "randomUUID"):
        return "random"
    return "io"


def _parse_class_constant_pool(class_bytes: bytes) -> tuple[set[str], set[tuple[str, str]]]:
    if len(class_bytes) < 10 or class_bytes[:4] != b"\xCA\xFE\xBA\xBE":
        raise ValueError("Invalid JVM class header")
    cp_count = struct.unpack_from(">H", class_bytes, 8)[0]
    pos = 10
    cp: list[Any] = [None] * cp_count
    idx = 1
    while idx < cp_count:
        tag = class_bytes[pos]
        pos += 1
        if tag == 1:  # Utf8
            length = struct.unpack_from(">H", class_bytes, pos)[0]
            pos += 2
            cp[idx] = ("utf8", class_bytes[pos : pos + length].decode("utf-8", errors="replace"))
            pos += length
            idx += 1
        elif tag in (3, 4):  # Integer, Float
            pos += 4
            idx += 1
        elif tag in (5, 6):  # Long, Double (takes two CP slots)
            pos += 8
            idx += 2
        elif tag == 7:  # Class
            name_idx = struct.unpack_from(">H", class_bytes, pos)[0]
            pos += 2
            cp[idx] = ("class", name_idx)
            idx += 1
        elif tag in (8, 16, 19, 20):  # String, MethodType, Module, Package
            pos += 2
            idx += 1
        elif tag in (9, 10, 11):  # Fieldref, Methodref, InterfaceMethodref
            cls_idx, nt_idx = struct.unpack_from(">HH", class_bytes, pos)
            pos += 4
            cp[idx] = ("memberref", cls_idx, nt_idx)
            idx += 1
        elif tag == 12:  # NameAndType
            name_idx, desc_idx = struct.unpack_from(">HH", class_bytes, pos)
            pos += 4
            cp[idx] = ("name_and_type", name_idx, desc_idx)
            idx += 1
        elif tag == 15:  # MethodHandle
            pos += 3
            idx += 1
        elif tag in (17, 18):  # Dynamic, InvokeDynamic
            pos += 4
            idx += 1
        else:
            raise ValueError(f"Unsupported constant pool tag {tag} at offset {pos - 1}")

    def _utf8(entry_idx: int) -> str:
        item = cp[entry_idx] if 0 < entry_idx < cp_count else None
        if isinstance(item, tuple) and item[0] == "utf8":
            return item[1]
        return ""

    classes: set[str] = set()
    members: set[tuple[str, str]] = set()
    for item in cp:
        if not isinstance(item, tuple):
            continue
        if item[0] == "class":
            cname = _utf8(item[1])
            if cname:
                classes.add(cname)
        elif item[0] == "memberref":
            cls_entry = cp[item[1]] if 0 < item[1] < cp_count else None
            nt_entry = cp[item[2]] if 0 < item[2] < cp_count else None
            if isinstance(cls_entry, tuple) and cls_entry[0] == "class" and isinstance(nt_entry, tuple) and nt_entry[0] == "name_and_type":
                owner = _utf8(cls_entry[1])
                mname = _utf8(nt_entry[1])
                if owner and mname:
                    members.add((owner, mname))
    return classes, members


def _parse_class_declared_methods(class_bytes: bytes) -> set[str]:
    """Return declared method names from a JVM ClassFile (JVMS §4.1 / §4.6)."""
    if len(class_bytes) < 10 or class_bytes[:4] != b"\xCA\xFE\xBA\xBE":
        raise ValueError("Invalid JVM class header")
    cp_count = struct.unpack_from(">H", class_bytes, 8)[0]
    pos = 10
    cp: list[Any] = [None] * cp_count
    idx = 1
    while idx < cp_count:
        tag = class_bytes[pos]
        pos += 1
        if tag == 1:
            length = struct.unpack_from(">H", class_bytes, pos)[0]
            pos += 2
            cp[idx] = ("utf8", class_bytes[pos : pos + length].decode("utf-8", errors="replace"))
            pos += length
            idx += 1
        elif tag in (3, 4):
            pos += 4
            idx += 1
        elif tag in (5, 6):
            pos += 8
            idx += 2
        elif tag in (7, 8, 16, 19, 20):
            pos += 2
            idx += 1
        elif tag in (9, 10, 11, 12, 17, 18):
            pos += 4
            idx += 1
        elif tag == 15:
            pos += 3
            idx += 1
        else:
            raise ValueError(f"Unsupported constant pool tag {tag} at offset {pos - 1}")

    def _utf8(entry_idx: int) -> str:
        item = cp[entry_idx] if 0 < entry_idx < cp_count else None
        if isinstance(item, tuple) and item[0] == "utf8":
            return item[1]
        return ""

    # access_flags (2), this_class (2), super_class (2), interfaces_count (2)
    pos += 6
    iface_count = struct.unpack_from(">H", class_bytes, pos)[0]
    pos += 2 + 2 * iface_count

    fields_count = struct.unpack_from(">H", class_bytes, pos)[0]
    pos += 2
    for _ in range(fields_count):
        pos += 6  # access_flags, name_index, descriptor_index
        attr_count = struct.unpack_from(">H", class_bytes, pos)[0]
        pos += 2
        for _ in range(attr_count):
            pos += 2  # attribute_name_index
            attr_len = struct.unpack_from(">I", class_bytes, pos)[0]
            pos += 4 + attr_len

    methods_count = struct.unpack_from(">H", class_bytes, pos)[0]
    pos += 2
    declared: set[str] = set()
    for _ in range(methods_count):
        _flags, name_idx, _desc_idx = struct.unpack_from(">HHH", class_bytes, pos)
        pos += 6
        mname = _utf8(name_idx)
        if mname:
            declared.add(mname)
        attr_count = struct.unpack_from(">H", class_bytes, pos)[0]
        pos += 2
        for _ in range(attr_count):
            pos += 2
            attr_len = struct.unpack_from(">I", class_bytes, pos)[0]
            pos += 4 + attr_len
    return declared


def _verify_jar_contract_methods(jar_path: Path, manifest: dict[str, Any]) -> list[str]:
    """Confirm every declared `check_method` in `witness-manifest.json` exists in `code.jar`."""
    errors: list[str] = []
    methods_by_class: dict[str, set[str]] = {}
    with zipfile.ZipFile(jar_path, "r") as zf:
        for info in zf.infolist():
            if not info.filename.endswith(".class"):
                continue
            cls_dotted = info.filename[:-6].replace("/", ".")
            try:
                methods_by_class[cls_dotted] = _parse_class_declared_methods(zf.read(info.filename))
            except ValueError as exc:
                errors.append(f"{info.filename}: could not parse JVM methods ({exc})")

    for fn in manifest.get("functions", []):
        if not isinstance(fn, dict):
            continue
        fname = fn.get("name", "<unknown>")
        inv = fn.get("invocation") or {}
        cls_name = str(inv.get("class") or "")
        contracts = fn.get("contracts") or {}
        declared = methods_by_class.get(cls_name)
        if declared is None:
            errors.append(f"Function {fname}: invocation.class {cls_name!r} missing from {jar_path.name}")
            continue

        expected_methods: list[tuple[str, str]] = []
        if contracts.get("pre_check_method"):
            expected_methods.append(("contracts.pre_check_method", str(contracts["pre_check_method"])))
        if contracts.get("post_check_method"):
            expected_methods.append(("contracts.post_check_method", str(contracts["post_check_method"])))
        for idx, pc in enumerate(contracts.get("preconditions") or []):
            if isinstance(pc, dict) and pc.get("check_method"):
                expected_methods.append((f"contracts.preconditions[{idx}].check_method", str(pc["check_method"])))
        for idx, po in enumerate(contracts.get("postconditions") or []):
            if isinstance(po, dict) and po.get("check_method"):
                expected_methods.append((f"contracts.postconditions[{idx}].check_method", str(po["check_method"])))

        for field_label, method_name in expected_methods:
            if method_name not in declared:
                errors.append(
                    f"Function {fname}: {field_label}={method_name!r} not found in {cls_name}"
                )

        init_obj = inv.get("initializer")
        if isinstance(init_obj, dict):
            init_cls = str(init_obj.get("class") or cls_name)
            init_declared = methods_by_class.get(init_cls)
            if init_declared is None:
                errors.append(f"Function {fname}: initializer.class {init_cls!r} missing from {jar_path.name}")
            else:
                for k in ("pre_check_method", "post_check_method"):
                    if init_obj.get(k) and str(init_obj[k]) not in init_declared:
                        errors.append(
                            f"Function {fname}: initializer.{k}={init_obj[k]!r} not found in {init_cls}"
                        )
    return errors


def scan_jar_bytecode(jar_path: Path) -> dict[str, Any]:
    """Scan all `.class` constant pools in `jar_path` and verify purity attestations."""
    flags = {"io": True, "clock": True, "threads": True, "random": True}
    violations: list[str] = []
    scanned_classes = 0
    runtime_classes = 0

    with zipfile.ZipFile(jar_path, "r") as zf:
        for info in sorted(zf.infolist(), key=lambda i: i.filename):
            if not info.filename.endswith(".class"):
                continue
            scanned_classes += 1
            if info.filename.startswith("dafny/"):
                runtime_classes += 1
            is_proven_user_class = info.filename.startswith("witness/bundle/")
            classes, members = _parse_class_constant_pool(zf.read(info.filename))

            for cname in sorted(classes):
                if cname in _FORBIDDEN_ANY_EXACT_CLASSES or cname.startswith(_FORBIDDEN_ANY_CLASS_PREFIXES):
                    flags[_classify_violation(cname, None)] = False
                    violations.append(f"{info.filename}: references forbidden class {cname}")
                elif is_proven_user_class and cname.startswith(_FORBIDDEN_PROVEN_CLASS_PREFIXES):
                    flags[_classify_violation(cname, None)] = False
                    violations.append(f"{info.filename}: proven code references {cname}")

            for owner, mname in sorted(members):
                if (owner, mname) in _FORBIDDEN_ANY_MEMBERS:
                    flags[_classify_violation(owner, mname)] = False
                    violations.append(f"{info.filename}: references forbidden member {owner}.{mname}")
                elif is_proven_user_class and (owner, mname) in _FORBIDDEN_PROVEN_MEMBERS:
                    flags[_classify_violation(owner, mname)] = False
                    violations.append(f"{info.filename}: proven code references {owner}.{mname}")

    return {
        "no_io": flags["io"] and not violations,
        "no_clock": flags["clock"],
        "no_threads": flags["threads"],
        "no_random": flags["random"],
        "verified_by": "jvm_bytecode_constant_pool_scan+dafny_anti_cheat",
        "scanned_classes": scanned_classes,
        "runtime_classes": runtime_classes,
        "violations": violations,
    }


# ===========================================================================
# Sigstore Bundle v0.3 + DSSE Ed25519 signing & verification (`bundle.sigstore.json`)
# ===========================================================================


def _dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """Dead Simple Signing Envelope Pre-Authentication Encoding (DSSEv1)."""
    pt_bytes = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(pt_bytes)).encode("ascii")
        + b" "
        + pt_bytes
        + b" "
        + str(len(payload)).encode("ascii")
        + b" "
        + payload
    )


def _extract_spki_der_from_pem(pub_pem: str) -> bytes:
    lines = [
        line.strip()
        for line in pub_pem.splitlines()
        if line.strip() and not line.strip().startswith("-----")
    ]
    return base64.b64decode("".join(lines))


def _spki_der_to_pem(spki_der: bytes) -> str:
    b64 = base64.b64encode(spki_der).decode("ascii")
    chunks = "\n".join(b64[i : i + 64] for i in range(0, len(b64), 64))
    return f"-----BEGIN PUBLIC KEY-----\n{chunks}\n-----END PUBLIC KEY-----\n"


def generate_signing_keypair(
    private_path: Path,
    public_path: Path,
    *,
    algorithm: str = "ed25519",
) -> None:
    """Generate a signing keypair in PKCS#8 PEM + X.509 SPKI PEM format.

    Supports ``ed25519`` (default) and ``ecdsa-p256`` (NIST P-256 / secp256r1
    for zero-dependency verification in both pure .NET BCL and JDK 17+).
    """
    if algorithm not in SUPPORTED_KEY_ALGORITHMS:
        raise ValueError(f"Unsupported key algorithm {algorithm!r}; expected one of {', '.join(SUPPORTED_KEY_ALGORITHMS)}")

    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        from cryptography.hazmat.primitives import serialization

        if algorithm == "ed25519":
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

            priv: Any = Ed25519PrivateKey.generate()
        else:
            from cryptography.hazmat.primitives.asymmetric import ec

            priv = ec.generate_private_key(ec.SECP256R1())
        pub = priv.public_key()
        priv_pem = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_pem = pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        private_path.write_bytes(priv_pem)
        os.chmod(private_path, 0o600)
        public_path.write_bytes(pub_pem)
        return
    except ImportError:
        pass

    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        raise RuntimeError("Neither `cryptography` Python package nor `openssl` CLI is available for keygen.")
    if algorithm == "ed25519":
        subprocess.run([openssl_bin, "genpkey", "-algorithm", "ED25519", "-out", str(private_path)], check=True, capture_output=True)
    else:
        with tempfile.TemporaryDirectory(prefix="witness_ec_keygen_") as tmp:
            raw_ec = Path(tmp) / "ec.pem"
            subprocess.run([openssl_bin, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(raw_ec)], check=True, capture_output=True)
            subprocess.run([openssl_bin, "pkcs8", "-topk8", "-nocrypt", "-in", str(raw_ec), "-out", str(private_path)], check=True, capture_output=True)
    os.chmod(private_path, 0o600)
    subprocess.run([openssl_bin, "pkey", "-in", str(private_path), "-pubout", "-out", str(public_path)], check=True, capture_output=True)


def _detect_openssl_key_alg(openssl_bin: str, key_path: Path, *, is_public: bool) -> str:
    cmd = [openssl_bin, "pkey"]
    if is_public:
        cmd.append("-pubin")
    cmd.extend(["-in", str(key_path), "-text", "-noout"])
    res = subprocess.run(cmd, check=True, capture_output=True, text=True)
    text_upper = res.stdout.upper()
    if "ED25519" in text_upper:
        return "ed25519"
    if "PRIME256V1" in text_upper or "P-256" in text_upper or "SECP256R1" in text_upper:
        return "ecdsa-p256"
    raise TypeError(f"Unsupported key type in {key_path} (expected Ed25519 or ECDSA P-256)")


def _build_in_toto_statement(
    *,
    subjects: list[dict[str, Any]],
    predicate_type: str,
    predicate: dict[str, Any],
) -> bytes:
    statement = {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": predicate_type,
        "predicate": predicate,
    }
    return json.dumps(statement, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _sign_in_toto_dsse(
    signing_key_path: Path,
    *,
    subjects: list[dict[str, Any]],
    predicate_type: str,
    predicate: dict[str, Any],
) -> dict[str, Any]:
    statement_bytes = _build_in_toto_statement(
        subjects=subjects,
        predicate_type=predicate_type,
        predicate=predicate,
    )
    pae_bytes = _dsse_pae(DSSE_PAYLOAD_TYPE, statement_bytes)

    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        key = serialization.load_pem_private_key(signing_key_path.read_bytes(), password=None)
        if isinstance(key, Ed25519PrivateKey):
            sig_bytes = key.sign(pae_bytes)
        elif isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, ec.SECP256R1):
            sig_bytes = key.sign(pae_bytes, ec.ECDSA(hashes.SHA256()))
        else:
            raise TypeError(f"Signing key {signing_key_path} must be an Ed25519 or ECDSA P-256 private key")

        spki_der = key.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    except ImportError:
        openssl_bin = shutil.which("openssl")
        if not openssl_bin:
            raise RuntimeError("Neither `cryptography` nor `openssl` is available to sign.")
        alg = _detect_openssl_key_alg(openssl_bin, signing_key_path, is_public=False)
        with tempfile.TemporaryDirectory(prefix="witness_sign_") as tmp:
            tmp_path = Path(tmp)
            payload_file = tmp_path / "pae.bin"
            sig_file = tmp_path / "sig.bin"
            payload_file.write_bytes(pae_bytes)
            if alg == "ed25519":
                sign_cmd = [openssl_bin, "pkeyutl", "-sign", "-inkey", str(signing_key_path), "-rawin", "-in", str(payload_file), "-out", str(sig_file)]
            else:
                sign_cmd = [openssl_bin, "dgst", "-sha256", "-sign", str(signing_key_path), "-out", str(sig_file), str(payload_file)]
            subprocess.run(sign_cmd, check=True, capture_output=True)
            pub_res = subprocess.run(
                [openssl_bin, "pkey", "-in", str(signing_key_path), "-pubout", "-outform", "DER"],
                check=True,
                capture_output=True,
            )
            sig_bytes = sig_file.read_bytes()
            spki_der = pub_res.stdout

    key_hint = base64.b64encode(hashlib.sha256(spki_der).digest()[:4]).decode("ascii")
    return {
        "mediaType": SIGSTORE_BUNDLE_MEDIA_TYPE,
        "verificationMaterial": {
            "publicKey": {
                "hint": key_hint,
            },
            "tlogEntries": [],
        },
        "dsseEnvelope": {
            "payload": base64.b64encode(statement_bytes).decode("ascii"),
            "payloadType": DSSE_PAYLOAD_TYPE,
            "signatures": [
                {
                    "sig": base64.b64encode(sig_bytes).decode("ascii"),
                }
            ],
        },
    }


def _sign_bundle(
    signing_key_path: Path,
    *,
    code_jar_sha256: str,
    manifest_sha256: str,
    triage_sha256: str | None,
    clarified_req_sha256: str | None = None,
    manifest_obj: dict[str, Any],
    code_filename: str = "code.jar",
) -> dict[str, Any]:
    subjects: list[dict[str, Any]] = [
        {"name": code_filename, "digest": {"sha256": code_jar_sha256}},
        {"name": "witness-manifest.json", "digest": {"sha256": manifest_sha256}},
    ]
    if triage_sha256 is not None:
        subjects.append({"name": "triage.json", "digest": {"sha256": triage_sha256}})
    if clarified_req_sha256 is not None:
        subjects.append({"name": CLARIFIED_REQUIREMENT_FILENAME, "digest": {"sha256": clarified_req_sha256}})

    predicate: dict[str, Any] = {
        "format_version": BUNDLE_FORMAT_VERSION,
        "runtime": manifest_obj.get("runtime", "jvm"),
        "bundle_name": manifest_obj["bundle_name"],
        "bundle_version": manifest_obj["bundle_version"],
        "witness_version": manifest_obj["witness_version"],
        "proof_certificate_id": manifest_obj["proof_certificate_id"],
        "spec_hash": manifest_obj["spec_hash"],
        "exports": manifest_obj["exports"],
        "attestations": manifest_obj["attestations"],
    }
    if "trusted_computing_base" in manifest_obj:
        predicate["trusted_computing_base"] = manifest_obj["trusted_computing_base"]

    return _sign_in_toto_dsse(
        signing_key_path,
        subjects=subjects,
        predicate_type=WITNESS_PREDICATE_TYPE,
        predicate=predicate,
    )


def build_tcb_metadata(
    *,
    target_runtime: str,
    toolchain_info: dict[str, Any],
    dafny_bin: Path | str | None = None,
    gates_enforced: list[str],
    spec_lock_status: str | None = None,
    has_c_abi: bool = False,
) -> dict[str, Any]:
    """Build structured Trusted Computing Base (TCB) metadata for manifests & attestations."""
    gates = list(gates_enforced)
    if spec_lock_status == "locked" and "contract_bind_locked_spec" not in gates:
        gates.append("contract_bind_locked_spec")
    elif spec_lock_status == "inline" and "inline_contract_only" not in gates:
        gates.append("inline_contract_only")

    if target_runtime in ("jvm", "dotnet", "py"):
        integer_boundary: dict[str, Any] = {
            "model": "arbitrary_precision",
            "width_bits": None,
            "overflow_behavior": "unbounded",
            "nat_input_check": "contract_checker" if target_runtime in ("jvm", "dotnet") else "dafny_runtime",
        }
    elif target_runtime in ("js", "ts"):
        integer_boundary = {
            "model": "checked_safe_integer_53bit",
            "width_bits": 53,
            "overflow_behavior": "trap_range_error",
            "nat_input_check": "runtime_range_error",
        }
    elif target_runtime == "go":
        integer_boundary = {
            "model": "checked_signed_64bit",
            "width_bits": 64,
            "overflow_behavior": "trap_panic",
            "nat_input_check": "runtime_panic",
        }
    elif target_runtime == "cs":
        integer_boundary = {
            "model": "checked_signed_64bit",
            "width_bits": 64,
            "overflow_behavior": "trap_overflow_exception",
            "nat_input_check": "runtime_argument_out_of_range_exception",
        }
    elif target_runtime == "java":
        integer_boundary = {
            "model": "checked_signed_64bit",
            "width_bits": 64,
            "overflow_behavior": "trap_arithmetic_exception",
            "nat_input_check": "runtime_illegal_argument_exception",
        }
    elif target_runtime == "rs":
        integer_boundary = {
            "model": "checked_signed_64bit",
            "width_bits": 64,
            "overflow_behavior": "trap_panic_or_c_abort" if has_c_abi else "trap_panic",
            "nat_input_check": "runtime_panic_or_c_abort" if has_c_abi else "runtime_panic",
        }
    else:
        integer_boundary = {
            "model": "unknown",
            "width_bits": None,
            "overflow_behavior": "unspecified",
            "nat_input_check": "unspecified",
        }

    shims_map: dict[str, list[str]] = {
        "jvm": ["dafny_java_runtime_bundled"],
        "dotnet": ["dafny_cs_runtime_bundled"],
        "py": ["witness_py_wrapper", "dafny_python_runtime_bundled"],
        "js": ["witness_bigint_euclidean_shim", "witness_js_checked_safe_int_wrapper"],
        "ts": ["witness_bigint_euclidean_shim", "witness_js_checked_safe_int_wrapper"],
        "go": ["witness_go_checked_int64_wrapper", "dafny_go_runtime_bundled"],
        "cs": ["witness_cs_checked_int64_wrapper", "dafny_cs_runtime_bundled"],
        "rs": (
            ["witness_rs_checked_i64_wrapper", "witness_c_abi_abort_wrapper", "dafny_rust_runtime_bundled"]
            if has_c_abi
            else ["witness_rs_checked_i64_wrapper", "dafny_rust_runtime_bundled"]
        ),
        "java": ["witness_java_exact_long_wrapper", "dafny_java_runtime_bundled"],
    }

    return {
        "schema_version": "1",
        "verifier": {
            "name": "dafny",
            "version": toolchain_info["dafny"],
            "solver": "z3",
            "solver_version": toolchain_info["z3"],
            "toolchain_lock_sha256": toolchain_info["toolchain_hash"],
            "binary_fingerprint": dafny_binary_fingerprint(dafny_bin),
        },
        "gates_enforced": gates,
        "target_runtime": target_runtime,
        "integer_boundary": integer_boundary,
        "wrapper_shims": shims_map.get(target_runtime, []),
        "not_in_tcb": ["llm_drafting", "llm_critique", "llm_proof_synthesis"],
    }


def _verify_dsse_signature(
    *,
    payload: bytes,
    sig_bytes: bytes,
    public_key_path: Path,
    expected_hint: str | None = None,
) -> list[str]:
    """Verify an Ed25519 or ECDSA P-256 DSSE signature against a PEM public key."""
    errors: list[str] = []
    if not public_key_path.exists():
        return [f"Public key not found: {public_key_path}"]
    verify_spki = _extract_spki_der_from_pem(public_key_path.read_text())
    if expected_hint:
        actual_hint = base64.b64encode(hashlib.sha256(verify_spki).digest()[:4]).decode("ascii")
        if actual_hint != expected_hint:
            errors.append(
                f"Trusted public key hint ({actual_hint}) does not match Sigstore bundle hint ({expected_hint})"
            )
            return errors

    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import load_der_public_key
    except ImportError:
        InvalidSignature = None  # type: ignore[assignment,misc]
        hashes = None  # type: ignore[assignment]
        ec = None  # type: ignore[assignment]
        Ed25519PublicKey = None  # type: ignore[assignment,misc]
        load_der_public_key = None  # type: ignore[assignment]

    if load_der_public_key is not None and Ed25519PublicKey is not None and InvalidSignature is not None and ec is not None and hashes is not None:
        try:
            pub = load_der_public_key(verify_spki)
            if isinstance(pub, Ed25519PublicKey):
                pub.verify(sig_bytes, payload)
            elif isinstance(pub, ec.EllipticCurvePublicKey) and isinstance(pub.curve, ec.SECP256R1):
                pub.verify(sig_bytes, payload, ec.ECDSA(hashes.SHA256()))
            else:
                raise TypeError("Public key is neither Ed25519 nor ECDSA P-256")
            return errors
        except InvalidSignature:
            return ["DSSE signature verification failed"]
        except Exception as exc:
            return [f"Signature verification error: {exc}"]

    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        return ["Neither `cryptography` nor `openssl` is available to verify signature."]
    alg = _detect_openssl_key_alg(openssl_bin, public_key_path, is_public=True)
    with tempfile.TemporaryDirectory(prefix="witness_ver_") as tmp:
        tmp_path = Path(tmp)
        pub_pem = tmp_path / "pub.pem"
        payload_file = tmp_path / "pae.bin"
        sig_file = tmp_path / "sig.bin"
        pub_pem.write_text(_spki_der_to_pem(verify_spki))
        payload_file.write_bytes(payload)
        sig_file.write_bytes(sig_bytes)
        if alg == "ed25519":
            cmd = [openssl_bin, "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_pem), "-rawin", "-sigfile", str(sig_file), "-in", str(payload_file)]
        else:
            cmd = [openssl_bin, "dgst", "-sha256", "-verify", str(pub_pem), "-signature", str(sig_file), str(payload_file)]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if proc.returncode != 0:
            errors.append("DSSE signature verification failed")
    return errors


def _verify_ed25519_signature(
    *,
    payload: bytes,
    sig_bytes: bytes,
    public_key_path: Path,
    expected_hint: str | None = None,
) -> list[str]:
    """Backward-compatible alias delegating to `_verify_dsse_signature`."""
    return _verify_dsse_signature(
        payload=payload,
        sig_bytes=sig_bytes,
        public_key_path=public_key_path,
        expected_hint=expected_hint,
    )


def _check_signing_key_hygiene(key_path: Path, *output_dirs: Path) -> tuple[str | None, list[str]]:
    """Refuse private keys inside bundle/output directories and warn on risky locations/modes."""
    resolved_key = key_path.resolve()
    for out_dir in output_dirs:
        resolved_out = out_dir.resolve()
        try:
            resolved_key.relative_to(resolved_out)
            return (
                f"Signing key hygiene refused: private key {resolved_key} resides inside "
                f"distributable/output directory {resolved_out}. Move the key outside {resolved_out}.",
                [],
            )
        except ValueError:
            pass

    warnings: list[str] = []
    if any(part.lower() == "dist" for part in resolved_key.parts):
        warnings.append(
            f"Signing key {resolved_key} lives under a 'dist' directory; store private keys outside distribution trees."
        )
    try:
        mode = key_path.stat().st_mode & 0o777
        if mode & 0o077:
            warnings.append(
                f"Signing key {resolved_key} has permissive file mode {oct(mode)} "
                "(group/other accessible); recommend `chmod 600`."
            )
    except OSError:
        pass
    return None, warnings


def attest_build_result(
    build_result: BuildResult,
    *,
    dfy_path: str | Path,
    signing_key: str | Path,
    toolchain_lock: Path = DEFAULT_TOOLCHAIN_LOCK,
    dafny_bin: str | Path | None = None,
) -> Path:
    """Emit a Sigstore Bundle v0.3 provenance attestation for any `witness build` target."""
    if not build_result.success:
        raise ValueError("Cannot attest a failed build.")
    src_path = Path(dfy_path)
    key_path = Path(signing_key)
    if not key_path.exists():
        raise FileNotFoundError(f"Signing key not found: {key_path}")

    snake = _to_snake_case(build_result.method_name)
    if build_result.target in ("go", "cs", "rs", "java") and build_result.artifact_dir is not None:
        base_dir = build_result.artifact_dir.resolve()
        att_path = base_dir / "attestation.sigstore.json"
    else:
        base_dir = build_result.out_dir.resolve()
        att_path = base_dir / f"{snake}.{build_result.target}.sigstore.json"
    key_err, _ = _check_signing_key_hygiene(key_path, base_dir, build_result.out_dir.resolve())
    if key_err:
        raise ValueError(key_err)

    file_set: set[Path] = set()
    for art in build_result.artifacts:
        p = Path(art).resolve()
        if p == att_path.resolve():
            continue
        if p.is_file():
            file_set.add(p)
        elif p.is_dir():
            for child in p.rglob("*"):
                if child.is_file() and child.resolve() != att_path.resolve():
                    file_set.add(child.resolve())

    subjects: list[dict[str, Any]] = []
    artifact_hashes: list[str] = []
    for p in sorted(file_set, key=lambda item: item.relative_to(base_dir).as_posix()):
        rel = p.relative_to(base_dir).as_posix()
        digest = _sha256_file(p)
        subjects.append({"name": rel, "digest": {"sha256": digest}})
        artifact_hashes.append(f"{rel}:{digest}")

    raw_source = src_path.read_text()
    sig = parse_primary_signature(raw_source, method_name=build_result.method_name)
    returns, requires, ensures = _parse_method_details(raw_source, sig.method_name)
    locked_cand = src_path.parent.parent / "specs" / f"{sig.method_name}.locked.json"
    if locked_cand.exists():
        locked_spec_hash: str | None = _sha256_file(locked_cand)
        spec_hash = locked_spec_hash
        spec_lock_status = "locked"
        audit_meta = _extract_locked_spec_audit_meta(locked_cand)
    else:
        locked_spec_hash = None
        spec_lock_status = "inline"
        audit_meta = {}
        spec_hash = _sha256_bytes(
            json.dumps(
                {
                    "method": sig.method_name,
                    "params": sig.params,
                    "returns": returns,
                    "requires": requires,
                    "ensures": ensures,
                    "datatypes": [dt.name for dt in sig.datatypes],
                },
                sort_keys=True,
            ).encode("utf-8")
        )

    impl_hash = _sha256_file(src_path)
    toolchain_info = _load_toolchain_info(toolchain_lock)
    artifacts_digest = _sha256_bytes("\n".join(artifact_hashes).encode("utf-8"))
    proof_cert_id = _sha256_bytes(
        f"{spec_hash}:{impl_hash}:{toolchain_info['toolchain_hash']}:{artifacts_digest}".encode("utf-8")
    )

    has_c_abi = (
        build_result.target == "rs"
        and build_result.types_path is not None
        and build_result.types_path.suffix == ".h"
    )
    tcb_meta = build_tcb_metadata(
        target_runtime=build_result.target,
        toolchain_info=toolchain_info,
        dafny_bin=dafny_bin,
        gates_enforced=["anti_cheat_syntax_scan", "dafny_audit_fail_closed"],
        spec_lock_status=spec_lock_status,
        has_c_abi=has_c_abi,
    )
    predicate = {
        "format_version": BUNDLE_FORMAT_VERSION,
        "witness_version": _witness_version(),
        "target": build_result.target,
        "method_name": sig.method_name,
        "source_file": src_path.name,
        "verdict": "VERIFIED",
        "spec_lock_status": spec_lock_status,
        "locked_spec_hash": locked_spec_hash,
        "spec_hash": spec_hash,
        "impl_hash": impl_hash,
        "proof_certificate_id": proof_cert_id,
        "toolchain": toolchain_info,
        "trusted_computing_base": tcb_meta,
        **audit_meta,
    }
    sig_obj = _sign_in_toto_dsse(
        key_path,
        subjects=subjects,
        predicate_type=WITNESS_BUILD_PREDICATE_TYPE,
        predicate=predicate,
    )
    att_path.parent.mkdir(parents=True, exist_ok=True)
    att_path.write_text(json.dumps(sig_obj, indent=2) + "\n")
    return att_path


def verify_build_attestation(
    attestation_path: str | Path,
    *,
    public_key: str | Path,
) -> BundleVerifyResult:
    """Verify a Sigstore v0.3 build provenance attestation against its local subject files."""
    att_p = Path(attestation_path)
    errors: list[str] = []
    if not att_p.exists():
        return BundleVerifyResult(valid=False, errors=[f"Attestation file not found: {att_p}"])

    try:
        sig_obj = json.loads(att_p.read_text())
    except json.JSONDecodeError as exc:
        return BundleVerifyResult(valid=False, errors=[f"Invalid attestation JSON: {exc}"])

    if not isinstance(sig_obj, dict) or sig_obj.get("mediaType") != SIGSTORE_BUNDLE_MEDIA_TYPE:
        return BundleVerifyResult(
            valid=False,
            errors=[f"Unsupported Sigstore mediaType (expected {SIGSTORE_BUNDLE_MEDIA_TYPE!r})"],
        )

    dsse = sig_obj.get("dsseEnvelope")
    if not isinstance(dsse, dict) or dsse.get("payloadType") != DSSE_PAYLOAD_TYPE:
        return BundleVerifyResult(valid=False, errors=["Missing or invalid dsseEnvelope in attestation"])
    sigs = dsse.get("signatures") or []
    if not sigs or not sigs[0].get("sig"):
        return BundleVerifyResult(valid=False, errors=["Missing DSSE signature in attestation"])

    try:
        statement_bytes = base64.b64decode(dsse["payload"])
        statement = json.loads(statement_bytes.decode("utf-8"))
    except Exception as exc:
        return BundleVerifyResult(valid=False, errors=[f"Invalid DSSE payload: {exc}"])

    if (
        not isinstance(statement, dict)
        or statement.get("_type") != IN_TOTO_STATEMENT_TYPE
        or statement.get("predicateType") != WITNESS_BUILD_PREDICATE_TYPE
    ):
        return BundleVerifyResult(valid=False, errors=["Unexpected in-toto Statement type or predicateType"])

    subjects = statement.get("subject") or []
    if not subjects:
        errors.append("Attestation contains no subject entries")
    base_dir = att_p.parent
    for subj in subjects:
        name = subj.get("name")
        expected_sha = subj.get("digest", {}).get("sha256")
        if not name or not expected_sha:
            errors.append("Malformed in-toto subject entry in attestation")
            continue
        target_file = base_dir / name
        if not target_file.exists():
            errors.append(f"Missing attested artifact: {target_file}")
        else:
            actual_sha = _sha256_file(target_file)
            if actual_sha != expected_sha:
                errors.append(f"SHA-256 mismatch for {name}: expected={expected_sha}, actual={actual_sha}")

    if not errors:
        hint = sig_obj.get("verificationMaterial", {}).get("publicKey", {}).get("hint")
        pae_bytes = _dsse_pae(DSSE_PAYLOAD_TYPE, statement_bytes)
        errors.extend(
            _verify_dsse_signature(
                payload=pae_bytes,
                sig_bytes=base64.b64decode(sigs[0]["sig"]),
                public_key_path=Path(public_key),
                expected_hint=hint,
            )
        )

    return BundleVerifyResult(
        valid=not errors,
        errors=errors,
        manifest=statement.get("predicate") if isinstance(statement, dict) else None,
    )


# ===========================================================================
# Bundle Builder & Verifier
# ===========================================================================


def _resolve_javac_bin() -> str | None:
    cand = shutil.which("javac")
    if cand:
        return cand
    for fallback in ("/opt/homebrew/bin/javac", "/usr/bin/javac"):
        if Path(fallback).exists():
            return fallback
    return None


def _translate_unit_with_checkers(
    dfy_path: Path,
    *,
    target_backend: str,
    binary: Path | str,
    tmp_out: Path,
    sig: ExportedSignature,
    returns: list[tuple[str, str]],
    requires: list[str],
    ensures: list[str],
    wrap_multi_return_tuple: bool,
    state_info: _StatePassingInfo | None = None,
) -> tuple[bool, dict[str, Any], dict[str, Any] | None, str]:
    """Translate `dfy_path` (plus primary and optional initializer contract checkers)
    via `dafny translate <backend> --enforce-determinism --include-runtime`.
    """
    raw_source = dfy_path.read_text()
    strategies = [
        (True, True, True, True),
        (True, True, True, False),
        (True, True, False, False),
        (True, False, False, False),
        (False, False, False, False),
    ]
    last_err = ""
    for inc_pre, inc_post, inc_indiv, indep_indiv in strategies:
        if not inc_pre and not inc_post and not inc_indiv:
            src_to_compile = raw_source
            meta = {
                "pre_check_method": None,
                "post_check_method": None,
                "preconditions": [{"text": c, "check_method": None} for c in requires],
                "postconditions": [{"text": c, "check_method": None} for c in ensures],
            }
            init_meta: dict[str, Any] | None = (
                {"pre_check_method": None, "post_check_method": None} if state_info is not None else None
            )
        else:
            decls, meta = _build_checkers_for_method(
                sig,
                returns,
                requires,
                ensures,
                include_pre=inc_pre,
                include_post=inc_post,
                include_individual=inc_indiv,
                independent_individual=indep_indiv,
                wrap_multi_return_tuple=wrap_multi_return_tuple,
            )
            init_meta = None
            if state_info is not None:
                init_decls, init_meta = _build_checkers_for_method(
                    state_info.init_sig,
                    state_info.init_returns,
                    state_info.init_requires,
                    state_info.init_ensures,
                    include_pre=inc_pre,
                    include_post=inc_post,
                    include_individual=False,
                    independent_individual=True,
                    wrap_multi_return_tuple=wrap_multi_return_tuple,
                )
                decls.extend(init_decls)
            src_to_compile = raw_source.rstrip() + "\n\n" + "\n\n".join(decls) + "\n" if decls else raw_source

        cand_dfy = tmp_out.parent / f"{tmp_out.name}_unit.dfy"
        cand_dfy.write_text(src_to_compile)
        if target_backend == "java":
            out_dir = tmp_out.parent / f"{tmp_out.name}-java"
            if out_dir.exists():
                shutil.rmtree(out_dir)
        else:
            cs_out = tmp_out.parent / f"{tmp_out.name}.cs"
            if cs_out.exists():
                cs_out.unlink()

        cmd = [
            str(binary),
            "translate",
            target_backend,
            "--enforce-determinism",
            "--include-runtime",
            str(cand_dfy),
            "--output",
            str(tmp_out),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=default_dafny_timeout())
        if proc.returncode == 0:
            if target_backend == "java" or (tmp_out.parent / f"{tmp_out.name}.cs").exists():
                if inc_pre or inc_post:
                    eq_ok, eq_err = _verify_checkers_encode_contracts(
                        src_to_compile,
                        binary=binary,
                        verify_path=tmp_out.parent / f"{tmp_out.name}_verify_eq.dfy",
                        sig=sig,
                        returns=returns,
                        meta=meta,
                        independent_individual=indep_indiv,
                        wrap_multi_return_tuple=wrap_multi_return_tuple,
                        state_info=state_info,
                        init_meta=init_meta,
                    )
                    if not eq_ok:
                        return False, {}, None, f"Contract checker equivalence check failed:\n{eq_err}"
                return True, meta, init_meta, ""
        last_err = (proc.stdout + "\n" + proc.stderr).strip()

    return False, {}, None, last_err


def _translate_with_contract_checkers(
    dfy_path: Path,
    *,
    binary: Path | str,
    tmp_out: Path,
    sig: ExportedSignature,
    returns: list[tuple[str, str]],
    requires: list[str],
    ensures: list[str],
) -> tuple[bool, dict[str, Any], str]:
    ok, meta, _, err = _translate_unit_with_checkers(
        dfy_path,
        target_backend="java",
        binary=binary,
        tmp_out=tmp_out,
        sig=sig,
        returns=returns,
        requires=requires,
        ensures=ensures,
        wrap_multi_return_tuple=True,
    )
    return ok, meta, err


def _write_deterministic_jar(classes_dir: Path, jar_path: Path, witness_ver: str) -> None:
    manifest_bytes = f"Manifest-Version: 1.0\r\nCreated-By: Witness {witness_ver}\r\n\r\n".encode("utf-8")
    with zipfile.ZipFile(jar_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        mf_info = zipfile.ZipInfo("META-INF/MANIFEST.MF", date_time=_FIXED_ZIP_TIME)
        mf_info.external_attr = 0o644 << 16
        zf.writestr(mf_info, manifest_bytes)

        rel_files = sorted(p.relative_to(classes_dir) for p in classes_dir.rglob("*") if p.is_file())
        for rel in rel_files:
            info = zipfile.ZipInfo(rel.as_posix(), date_time=_FIXED_ZIP_TIME)
            info.external_attr = 0o644 << 16
            zf.writestr(info, (classes_dir / rel).read_bytes())


def build_jvm_bundle(
    dfy_paths: list[str | Path],
    *,
    out_dir: str | Path,
    bundle_name: str = "witness-bundle",
    bundle_version: str = "0.1.0",
    signing_key: str | Path | None = None,
    allow_unsigned: bool = False,
    triage_path: str | Path | None = None,
    clarified_requirement_path: str | Path | None = None,
    require_locked_specs: bool = False,
    mutation_check: bool = False,
    allow_triage_drift: bool = False,
    strict_triage: bool = False,
    dafny_bin: str | Path | None = None,
    toolchain_lock: Path = DEFAULT_TOOLCHAIN_LOCK,
) -> BundleResult:
    """Verify, translate, compile, scan, and package Dafny files into a Witness JVM Bundle."""
    resolved_out = Path(out_dir)
    if not dfy_paths:
        return BundleResult(success=False, bundle_dir=resolved_out, error="At least one .dfy file is required.")

    paths = [Path(p) for p in dfy_paths]
    for p in paths:
        if not p.exists():
            return BundleResult(success=False, bundle_dir=resolved_out, error=f"Dafny file not found: {p}")

    key_warnings: list[str] = []
    if not allow_unsigned:
        if signing_key is None:
            return BundleResult(
                success=False,
                bundle_dir=resolved_out,
                error="Signing key required (--signing-key <pem>) unless --allow-unsigned is explicitly set.",
            )
        key_path = Path(signing_key)
        if not key_path.exists():
            return BundleResult(success=False, bundle_dir=resolved_out, error=f"Signing key not found: {key_path}")
        key_err, key_warnings = _check_signing_key_hygiene(key_path, resolved_out)
        if key_err:
            return BundleResult(success=False, bundle_dir=resolved_out, error=key_err)
    else:
        key_path = Path(signing_key) if signing_key is not None else None
        if key_path is not None and key_path.exists():
            key_err, key_warnings = _check_signing_key_hygiene(key_path, resolved_out)
            if key_err:
                return BundleResult(success=False, bundle_dir=resolved_out, error=key_err)

    triage_src: Path | None = None
    triage_data: Any = None
    if triage_path is not None:
        triage_src = Path(triage_path)
        if not triage_src.exists():
            return BundleResult(success=False, bundle_dir=resolved_out, error=f"Triage file not found: {triage_src}")
        try:
            triage_data = json.loads(triage_src.read_text())
        except json.JSONDecodeError as exc:
            return BundleResult(success=False, bundle_dir=resolved_out, error=f"Invalid triage JSON {triage_src}: {exc}")

    clarified_src: Path | None = None
    if clarified_requirement_path is not None:
        clarified_src = Path(clarified_requirement_path)
        if not clarified_src.exists():
            return BundleResult(
                success=False,
                bundle_dir=resolved_out,
                error=f"Clarified requirement file not found: {clarified_src}",
            )
        try:
            clarified_data = json.loads(clarified_src.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            return BundleResult(
                success=False,
                bundle_dir=resolved_out,
                error=f"Invalid clarified requirement JSON {clarified_src}: {exc}",
            )
        clar_errs = validate_clarified_requirement(clarified_data)
        if clar_errs:
            return BundleResult(
                success=False,
                bundle_dir=resolved_out,
                error="Invalid clarified requirement artifact:\n" + "\n".join(clar_errs),
            )

    javac_bin = _resolve_javac_bin()
    if javac_bin is None:
        return BundleResult(
            success=False,
            bundle_dir=resolved_out,
            error="`javac` not found on PATH; JDK 17+ is required to compile `code.jar`.",
        )

    binary = resolve_dafny_bin(dafny_bin)
    toolchain_info = _load_toolchain_info(toolchain_lock)
    witness_ver = _witness_version()

    with tempfile.TemporaryDirectory(prefix="witness_bundle_") as tmp:
        tmp_path = Path(tmp)
        combined_src = tmp_path / "src"
        combined_src.mkdir()
        dafny_rt_dest = combined_src / "dafny"

        fn_entries: list[dict[str, Any]] = []
        dt_entries: list[dict[str, Any]] = []
        seen_packages: set[str] = set()
        impl_hashes: list[str] = []
        spec_hashes: list[str] = []

        for dfy_path in paths:
            raw_source = dfy_path.read_text()
            ac = check_anti_cheat(raw_source)
            if not ac.passed:
                return BundleResult(
                    success=False,
                    bundle_dir=resolved_out,
                    error="Anti-cheat gate refused bundle:\n" + "\n".join(ac.format_errors()),
                )
            aud = run_dafny_audit(dfy_path, dafny_bin=binary)
            if not aud.passed:
                return BundleResult(
                    success=False,
                    bundle_dir=resolved_out,
                    error="Dafny audit gate refused bundle:\n" + "\n".join(aud.format_errors()),
                )

            sig = parse_primary_signature(raw_source)
            pkg_slug = sig.python_name
            if pkg_slug in seen_packages:
                return BundleResult(
                    success=False,
                    bundle_dir=resolved_out,
                    error=f"Duplicate exported method package {pkg_slug!r} in bundle inputs.",
                )
            seen_packages.add(pkg_slug)

            internal_pkg = f"witness.bundle.{pkg_slug}"
            returns, requires, ensures = _parse_method_details(raw_source, sig.method_name)

            # Check adjacent `specs/<Method>.locked.json` if present; otherwise compute canonical hash.
            spec_hash = _sha256_bytes(
                json.dumps(
                    {
                        "method": sig.method_name,
                        "params": sig.params,
                        "returns": returns,
                        "requires": requires,
                        "ensures": ensures,
                        "datatypes": [dt.name for dt in sig.datatypes],
                    },
                    sort_keys=True,
                ).encode("utf-8")
            )
            locked_cand = dfy_path.parent.parent / "specs" / f"{sig.method_name}.locked.json"
            if locked_cand.exists():
                bind = check_contract_binding(raw_source, load_locked_spec(locked_cand))
                if not bind.matched:
                    return BundleResult(
                        success=False,
                        bundle_dir=resolved_out,
                        error=f"SPEC_DRIFT against locked spec {locked_cand.name}:\n" + "\n".join(bind.violations),
                    )
                locked_spec_hash: str | None = _sha256_file(locked_cand)
                spec_hash = locked_spec_hash
                spec_lock_status = "locked"
                audit_meta = _extract_locked_spec_audit_meta(locked_cand)
            else:
                if require_locked_specs:
                    return BundleResult(
                        success=False,
                        bundle_dir=resolved_out,
                        error=f"Locked spec required (--require-locked-specs) for {sig.method_name}, missing: {locked_cand}",
                    )
                locked_spec_hash = None
                spec_lock_status = "inline"
                audit_meta = {}

            impl_hash = _sha256_file(dfy_path)
            spec_hashes.append(f"{sig.method_name}:{spec_hash}")
            impl_hashes.append(f"{sig.method_name}:{impl_hash}")

            state_info = _detect_state_passing_info(raw_source, sig, returns)
            tmp_out = tmp_path / f"tr_{pkg_slug}" / pkg_slug
            tmp_out.parent.mkdir(parents=True, exist_ok=True)
            ok, contract_meta, init_contract_meta, err = _translate_unit_with_checkers(
                dfy_path,
                target_backend="java",
                binary=binary,
                tmp_out=tmp_out,
                sig=sig,
                returns=returns,
                requires=requires,
                ensures=ensures,
                wrap_multi_return_tuple=True,
                state_info=state_info,
            )
            if not ok:
                return BundleResult(
                    success=False,
                    bundle_dir=resolved_out,
                    error=f"Dafny Java verification/translation failed for {dfy_path.name}:\n{err}",
                )

            gen_root = tmp_out.parent / f"{pkg_slug}-java"
            if not dafny_rt_dest.exists():
                shutil.copytree(gen_root / "dafny", dafny_rt_dest)

            pkg_dir = combined_src / "witness" / "bundle" / pkg_slug
            pkg_dir.mkdir(parents=True, exist_ok=True)
            sys_dir = gen_root / "_System"
            if sys_dir.exists():
                for item in sys_dir.iterdir():
                    if item.is_file() and item.suffix == ".java":
                        content = item.read_text()
                        content = re.sub(
                            r"^\s*package\s+_System;",
                            f"package {internal_pkg};",
                            content,
                            flags=re.MULTILINE,
                        )
                        content = content.replace("_System.", f"{internal_pkg}.")
                        (pkg_dir / item.name).write_text(content)

            dt_names = {dt.name for dt in sig.datatypes}
            for dt in sig.datatypes:
                dt_kind = "enum" if dt.is_enum else ("record" if dt.is_single_record else "tagged_sum")
                dt_entries.append(
                    {
                        "name": dt.name,
                        "kind": dt_kind,
                        "java_class": f"{internal_pkg}.{dt.name}",
                        "variants": [
                            {
                                "name": v.name,
                                "factory": f"create_{v.name}",
                                "predicate": f"is_{v.name}",
                                "fields": [
                                    {
                                        "name": fn,
                                        "witness_type": ft,
                                        "java_type": _dafny_type_to_jvm_runtime(ft, internal_pkg, dt_names),
                                        "accessor": f"dtor_{fn}",
                                    }
                                    for fn, ft in v.fields
                                ],
                            }
                            for v in dt.variants
                        ],
                    }
                )

            # Build parameter/result descriptors matching manifest schema v1.
            param_entries = [
                {
                    "name": pname,
                    "witness_type": ptype,
                    "java_type": _dafny_type_to_jvm_runtime(ptype, internal_pkg, dt_names),
                    "range": _infer_declared_range(pname, ptype, requires),
                }
                for pname, ptype in sig.params
            ]

            result_entries: list[dict[str, Any]] = []
            if len(returns) == 1:
                rname, rtype = returns[0]
                tup = _parse_tuple_types(rtype)
                if tup is not None:
                    return_shape = "tuple"
                    java_ret = f"dafny.Tuple{len(tup)}"
                    for idx, el in enumerate(tup):
                        result_entries.append(
                            {
                                "name": f"{rname}.{idx}",
                                "witness_type": el,
                                "java_type": _dafny_type_to_jvm_runtime(el, internal_pkg, dt_names),
                                "range": _infer_declared_range(f"{rname}.{idx}", el, ensures),
                            }
                        )
                else:
                    return_shape = "single"
                    java_ret = _dafny_type_to_jvm_runtime(rtype, internal_pkg, dt_names)
                    result_entries.append(
                        {
                            "name": rname,
                            "witness_type": rtype,
                            "java_type": java_ret,
                            "range": _infer_declared_range(rname, rtype, ensures),
                        }
                    )
            elif len(returns) > 1:
                return_shape = "tuple"
                java_ret = f"dafny.Tuple{len(returns)}"
                for rname, rtype in returns:
                    result_entries.append(
                        {
                            "name": rname,
                            "witness_type": rtype,
                            "java_type": _dafny_type_to_jvm_runtime(rtype, internal_pkg, dt_names),
                            "range": _infer_declared_range(rname, rtype, ensures),
                        }
                    )
            else:
                return_shape = "void"
                java_ret = "void"

            if state_info is not None:
                init_params = [
                    {
                        "name": ipname,
                        "witness_type": iptype,
                        "java_type": _dafny_type_to_jvm_runtime(iptype, internal_pkg, dt_names),
                        "range": _infer_declared_range(ipname, iptype, state_info.init_requires),
                    }
                    for ipname, iptype in state_info.init_sig.params
                ]
                fn_purity = "stateful"
                invocation_obj: dict[str, Any] = {
                    "kind": "state_passing",
                    "class": f"{internal_pkg}.__default",
                    "method": sig.method_name,
                    "state_type": f"{internal_pkg}.{state_info.state_datatype}",
                    "state_parameter": state_info.state_parameter,
                    "state_result": state_info.state_result,
                    "initializer": {
                        "class": f"{internal_pkg}.__default",
                        "method": state_info.init_sig.method_name,
                        "parameters": init_params,
                        "pre_check_method": init_contract_meta.get("pre_check_method") if init_contract_meta else None,
                        "post_check_method": init_contract_meta.get("post_check_method") if init_contract_meta else None,
                    },
                }
            else:
                fn_purity = "pure"
                invocation_obj = {
                    "kind": "static",
                    "class": f"{internal_pkg}.__default",
                    "method": sig.method_name,
                }

            if mutation_check:
                from witness.mutate import run_mutation_analysis

                mut_report = run_mutation_analysis(
                    dfy_path,
                    spec_path=locked_cand if locked_cand.exists() else None,
                    mode="both",
                    method_name=sig.method_name,
                    dafny_bin=binary,
                )
                audit_meta = {**audit_meta, "spec_strength": mut_report.to_dict(include_all_mutants=False)}

            fn_entries.append(
                {
                    "name": sig.method_name,
                    "source_file": dfy_path.name,
                    "verdict": "VERIFIED",
                    "purity": fn_purity,
                    "invocation": invocation_obj,
                    "numeric_semantics": _infer_numeric_semantics(sig, returns),
                    "parameters": param_entries,
                    "results": result_entries,
                    "return_shape": return_shape,
                    "java_return_type": java_ret,
                    "contracts": contract_meta,
                    "spec_lock_status": spec_lock_status,
                    "locked_spec_hash": locked_spec_hash,
                    "spec_hash": spec_hash,
                    "impl_hash": impl_hash,
                    **audit_meta,
                }
            )

        # Compile unmodified translated Java sources deterministically for JDK 17+.
        classes_dir = tmp_path / "classes"
        classes_dir.mkdir()
        java_files = sorted(str(p) for p in combined_src.rglob("*.java"))
        comp = subprocess.run(
            [javac_bin, "--release", str(DEFAULT_JAVA_RELEASE), "-d", str(classes_dir), *java_files],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if comp.returncode != 0:
            return BundleResult(
                success=False,
                bundle_dir=resolved_out,
                error=f"`javac` failed while building code.jar:\n{comp.stdout}\n{comp.stderr}",
            )

        resolved_out.mkdir(parents=True, exist_ok=True)
        code_jar_path = resolved_out / "code.jar"
        _write_deterministic_jar(classes_dir, code_jar_path, witness_ver)

        attestations = scan_jar_bytecode(code_jar_path)
        if not (attestations["no_io"] and attestations["no_clock"] and attestations["no_threads"] and attestations["no_random"]):
            return BundleResult(
                success=False,
                bundle_dir=resolved_out,
                error="Bytecode attestation scan failed:\n" + "\n".join(attestations["violations"]),
            )

        code_jar_sha256 = _sha256_file(code_jar_path)
        bundle_spec_hash = _sha256_bytes("\n".join(sorted(spec_hashes)).encode("utf-8"))
        bundle_impl_hash = _sha256_bytes("\n".join(sorted(impl_hashes)).encode("utf-8"))
        proof_cert_id = _sha256_bytes(
            f"{bundle_spec_hash}:{bundle_impl_hash}:{toolchain_info['toolchain_hash']}:{code_jar_sha256}".encode("utf-8")
        )

        runtime_classes = int(attestations.pop("runtime_classes", 0))
        out_triage_path: Path | None = None
        triage_sha256: str | None = None
        triage_warnings: list[str] = []
        if triage_src is not None:
            triage_errs, triage_warnings = _check_triage_consistency(
                triage_data,
                fn_entries,
                allow_triage_drift=allow_triage_drift,
                strict_triage=strict_triage,
            )
            if triage_errs:
                return BundleResult(
                    success=False,
                    bundle_dir=resolved_out,
                    warnings=key_warnings + triage_warnings,
                    error="Triage drift check failed:\n" + "\n".join(triage_errs),
                )
            out_triage_path = resolved_out / "triage.json"
            shutil.copy2(triage_src, out_triage_path)
            triage_sha256 = _sha256_file(out_triage_path)

        out_clarified_path: Path | None = None
        clarified_req_sha256: str | None = None
        if clarified_src is not None:
            out_clarified_path = resolved_out / CLARIFIED_REQUIREMENT_FILENAME
            shutil.copy2(clarified_src, out_clarified_path)
            clarified_req_sha256 = _sha256_file(out_clarified_path)

        exports = [fn["name"] for fn in fn_entries]
        jvm_lock_status = (
            "locked" if all(fn["spec_lock_status"] == "locked" for fn in fn_entries)
            else ("mixed" if any(fn["spec_lock_status"] == "locked" for fn in fn_entries) else "inline")
        )
        jvm_gates = [
            "anti_cheat_syntax_scan",
            "dafny_audit_fail_closed",
            "contract_checker_equivalence_proof",
            "jvm_bytecode_constant_pool_scan",
        ]
        if any(fn["spec_lock_status"] == "locked" for fn in fn_entries):
            jvm_gates.append("contract_bind_locked_spec")
        manifest_obj = {
            "format_version": BUNDLE_FORMAT_VERSION,
            "bundle_name": bundle_name,
            "bundle_version": bundle_version,
            "witness_version": witness_ver,
            "toolchain": toolchain_info,
            "trusted_computing_base": build_tcb_metadata(
                target_runtime="jvm",
                toolchain_info=toolchain_info,
                dafny_bin=binary,
                gates_enforced=jvm_gates,
                spec_lock_status=jvm_lock_status if jvm_lock_status != "mixed" else None,
            ),
            "code_jar": {
                "filename": "code.jar",
                "sha256": code_jar_sha256,
                "size_bytes": code_jar_path.stat().st_size,
                "dependencies": [],
                "bundled_runtime": {
                    "package": "dafny",
                    "class_count": runtime_classes,
                },
            },
            "exports": exports,
            "spec_hash": bundle_spec_hash,
            "proof_certificate_id": proof_cert_id,
            "triage_file": "triage.json" if out_triage_path is not None else None,
            "clarified_requirement_file": CLARIFIED_REQUIREMENT_FILENAME if out_clarified_path is not None else None,
            "attestations": attestations,
            "datatypes": dt_entries,
            "functions": fn_entries,
        }
        manifest_bytes = (json.dumps(manifest_obj, indent=2) + "\n").encode("utf-8")
        manifest_path = resolved_out / "witness-manifest.json"
        manifest_path.write_bytes(manifest_bytes)
        manifest_sha256 = _sha256_bytes(manifest_bytes)

        sig_path: Path | None = None
        if key_path is not None:
            sig_obj = _sign_bundle(
                key_path,
                code_jar_sha256=code_jar_sha256,
                manifest_sha256=manifest_sha256,
                triage_sha256=triage_sha256,
                clarified_req_sha256=clarified_req_sha256,
                manifest_obj=manifest_obj,
            )
            sig_path = resolved_out / SIGSTORE_BUNDLE_FILENAME
            sig_path.write_text(json.dumps(sig_obj, indent=2) + "\n")

        return BundleResult(
            success=True,
            bundle_dir=resolved_out,
            runtime="jvm",
            code_jar_path=code_jar_path,
            code_artifact_path=code_jar_path,
            manifest_path=manifest_path,
            sig_path=sig_path,
            triage_path=out_triage_path,
            clarified_requirement_path=out_clarified_path,
            code_jar_sha256=code_jar_sha256,
            code_artifact_sha256=code_jar_sha256,
            manifest_sha256=manifest_sha256,
            proof_certificate_id=proof_cert_id,
            functions=exports,
            warnings=key_warnings + triage_warnings,
        )


# ===========================================================================
# Verified .NET Bundle (`code.dll`) — ECMA-335 scanner & builder
# ===========================================================================

_DOTNET_BANNED_IO_EXACT = frozenset({
    "System.IO.File",
    "System.IO.FileStream",
    "System.IO.Directory",
    "System.IO.DirectoryInfo",
    "System.IO.FileInfo",
    "System.IO.Path",
    "System.IO.StreamReader",
    "System.IO.StreamWriter",
    "System.Diagnostics.Process",
    "System.Diagnostics.ProcessStartInfo",
})
_DOTNET_BANNED_IO_PREFIXES = ("System.Net.",)

_DOTNET_BANNED_CLOCK_EXACT = frozenset({
    "System.DateTime",
    "System.DateTimeOffset",
    "System.TimeProvider",
    "System.Diagnostics.Stopwatch",
    "System.Threading.Timer",
})
_DOTNET_BANNED_CLOCK_PREFIXES = ("System.Timers.",)
_DOTNET_BANNED_CLOCK_MEMBERS = {
    ("System.Environment", "GetEnvironmentVariable"),
    ("System.Environment", "GetEnvironmentVariables"),
    ("System.Environment", "TickCount"),
    ("System.Environment", "TickCount64"),
}

_DOTNET_BANNED_THREAD_EXACT = frozenset({
    "System.Threading.Thread",
    "System.Threading.ThreadPool",
    "System.Threading.Tasks.Task",
    "System.Threading.Tasks.Parallel",
})
_DOTNET_BANNED_THREAD_PREFIXES = ("System.Threading.Channels.",)

_DOTNET_BANNED_RANDOM_EXACT = frozenset({
    "System.Random",
    "System.Security.Cryptography.RandomNumberGenerator",
    "System.Guid",
})

_DOTNET_BANNED_ESCAPE_EXACT = frozenset({
    "System.Runtime.InteropServices.DllImportAttribute",
    "System.Runtime.InteropServices.LibraryImportAttribute",
    "System.Runtime.InteropServices.Marshal",
    "System.Reflection.Assembly",
    "System.Activator",
})
_DOTNET_BANNED_ESCAPE_PREFIXES = ("System.Reflection.Emit.",)

_DOTNET_SOURCE_BANNED_RE = re.compile(
    r"\b(?:System\.Console|System\.Environment|System\.IO|System\.Net|System\.Reflection|DllImport|LibraryImport)\b|\bunsafe\b"
)


def _resolve_dotnet_bin() -> str | None:
    cand = shutil.which("dotnet")
    if cand:
        return cand
    for fallback in ("/opt/homebrew/bin/dotnet", "/usr/local/share/dotnet/dotnet", "/usr/bin/dotnet"):
        if Path(fallback).exists():
            return fallback
    return None


def _dafny_type_to_clr_runtime(dafny_type: str | None, internal_ns: str, dt_names: set[str]) -> str:
    if not dafny_type:
        return "System.Void"
    t = dafny_type.strip()
    tup = _parse_tuple_types(t)
    if tup is not None:
        return f"_System._ITuple{len(tup)}"
    if t in ("nat", "int"):
        return "System.Numerics.BigInteger"
    if t == "bool":
        return "System.Boolean"
    if t == "real":
        return "Dafny.BigRational"
    if t == "string":
        return "Dafny.ISequence<Dafny.Rune>"
    if t.startswith("seq<") and t.endswith(">"):
        return "Dafny.ISequence"
    if t in dt_names:
        return f"{internal_ns}.{t}"
    return "System.Object"


def _parse_ecma335_tables(dll_path: Path) -> tuple[list[tuple[str, str]], list[tuple[str, str]], list[tuple[tuple[str, str], str]]]:
    """Pure-Python ECMA-335 PE/CLI metadata reader returning (TypeDefs, TypeRefs, MemberRefs)."""
    data = dll_path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError(f"Invalid PE header in {dll_path}")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError(f"Missing PE signature in {dll_path}")

    coff = e_lfanew + 4
    num_sections = struct.unpack_from("<H", data, coff + 2)[0]
    opt_hdr_size = struct.unpack_from("<H", data, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic == 0x10B:
        dd_off = opt + 96
    elif magic == 0x20B:
        dd_off = opt + 112
    else:
        raise ValueError(f"Unsupported PE optional header magic 0x{magic:x} in {dll_path}")

    cli_rva, cli_size = struct.unpack_from("<II", data, dd_off + 14 * 8)
    if cli_rva == 0 or cli_size == 0:
        raise ValueError(f"Assembly {dll_path} has no CLI metadata directory")

    sec_off = opt + opt_hdr_size
    sections: list[tuple[int, int, int]] = []
    for i in range(num_sections):
        entry = sec_off + i * 40
        vsize, vaddr, raw_sz, raw_ptr = struct.unpack_from("<IIII", data, entry + 8)
        sections.append((vaddr, max(vsize, raw_sz), raw_ptr))

    def rva_to_off(rva: int) -> int:
        for vaddr, span, raw_ptr in sections:
            if vaddr <= rva < vaddr + span:
                return raw_ptr + (rva - vaddr)
        raise ValueError(f"RVA 0x{rva:x} outside PE sections in {dll_path}")

    cli_off = rva_to_off(cli_rva)
    meta_rva, _meta_size = struct.unpack_from("<II", data, cli_off + 8)
    meta_off = rva_to_off(meta_rva)
    if data[meta_off : meta_off + 4] != b"BSJB":
        raise ValueError(f"Missing BSJB CLI metadata root in {dll_path}")

    ver_len = struct.unpack_from("<I", data, meta_off + 12)[0]
    flags_off = meta_off + 16 + ver_len
    num_streams = struct.unpack_from("<H", data, flags_off + 2)[0]
    pos = flags_off + 4
    streams: dict[str, bytes] = {}
    for _ in range(num_streams):
        s_off, s_size = struct.unpack_from("<II", data, pos)
        pos += 8
        nul = data.index(b"\x00", pos)
        sname = data[pos:nul].decode("ascii", errors="replace")
        pos = ((nul + 1) + 3) & ~3
        streams[sname] = data[meta_off + s_off : meta_off + s_off + s_size]

    tilde = streams.get("#~") or streams.get("#-")
    strings_heap = streams.get("#Strings", b"")
    if not tilde:
        raise ValueError(f"Missing #~ metadata stream in {dll_path}")

    def read_str(idx: int) -> str:
        if idx <= 0 or idx >= len(strings_heap):
            return ""
        end = strings_heap.find(b"\x00", idx)
        if end == -1:
            end = len(strings_heap)
        return strings_heap[idx:end].decode("utf-8", errors="replace")

    heap_sizes = tilde[6]
    valid_mask = struct.unpack_from("<Q", tilde, 8)[0]
    str_sz = 4 if (heap_sizes & 0x01) else 2
    guid_sz = 4 if (heap_sizes & 0x02) else 2
    blob_sz = 4 if (heap_sizes & 0x04) else 2

    t_pos = 24
    rows: dict[int, int] = {}
    for tbl in range(64):
        if (valid_mask >> tbl) & 1:
            rows[tbl] = struct.unpack_from("<I", tilde, t_pos)[0]
            t_pos += 4

    def tbl_sz(tbl: int) -> int:
        return 4 if rows.get(tbl, 0) >= 65536 else 2

    def coded_sz(tables: tuple[int, ...], tag_bits: int) -> int:
        limit = 1 << (16 - tag_bits)
        return 4 if max((rows.get(t, 0) for t in tables), default=0) >= limit else 2

    res_scope_sz = coded_sz((0x00, 0x1A, 0x23, 0x01), 2)
    td_or_ref_sz = coded_sz((0x02, 0x01, 0x1B), 2)
    mr_parent_sz = coded_sz((0x02, 0x01, 0x1A, 0x06, 0x1B), 3)

    strides = {
        0x00: 2 + str_sz + 3 * guid_sz,
        0x01: res_scope_sz + 2 * str_sz,
        0x02: 4 + 2 * str_sz + td_or_ref_sz + tbl_sz(0x04) + tbl_sz(0x06),
        0x03: tbl_sz(0x04),
        0x04: 2 + str_sz + blob_sz,
        0x05: tbl_sz(0x06),
        0x06: 4 + 2 + 2 + str_sz + blob_sz + tbl_sz(0x08),
        0x07: tbl_sz(0x08),
        0x08: 2 + 2 + str_sz,
        0x09: tbl_sz(0x02) + td_or_ref_sz,
        0x0A: mr_parent_sz + str_sz + blob_sz,
    }

    def read_idx(buf_off: int, sz: int) -> int:
        return struct.unpack_from("<I" if sz == 4 else "<H", tilde, buf_off)[0]

    table_offsets: dict[int, int] = {}
    cur = t_pos
    for tbl in range(0x0B):
        count = rows.get(tbl, 0)
        table_offsets[tbl] = cur
        cur += count * strides[tbl]

    type_refs: list[tuple[str, str]] = []
    tr_off = table_offsets.get(0x01, 0)
    tr_stride = strides[0x01]
    for i in range(rows.get(0x01, 0)):
        row_off = tr_off + i * tr_stride
        name = read_str(read_idx(row_off + res_scope_sz, str_sz))
        ns = read_str(read_idx(row_off + res_scope_sz + str_sz, str_sz))
        type_refs.append((ns, name))

    type_defs: list[tuple[str, str]] = []
    td_off = table_offsets.get(0x02, 0)
    td_stride = strides[0x02]
    for i in range(rows.get(0x02, 0)):
        row_off = td_off + i * td_stride
        name = read_str(read_idx(row_off + 4, str_sz))
        ns = read_str(read_idx(row_off + 4 + str_sz, str_sz))
        type_defs.append((ns, name))

    member_refs: list[tuple[tuple[str, str], str]] = []
    mr_off = table_offsets.get(0x0A, 0)
    mr_stride = strides[0x0A]
    for i in range(rows.get(0x0A, 0)):
        row_off = mr_off + i * mr_stride
        coded = read_idx(row_off, mr_parent_sz)
        tag = coded & 0x07
        row1 = coded >> 3
        m_name = read_str(read_idx(row_off + mr_parent_sz, str_sz))
        if tag == 1 and 1 <= row1 <= len(type_refs):
            member_refs.append((type_refs[row1 - 1], m_name))
        elif tag == 0 and 1 <= row1 <= len(type_defs):
            member_refs.append((type_defs[row1 - 1], m_name))

    return type_defs, type_refs, member_refs


def scan_dotnet_assembly(
    dll_path: Path,
    *,
    proven_source_checks: list[tuple[str, str]] | None = None,
) -> dict[str, Any]:
    """Scan every ECMA-335 TypeRef/MemberRef in `code.dll` for I/O, clock, thread, random, and escape refs."""
    no_io = True
    no_clock = True
    no_threads = True
    no_random = True
    violations: list[str] = []

    type_defs, type_refs, member_refs = _parse_ecma335_tables(dll_path)
    runtime_types = 0
    for ns, _tname in type_defs:
        if ns == "" or ns in ("Dafny", "_System", "DafnyAssembly"):
            runtime_types += 1

    for ns, tname in type_refs:
        fq = f"{ns}.{tname}" if ns else tname
        if fq in _DOTNET_BANNED_IO_EXACT or fq.startswith(_DOTNET_BANNED_IO_PREFIXES):
            no_io = False
            violations.append(f"code.dll: forbidden I/O type ref {fq}")
        if fq in _DOTNET_BANNED_CLOCK_EXACT or fq.startswith(_DOTNET_BANNED_CLOCK_PREFIXES):
            no_clock = False
            violations.append(f"code.dll: forbidden clock type ref {fq}")
        if fq in _DOTNET_BANNED_THREAD_EXACT or fq.startswith(_DOTNET_BANNED_THREAD_PREFIXES):
            no_threads = False
            violations.append(f"code.dll: forbidden concurrency type ref {fq}")
        if fq in _DOTNET_BANNED_RANDOM_EXACT:
            no_random = False
            violations.append(f"code.dll: forbidden randomness type ref {fq}")
        if fq in _DOTNET_BANNED_ESCAPE_EXACT or fq.startswith(_DOTNET_BANNED_ESCAPE_PREFIXES):
            no_io = False
            violations.append(f"code.dll: forbidden reflection/FFI type ref {fq}")

    for (ns, tname), mname in member_refs:
        fq = f"{ns}.{tname}" if ns else tname
        if (fq, mname) in _DOTNET_BANNED_CLOCK_MEMBERS:
            no_clock = False
            violations.append(f"code.dll: forbidden environment/clock member ref {fq}.{mname}")

    for unit_name, cs_src in proven_source_checks or ():
        for m in _DOTNET_SOURCE_BANNED_RE.finditer(cs_src):
            tok = m.group(0)
            if "Environment" in tok:
                no_clock = False
            else:
                no_io = False
            violations.append(f"{unit_name}: forbidden reference {tok!r} in proven module")

    return {
        "no_io": no_io,
        "no_clock": no_clock,
        "no_threads": no_threads,
        "no_random": no_random,
        "verified_by": "ecma335_cli_metadata_scan+dafny_anti_cheat",
        "scanned_types": len(type_defs),
        "runtime_types": runtime_types,
        "violations": sorted(set(violations)),
    }


def _translate_cs_with_contract_checkers(
    dfy_path: Path,
    *,
    binary: Path | str,
    tmp_out: Path,
    sig: ExportedSignature,
    returns: list[tuple[str, str]],
    requires: list[str],
    ensures: list[str],
) -> tuple[bool, dict[str, Any], str]:
    ok, meta, _, err = _translate_unit_with_checkers(
        dfy_path,
        target_backend="cs",
        binary=binary,
        tmp_out=tmp_out,
        sig=sig,
        returns=returns,
        requires=requires,
        ensures=ensures,
        wrap_multi_return_tuple=False,
    )
    return ok, meta, err


def _split_dafny_cs_unit(raw_cs: str, internal_ns: str) -> tuple[str, str]:
    """Split Dafny `--include-runtime` C# output into `(runtime_prefix, relocated_module)`."""
    clean_cs = re.sub(r"^\s*\[assembly:\s*DafnyAssembly\.DafnySourceAttribute\([^\n]+\)\]\s*\n?", "", raw_cs, flags=re.MULTILINE)
    clean_cs = re.sub(r"^\s*//\s*Command-line arguments:[^\n]*\n?", "", clean_cs, flags=re.MULTILINE)
    mod_match = re.search(r"^\s*namespace\s+_module\b", clean_cs, flags=re.MULTILINE)
    if not mod_match:
        raise ValueError("Generated C# source does not contain `namespace _module`")

    runtime_prefix = clean_cs[: mod_match.start()]
    using_lines = [line for line in runtime_prefix.splitlines() if re.match(r"^\s*using\s+[^;]+;\s*$", line)]
    module_tail = clean_cs[mod_match.start() :]
    module_tail = re.sub(r"^(\s*namespace\s+)_module\b", rf"\1{internal_ns}", module_tail, count=1, flags=re.MULTILINE)
    module_tail = module_tail.replace("_module.", f"{internal_ns}.")
    module_cs = "\n".join(using_lines) + "\n\n" + module_tail
    return runtime_prefix, module_cs


def build_dotnet_bundle(
    dfy_paths: list[str | Path],
    *,
    out_dir: str | Path,
    bundle_name: str = "witness-bundle",
    bundle_version: str = "0.1.0",
    signing_key: str | Path | None = None,
    allow_unsigned: bool = False,
    triage_path: str | Path | None = None,
    clarified_requirement_path: str | Path | None = None,
    require_locked_specs: bool = False,
    mutation_check: bool = False,
    allow_triage_drift: bool = False,
    strict_triage: bool = False,
    dafny_bin: str | Path | None = None,
    toolchain_lock: Path = DEFAULT_TOOLCHAIN_LOCK,
) -> BundleResult:
    """Verify, translate, compile, ECMA-335 scan, and package Dafny files into a Witness .NET Bundle."""
    resolved_out = Path(out_dir)
    if not dfy_paths:
        return BundleResult(success=False, runtime="dotnet", bundle_dir=resolved_out, error="At least one .dfy file is required.")

    paths = [Path(p) for p in dfy_paths]
    for p in paths:
        if not p.exists():
            return BundleResult(success=False, runtime="dotnet", bundle_dir=resolved_out, error=f"Dafny file not found: {p}")

    key_warnings: list[str] = []
    if not allow_unsigned:
        if signing_key is None:
            return BundleResult(
                success=False,
                runtime="dotnet",
                bundle_dir=resolved_out,
                error="Signing key required (--signing-key <pem>) unless --allow-unsigned is explicitly set.",
            )
        key_path = Path(signing_key)
        if not key_path.exists():
            return BundleResult(success=False, runtime="dotnet", bundle_dir=resolved_out, error=f"Signing key not found: {key_path}")
        key_err, key_warnings = _check_signing_key_hygiene(key_path, resolved_out)
        if key_err:
            return BundleResult(success=False, runtime="dotnet", bundle_dir=resolved_out, error=key_err)
    else:
        key_path = Path(signing_key) if signing_key is not None else None
        if key_path is not None and key_path.exists():
            key_err, key_warnings = _check_signing_key_hygiene(key_path, resolved_out)
            if key_err:
                return BundleResult(success=False, runtime="dotnet", bundle_dir=resolved_out, error=key_err)

    triage_src: Path | None = None
    triage_data: Any = None
    if triage_path is not None:
        triage_src = Path(triage_path)
        if not triage_src.exists():
            return BundleResult(success=False, runtime="dotnet", bundle_dir=resolved_out, error=f"Triage file not found: {triage_src}")
        try:
            triage_data = json.loads(triage_src.read_text())
        except json.JSONDecodeError as exc:
            return BundleResult(success=False, runtime="dotnet", bundle_dir=resolved_out, error=f"Invalid triage JSON {triage_src}: {exc}")

    clarified_src: Path | None = None
    if clarified_requirement_path is not None:
        clarified_src = Path(clarified_requirement_path)
        if not clarified_src.exists():
            return BundleResult(
                success=False,
                runtime="dotnet",
                bundle_dir=resolved_out,
                error=f"Clarified requirement file not found: {clarified_src}",
            )
        try:
            clarified_data = json.loads(clarified_src.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            return BundleResult(
                success=False,
                runtime="dotnet",
                bundle_dir=resolved_out,
                error=f"Invalid clarified requirement JSON {clarified_src}: {exc}",
            )
        clar_errs = validate_clarified_requirement(clarified_data)
        if clar_errs:
            return BundleResult(
                success=False,
                runtime="dotnet",
                bundle_dir=resolved_out,
                error="Invalid clarified requirement artifact:\n" + "\n".join(clar_errs),
            )

    dotnet_bin = _resolve_dotnet_bin()
    if dotnet_bin is None:
        return BundleResult(
            success=False,
            runtime="dotnet",
            bundle_dir=resolved_out,
            error="`dotnet` SDK not found on PATH; .NET 8+ SDK is required to compile `code.dll`.",
        )

    binary = resolve_dafny_bin(dafny_bin)
    toolchain_base = _load_toolchain_info(toolchain_lock)
    toolchain_info = {
        "dafny": toolchain_base["dafny"],
        "z3": toolchain_base["z3"],
        "toolchain_hash": toolchain_base["toolchain_hash"],
        "dotnet_tfm": DEFAULT_DOTNET_TFM,
    }
    witness_ver = _witness_version()

    with tempfile.TemporaryDirectory(prefix="witness_dotnet_bundle_") as tmp:
        tmp_path = Path(tmp)
        proj_dir = tmp_path / "proj"
        proj_dir.mkdir()
        runtime_written = False

        fn_entries: list[dict[str, Any]] = []
        dt_entries: list[dict[str, Any]] = []
        seen_packages: set[str] = set()
        impl_hashes: list[str] = []
        spec_hashes: list[str] = []
        proven_cs_sources: list[tuple[str, str]] = []

        for dfy_path in paths:
            raw_source = dfy_path.read_text()
            ac = check_anti_cheat(raw_source)
            if not ac.passed:
                return BundleResult(
                    success=False,
                    runtime="dotnet",
                    bundle_dir=resolved_out,
                    error="Anti-cheat gate refused bundle:\n" + "\n".join(ac.format_errors()),
                )
            aud = run_dafny_audit(dfy_path, dafny_bin=binary)
            if not aud.passed:
                return BundleResult(
                    success=False,
                    runtime="dotnet",
                    bundle_dir=resolved_out,
                    error="Dafny audit gate refused bundle:\n" + "\n".join(aud.format_errors()),
                )

            sig = parse_primary_signature(raw_source)
            pkg_slug = sig.python_name
            if pkg_slug in seen_packages:
                return BundleResult(
                    success=False,
                    runtime="dotnet",
                    bundle_dir=resolved_out,
                    error=f"Duplicate exported method package {pkg_slug!r} in bundle inputs.",
                )
            seen_packages.add(pkg_slug)

            pascal_slug = "".join(p[:1].upper() + p[1:] for p in pkg_slug.split("_") if p) or sig.method_name
            internal_ns = f"Witness.Bundle.{pascal_slug}"
            returns, requires, ensures = _parse_method_details(raw_source, sig.method_name)

            spec_hash = _sha256_bytes(
                json.dumps(
                    {
                        "method": sig.method_name,
                        "params": sig.params,
                        "returns": returns,
                        "requires": requires,
                        "ensures": ensures,
                        "datatypes": [dt.name for dt in sig.datatypes],
                    },
                    sort_keys=True,
                ).encode("utf-8")
            )
            locked_cand = dfy_path.parent.parent / "specs" / f"{sig.method_name}.locked.json"
            if locked_cand.exists():
                bind = check_contract_binding(raw_source, load_locked_spec(locked_cand))
                if not bind.matched:
                    return BundleResult(
                        success=False,
                        runtime="dotnet",
                        bundle_dir=resolved_out,
                        error=f"SPEC_DRIFT against locked spec {locked_cand.name}:\n" + "\n".join(bind.violations),
                    )
                locked_spec_hash: str | None = _sha256_file(locked_cand)
                spec_hash = locked_spec_hash
                spec_lock_status = "locked"
                audit_meta = _extract_locked_spec_audit_meta(locked_cand)
            else:
                if require_locked_specs:
                    return BundleResult(
                        success=False,
                        runtime="dotnet",
                        bundle_dir=resolved_out,
                        error=f"Locked spec required (--require-locked-specs) for {sig.method_name}, missing: {locked_cand}",
                    )
                locked_spec_hash = None
                spec_lock_status = "inline"
                audit_meta = {}

            impl_hash = _sha256_file(dfy_path)
            spec_hashes.append(f"{sig.method_name}:{spec_hash}")
            impl_hashes.append(f"{sig.method_name}:{impl_hash}")

            state_info = _detect_state_passing_info(raw_source, sig, returns)
            tmp_out = tmp_path / f"tr_{pkg_slug}" / pkg_slug
            tmp_out.parent.mkdir(parents=True, exist_ok=True)
            ok, contract_meta, init_contract_meta, err = _translate_unit_with_checkers(
                dfy_path,
                target_backend="cs",
                binary=binary,
                tmp_out=tmp_out,
                sig=sig,
                returns=returns,
                requires=requires,
                ensures=ensures,
                wrap_multi_return_tuple=False,
                state_info=state_info,
            )
            if not ok:
                return BundleResult(
                    success=False,
                    runtime="dotnet",
                    bundle_dir=resolved_out,
                    error=f"Dafny C# verification/translation failed for {dfy_path.name}:\n{err}",
                )

            raw_cs = (tmp_out.parent / f"{pkg_slug}.cs").read_text()
            runtime_prefix, module_cs = _split_dafny_cs_unit(raw_cs, internal_ns)
            if not runtime_written:
                (proj_dir / "DafnyRuntime.cs").write_text(runtime_prefix)
                runtime_written = True
            (proj_dir / f"{pascal_slug}.cs").write_text(module_cs)
            proven_cs_sources.append((pascal_slug, module_cs))

            dt_names = {dt.name for dt in sig.datatypes}
            for dt in sig.datatypes:
                dt_kind = "enum" if dt.is_enum else ("record" if dt.is_single_record else "tagged_sum")
                dt_entries.append(
                    {
                        "name": dt.name,
                        "kind": dt_kind,
                        "clr_type": f"{internal_ns}.{dt.name}",
                        "variants": [
                            {
                                "name": v.name,
                                "factory": f"create_{v.name}",
                                "predicate": f"is_{v.name}",
                                "fields": [
                                    {
                                        "name": fn,
                                        "witness_type": ft,
                                        "clr_type": _dafny_type_to_clr_runtime(ft, internal_ns, dt_names),
                                        "accessor": f"dtor_{fn}",
                                    }
                                    for fn, ft in v.fields
                                ],
                            }
                            for v in dt.variants
                        ],
                    }
                )

            param_entries = [
                {
                    "name": pname,
                    "witness_type": ptype,
                    "clr_type": _dafny_type_to_clr_runtime(ptype, internal_ns, dt_names),
                    "range": _infer_declared_range(pname, ptype, requires),
                }
                for pname, ptype in sig.params
            ]

            result_entries: list[dict[str, Any]] = []
            if len(returns) == 1:
                rname, rtype = returns[0]
                tup = _parse_tuple_types(rtype)
                if tup is not None:
                    return_shape = "tuple"
                    clr_ret = f"_System._ITuple{len(tup)}"
                    for idx, el in enumerate(tup):
                        result_entries.append(
                            {
                                "name": f"{rname}.{idx}",
                                "witness_type": el,
                                "clr_type": _dafny_type_to_clr_runtime(el, internal_ns, dt_names),
                                "range": _infer_declared_range(f"{rname}.{idx}", el, ensures),
                            }
                        )
                else:
                    return_shape = "single"
                    clr_ret = _dafny_type_to_clr_runtime(rtype, internal_ns, dt_names)
                    result_entries.append(
                        {
                            "name": rname,
                            "witness_type": rtype,
                            "clr_type": clr_ret,
                            "range": _infer_declared_range(rname, rtype, ensures),
                        }
                    )
            elif len(returns) > 1:
                return_shape = "out_params"
                clr_ret = "System.Void"
                for rname, rtype in returns:
                    result_entries.append(
                        {
                            "name": rname,
                            "witness_type": rtype,
                            "clr_type": _dafny_type_to_clr_runtime(rtype, internal_ns, dt_names),
                            "range": _infer_declared_range(rname, rtype, ensures),
                        }
                    )
            else:
                return_shape = "void"
                clr_ret = "System.Void"

            if state_info is not None:
                init_params = [
                    {
                        "name": ipname,
                        "witness_type": iptype,
                        "clr_type": _dafny_type_to_clr_runtime(iptype, internal_ns, dt_names),
                        "range": _infer_declared_range(ipname, iptype, state_info.init_requires),
                    }
                    for ipname, iptype in state_info.init_sig.params
                ]
                fn_purity = "stateful"
                invocation_obj: dict[str, Any] = {
                    "kind": "state_passing",
                    "type": f"{internal_ns}.__default",
                    "method": sig.method_name,
                    "state_type": f"{internal_ns}.{state_info.state_datatype}",
                    "state_parameter": state_info.state_parameter,
                    "state_result": state_info.state_result,
                    "initializer": {
                        "type": f"{internal_ns}.__default",
                        "method": state_info.init_sig.method_name,
                        "parameters": init_params,
                        "pre_check_method": init_contract_meta.get("pre_check_method") if init_contract_meta else None,
                        "post_check_method": init_contract_meta.get("post_check_method") if init_contract_meta else None,
                    },
                }
            else:
                fn_purity = "pure"
                invocation_obj = {
                    "kind": "static",
                    "type": f"{internal_ns}.__default",
                    "method": sig.method_name,
                }

            if mutation_check:
                from witness.mutate import run_mutation_analysis

                mut_report = run_mutation_analysis(
                    dfy_path,
                    spec_path=locked_cand if locked_cand.exists() else None,
                    mode="both",
                    method_name=sig.method_name,
                    dafny_bin=binary,
                )
                audit_meta = {**audit_meta, "spec_strength": mut_report.to_dict(include_all_mutants=False)}

            fn_entries.append(
                {
                    "name": sig.method_name,
                    "source_file": dfy_path.name,
                    "verdict": "VERIFIED",
                    "purity": fn_purity,
                    "invocation": invocation_obj,
                    "numeric_semantics": _infer_numeric_semantics(sig, returns),
                    "parameters": param_entries,
                    "results": result_entries,
                    "return_shape": return_shape,
                    "clr_return_type": clr_ret,
                    "contracts": contract_meta,
                    "spec_lock_status": spec_lock_status,
                    "locked_spec_hash": locked_spec_hash,
                    "spec_hash": spec_hash,
                    "impl_hash": impl_hash,
                    **audit_meta,
                }
            )

        csproj_path = proj_dir / "code.csproj"
        csproj_path.write_text(
            f"""<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>{DEFAULT_DOTNET_TFM}</TargetFramework>
    <OutputType>Library</OutputType>
    <AssemblyName>code</AssemblyName>
    <Deterministic>true</Deterministic>
    <ContinuousIntegrationBuild>true</ContinuousIntegrationBuild>
    <DebugType>none</DebugType>
    <ProduceReferenceAssembly>false</ProduceReferenceAssembly>
    <PathMap>$(MSBuildProjectDirectory)=/witness-bundle</PathMap>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>disable</Nullable>
    <NoWarn>CS0162;CS0164;CS0168;CS0219;CS0414;CS0649;CS8600;CS8602;CS8603;CS8604;CS8618;CS8625;CS8767;CS8981</NoWarn>
  </PropertyGroup>
</Project>
"""
        )
        build_out_dir = tmp_path / "build_out"
        comp = subprocess.run(
            [dotnet_bin, "build", str(csproj_path), "-c", "Release", "-o", str(build_out_dir)],
            capture_output=True,
            text=True,
            timeout=120,
        )
        compiled_dll = build_out_dir / "code.dll"
        if comp.returncode != 0 or not compiled_dll.exists():
            return BundleResult(
                success=False,
                runtime="dotnet",
                bundle_dir=resolved_out,
                error=f"`dotnet build` failed while building code.dll:\n{comp.stdout}\n{comp.stderr}",
            )

        attestations = scan_dotnet_assembly(compiled_dll, proven_source_checks=proven_cs_sources)
        if not (attestations["no_io"] and attestations["no_clock"] and attestations["no_threads"] and attestations["no_random"]):
            return BundleResult(
                success=False,
                runtime="dotnet",
                bundle_dir=resolved_out,
                error="ECMA-335 assembly attestation scan failed:\n" + "\n".join(attestations["violations"]),
            )

        resolved_out.mkdir(parents=True, exist_ok=True)
        code_dll_path = resolved_out / "code.dll"
        shutil.copy2(compiled_dll, code_dll_path)

        code_dll_sha256 = _sha256_file(code_dll_path)
        bundle_spec_hash = _sha256_bytes("\n".join(sorted(spec_hashes)).encode("utf-8"))
        bundle_impl_hash = _sha256_bytes("\n".join(sorted(impl_hashes)).encode("utf-8"))
        proof_cert_id = _sha256_bytes(
            f"{bundle_spec_hash}:{bundle_impl_hash}:{toolchain_info['toolchain_hash']}:{code_dll_sha256}".encode("utf-8")
        )

        runtime_types = int(attestations.pop("runtime_types", 0))
        out_triage_path: Path | None = None
        triage_sha256: str | None = None
        triage_warnings: list[str] = []
        if triage_src is not None:
            triage_errs, triage_warnings = _check_triage_consistency(
                triage_data,
                fn_entries,
                allow_triage_drift=allow_triage_drift,
                strict_triage=strict_triage,
            )
            if triage_errs:
                return BundleResult(
                    success=False,
                    runtime="dotnet",
                    bundle_dir=resolved_out,
                    warnings=key_warnings + triage_warnings,
                    error="Triage drift check failed:\n" + "\n".join(triage_errs),
                )
            out_triage_path = resolved_out / "triage.json"
            shutil.copy2(triage_src, out_triage_path)
            triage_sha256 = _sha256_file(out_triage_path)

        out_clarified_path: Path | None = None
        clarified_req_sha256: str | None = None
        if clarified_src is not None:
            out_clarified_path = resolved_out / CLARIFIED_REQUIREMENT_FILENAME
            shutil.copy2(clarified_src, out_clarified_path)
            clarified_req_sha256 = _sha256_file(out_clarified_path)

        exports = [fn["name"] for fn in fn_entries]
        dotnet_lock_status = (
            "locked" if all(fn["spec_lock_status"] == "locked" for fn in fn_entries)
            else ("mixed" if any(fn["spec_lock_status"] == "locked" for fn in fn_entries) else "inline")
        )
        dotnet_gates = [
            "anti_cheat_syntax_scan",
            "dafny_audit_fail_closed",
            "contract_checker_equivalence_proof",
            "ecma335_cli_metadata_scan",
        ]
        if any(fn["spec_lock_status"] == "locked" for fn in fn_entries):
            dotnet_gates.append("contract_bind_locked_spec")
        manifest_obj = {
            "format_version": BUNDLE_FORMAT_VERSION,
            "runtime": "dotnet",
            "bundle_name": bundle_name,
            "bundle_version": bundle_version,
            "witness_version": witness_ver,
            "toolchain": toolchain_info,
            "trusted_computing_base": build_tcb_metadata(
                target_runtime="dotnet",
                toolchain_info=toolchain_info,
                dafny_bin=binary,
                gates_enforced=dotnet_gates,
                spec_lock_status=dotnet_lock_status if dotnet_lock_status != "mixed" else None,
            ),
            "code_dll": {
                "filename": "code.dll",
                "sha256": code_dll_sha256,
                "size_bytes": code_dll_path.stat().st_size,
                "dependencies": [],
                "bundled_runtime": {
                    "namespaces": ["Dafny", "_System"],
                    "type_count": runtime_types,
                },
            },
            "exports": exports,
            "spec_hash": bundle_spec_hash,
            "proof_certificate_id": proof_cert_id,
            "triage_file": "triage.json" if out_triage_path is not None else None,
            "clarified_requirement_file": CLARIFIED_REQUIREMENT_FILENAME if out_clarified_path is not None else None,
            "attestations": attestations,
            "datatypes": dt_entries,
            "functions": fn_entries,
        }
        manifest_bytes = (json.dumps(manifest_obj, indent=2) + "\n").encode("utf-8")
        manifest_path = resolved_out / "witness-manifest.json"
        manifest_path.write_bytes(manifest_bytes)
        manifest_sha256 = _sha256_bytes(manifest_bytes)

        sig_path: Path | None = None
        if key_path is not None:
            sig_obj = _sign_bundle(
                key_path,
                code_jar_sha256=code_dll_sha256,
                manifest_sha256=manifest_sha256,
                triage_sha256=triage_sha256,
                clarified_req_sha256=clarified_req_sha256,
                manifest_obj=manifest_obj,
                code_filename="code.dll",
            )
            sig_path = resolved_out / SIGSTORE_BUNDLE_FILENAME
            sig_path.write_text(json.dumps(sig_obj, indent=2) + "\n")

        return BundleResult(
            success=True,
            bundle_dir=resolved_out,
            runtime="dotnet",
            code_jar_path=None,
            code_artifact_path=code_dll_path,
            manifest_path=manifest_path,
            sig_path=sig_path,
            triage_path=out_triage_path,
            clarified_requirement_path=out_clarified_path,
            code_jar_sha256="",
            code_artifact_sha256=code_dll_sha256,
            manifest_sha256=manifest_sha256,
            proof_certificate_id=proof_cert_id,
            functions=exports,
            warnings=key_warnings + triage_warnings,
        )


def verify_bundle(
    bundle_dir: str | Path,
    *,
    public_key: str | Path | None = None,
    allow_unsigned: bool = False,
    allow_triage_drift: bool = False,
    strict_triage: bool = False,
) -> BundleVerifyResult:
    """Verify a Witness JVM or .NET bundle's manifest, hashes, purity scan, and Sigstore signature."""
    root = Path(bundle_dir)
    errors: list[str] = []
    warnings: list[str] = []

    manifest_path = root / "witness-manifest.json"
    sig_path = root / SIGSTORE_BUNDLE_FILENAME
    if not manifest_path.exists():
        return BundleVerifyResult(valid=False, errors=[f"Missing required manifest: {manifest_path}"])

    manifest_bytes = manifest_path.read_bytes()
    manifest_sha256 = _sha256_bytes(manifest_bytes)
    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except json.JSONDecodeError as exc:
        return BundleVerifyResult(valid=False, errors=[f"Invalid witness-manifest.json: {exc}"])

    if str(manifest.get("format_version")) != BUNDLE_FORMAT_VERSION:
        errors.append(
            f"Unsupported bundle format_version {manifest.get('format_version')!r} (expected {BUNDLE_FORMAT_VERSION!r})"
        )

    is_dotnet = manifest.get("runtime") == "dotnet" or "code_dll" in manifest
    code_filename = "code.dll" if is_dotnet else "code.jar"
    code_key = "code_dll" if is_dotnet else "code_jar"
    code_path = root / code_filename
    if not code_path.exists():
        return BundleVerifyResult(valid=False, errors=[*errors, f"Missing required artifact: {code_path}"])

    actual_code_sha = _sha256_file(code_path)
    expected_code_sha = manifest.get(code_key, {}).get("sha256")
    if actual_code_sha != expected_code_sha:
        errors.append(f"{code_filename} SHA-256 mismatch: manifest={expected_code_sha}, actual={actual_code_sha}")

    if is_dotnet:
        attestations = scan_dotnet_assembly(code_path)
        attestations.pop("runtime_types", None)
    else:
        attestations = scan_jar_bytecode(code_path)
        attestations.pop("runtime_classes", None)
    if attestations["violations"]:
        errors.extend(attestations["violations"])

    if not is_dotnet:
        errors.extend(_verify_jar_contract_methods(code_path, manifest))

    triage_rel = manifest.get("triage_file")
    if triage_rel:
        triage_path = root / str(triage_rel)
        if not triage_path.exists():
            errors.append(f"Missing triage file declared in manifest: {triage_path}")
        else:
            try:
                triage_obj = json.loads(triage_path.read_text())
            except json.JSONDecodeError as exc:
                errors.append(f"Invalid {triage_rel} JSON: {exc}")
            else:
                t_errs, t_warns = _check_triage_consistency(
                    triage_obj,
                    manifest.get("functions", []),
                    allow_triage_drift=allow_triage_drift,
                    strict_triage=strict_triage,
                )
                errors.extend(t_errs)
                warnings.extend(t_warns)

    clarified_rel = manifest.get("clarified_requirement_file")
    if clarified_rel:
        clarified_path = root / str(clarified_rel)
        if not clarified_path.exists():
            errors.append(f"Missing clarified requirement file declared in manifest: {clarified_path}")
        else:
            try:
                clar_obj = json.loads(clarified_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                errors.append(f"Invalid {clarified_rel} JSON: {exc}")
            else:
                errors.extend(validate_clarified_requirement(clar_obj))

    if not sig_path.exists():
        if not allow_unsigned:
            errors.append(f"Missing required Sigstore bundle: {sig_path} (pass allow_unsigned=True for unsigned dev bundles)")
        else:
            warnings.append(f"Bundle is unsigned ({SIGSTORE_BUNDLE_FILENAME} not present).")
    else:
        try:
            sig_obj = json.loads(sig_path.read_text())
        except json.JSONDecodeError as exc:
            errors.append(f"Invalid {SIGSTORE_BUNDLE_FILENAME} JSON: {exc}")
            sig_obj = None

        if isinstance(sig_obj, dict):
            if sig_obj.get("mediaType") != SIGSTORE_BUNDLE_MEDIA_TYPE:
                errors.append(
                    f"Unsupported Sigstore mediaType {sig_obj.get('mediaType')!r} (expected {SIGSTORE_BUNDLE_MEDIA_TYPE!r})"
                )
            dsse = sig_obj.get("dsseEnvelope")
            if not isinstance(dsse, dict):
                errors.append("Missing dsseEnvelope in Sigstore bundle")
            else:
                if dsse.get("payloadType") != DSSE_PAYLOAD_TYPE:
                    errors.append(f"Unexpected DSSE payloadType {dsse.get('payloadType')!r}")
                sigs = dsse.get("signatures") or []
                if not sigs or not sigs[0].get("sig"):
                    errors.append("Missing DSSE signature in Sigstore bundle")
                if not errors:
                    try:
                        statement_bytes = base64.b64decode(dsse["payload"])
                        statement = json.loads(statement_bytes.decode("utf-8"))
                    except Exception as exc:
                        errors.append(f"Invalid in-toto DSSE payload: {exc}")
                        statement = None

                    if isinstance(statement, dict):
                        if statement.get("_type") != IN_TOTO_STATEMENT_TYPE or statement.get("predicateType") != WITNESS_PREDICATE_TYPE:
                            errors.append("Unexpected in-toto Statement type or predicateType")

                        subj_digests = {
                            s.get("name"): s.get("digest", {}).get("sha256")
                            for s in statement.get("subject", [])
                            if isinstance(s, dict)
                        }
                        if subj_digests.get(code_filename) != actual_code_sha:
                            errors.append(f"in-toto subject digest mismatch for {code_filename}")
                        if subj_digests.get("witness-manifest.json") != manifest_sha256:
                            errors.append("in-toto subject digest mismatch for witness-manifest.json")
                        triage_rel = manifest.get("triage_file")
                        if triage_rel:
                            triage_p = root / str(triage_rel)
                            if not triage_p.exists():
                                errors.append(f"Missing triage file declared in manifest: {triage_p}")
                            elif subj_digests.get(str(triage_rel)) != _sha256_file(triage_p):
                                errors.append(f"in-toto subject digest mismatch for {triage_rel}")
                        if clarified_rel:
                            clar_p = root / str(clarified_rel)
                            if not clar_p.exists():
                                errors.append(f"Missing clarified requirement file declared in manifest: {clar_p}")
                            elif subj_digests.get(str(clarified_rel)) != _sha256_file(clar_p):
                                errors.append(f"in-toto subject digest mismatch for {clarified_rel}")

                    if not errors:
                        if public_key is None:
                            if not allow_unsigned:
                                errors.append(
                                    f"Pinned --public-key <pub.pem> is required to verify {SIGSTORE_BUNDLE_FILENAME} "
                                    "(pass allow_unsigned=True to inspect digest match without signature check)."
                                )
                            else:
                                warnings.append("Skipped DSSE signature check because no --public-key was supplied.")
                        else:
                            hint = sig_obj.get("verificationMaterial", {}).get("publicKey", {}).get("hint")
                            sig_bytes = base64.b64decode(sigs[0]["sig"])
                            pae_bytes = _dsse_pae(DSSE_PAYLOAD_TYPE, statement_bytes)
                            errors.extend(
                                _verify_dsse_signature(
                                    payload=pae_bytes,
                                    sig_bytes=sig_bytes,
                                    public_key_path=Path(public_key),
                                    expected_hint=hint,
                                )
                            )

    return BundleVerifyResult(
        valid=not errors,
        errors=errors,
        warnings=warnings,
        manifest=manifest,
        attestations=attestations,
    )


def verify_jvm_bundle(
    bundle_dir: str | Path,
    *,
    public_key: str | Path | None = None,
    allow_unsigned: bool = False,
    allow_triage_drift: bool = False,
    strict_triage: bool = False,
) -> BundleVerifyResult:
    """Verify a Witness JVM (or .NET) bundle's manifest, hashes, purity scan, and Sigstore signature."""
    return verify_bundle(
        bundle_dir,
        public_key=public_key,
        allow_unsigned=allow_unsigned,
        allow_triage_drift=allow_triage_drift,
        strict_triage=strict_triage,
    )
