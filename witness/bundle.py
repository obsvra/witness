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
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from witness.build import (
    DEFAULT_TOOLCHAIN_LOCK,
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
from witness.sanity_gate import DEFAULT_DAFNY_PATH, check_anti_cheat

BUNDLE_FORMAT_VERSION = "1"
SIGSTORE_BUNDLE_MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json"
IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
WITNESS_PREDICATE_TYPE = "https://witness.obsvra.com/attestation/bundle/v1"
SIGSTORE_BUNDLE_FILENAME = "bundle.sigstore.json"
DEFAULT_JAVA_RELEASE = 17
_FIXED_ZIP_TIME = (2026, 1, 1, 0, 0, 0)

_REQUIRES_LINE_RE = re.compile(r"^\s*requires\s+(.+)$")
_ENSURES_LINE_RE = re.compile(r"^\s*ensures\s+(.+)$")


@dataclass(frozen=True)
class BundleResult:
    success: bool
    bundle_dir: Path
    code_jar_path: Path | None = None
    manifest_path: Path | None = None
    sig_path: Path | None = None
    triage_path: Path | None = None
    code_jar_sha256: str = ""
    manifest_sha256: str = ""
    proof_certificate_id: str = ""
    functions: list[str] = field(default_factory=list)
    error: str | None = None


@dataclass(frozen=True)
class BundleVerifyResult:
    valid: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    manifest: dict[str, Any] | None = None
    attestations: dict[str, Any] | None = None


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
) -> tuple[str, dict[str, Any]]:
    """Append pure Dafny boolean `pre<Method>` / `post<Method>` functions to `dfy_source`."""
    pascal = "".join(p[:1].upper() + p[1:] for p in sig.python_name.split("_") if p) or sig.method_name
    # Widen top-level `nat` params to `int` inside contract checkers so untrusted
    # JVM inputs (e.g. negative integers) are explicitly rejected by returning false.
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
    if len(returns) > 1:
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
        if len(requires) == 1 and pre_name is not None:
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
        full_post_terms = pre_terms + post_terms if pre_terms else post_terms
        post_expr = " && ".join(full_post_terms) if full_post_terms else "true"
        decls.append(f"function {post_name}({post_param_sig}): bool\n{{\n  {body_prefix}{post_expr}\n}}")

    post_clause_names: list[str | None] = []
    if include_individual and ensures and returns:
        if len(ensures) == 1 and post_name is not None:
            post_clause_names.append(_dafny_jvm_ident(post_name))
        else:
            for idx, clause in enumerate(ensures):
                cname = f"post{pascal}{idx}"
                post_clause_names.append(_dafny_jvm_ident(cname))
                # Guard each later postcondition with earlier postconditions so
                # sequence/array bounds (e.g. `|shares| == numRecipients`) hold.
                terms = pre_terms + ret_nat_guards + [f"({c})" for c in ensures[: idx + 1]]
                expr = " && ".join(terms)
                decls.append(f"function {cname}({post_param_sig}): bool\n{{\n  {body_prefix}{expr}\n}}")
    else:
        post_clause_names = [None for _ in ensures]

    augmented = dfy_source.rstrip() + "\n\n" + "\n\n".join(decls) + "\n" if decls else dfy_source
    meta = {
        "pre_check_method": _dafny_jvm_ident(pre_name) if pre_name is not None else None,
        "post_check_method": _dafny_jvm_ident(post_name) if post_name is not None else None,
        "preconditions": [{"text": txt, "check_method": cm} for txt, cm in zip(requires, pre_clause_names)],
        "postconditions": [{"text": txt, "check_method": cm} for txt, cm in zip(ensures, post_clause_names)],
    }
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


def generate_signing_keypair(private_path: Path, public_path: Path) -> None:
    """Generate an Ed25519 signing keypair in PKCS#8 PEM + X.509 SPKI PEM format."""
    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        priv = Ed25519PrivateKey.generate()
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
        raise RuntimeError("Neither `cryptography` Python package nor `openssl` CLI is available for Ed25519 keygen.")
    subprocess.run([openssl_bin, "genpkey", "-algorithm", "ED25519", "-out", str(private_path)], check=True, capture_output=True)
    os.chmod(private_path, 0o600)
    subprocess.run([openssl_bin, "pkey", "-in", str(private_path), "-pubout", "-out", str(public_path)], check=True, capture_output=True)


def _build_in_toto_statement(
    *,
    code_jar_sha256: str,
    manifest_sha256: str,
    triage_sha256: str | None,
    manifest_obj: dict[str, Any],
) -> bytes:
    subjects: list[dict[str, Any]] = [
        {"name": "code.jar", "digest": {"sha256": code_jar_sha256}},
        {"name": "witness-manifest.json", "digest": {"sha256": manifest_sha256}},
    ]
    if triage_sha256 is not None:
        subjects.append({"name": "triage.json", "digest": {"sha256": triage_sha256}})

    statement = {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": WITNESS_PREDICATE_TYPE,
        "predicate": {
            "format_version": BUNDLE_FORMAT_VERSION,
            "bundle_name": manifest_obj["bundle_name"],
            "bundle_version": manifest_obj["bundle_version"],
            "witness_version": manifest_obj["witness_version"],
            "proof_certificate_id": manifest_obj["proof_certificate_id"],
            "spec_hash": manifest_obj["spec_hash"],
            "exports": manifest_obj["exports"],
            "attestations": manifest_obj["attestations"],
        },
    }
    return json.dumps(statement, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _sign_bundle(
    signing_key_path: Path,
    *,
    code_jar_sha256: str,
    manifest_sha256: str,
    triage_sha256: str | None,
    manifest_obj: dict[str, Any],
) -> dict[str, Any]:
    statement_bytes = _build_in_toto_statement(
        code_jar_sha256=code_jar_sha256,
        manifest_sha256=manifest_sha256,
        triage_sha256=triage_sha256,
        manifest_obj=manifest_obj,
    )
    pae_bytes = _dsse_pae(DSSE_PAYLOAD_TYPE, statement_bytes)

    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        key = serialization.load_pem_private_key(signing_key_path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise TypeError(f"Signing key {signing_key_path} must be an Ed25519 private key")

        sig_bytes = key.sign(pae_bytes)
        spki_der = key.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    except ImportError:
        openssl_bin = shutil.which("openssl")
        if not openssl_bin:
            raise RuntimeError("Neither `cryptography` nor `openssl` is available to sign bundle.")
        with tempfile.TemporaryDirectory(prefix="witness_sign_") as tmp:
            tmp_path = Path(tmp)
            payload_file = tmp_path / "pae.bin"
            sig_file = tmp_path / "sig.bin"
            payload_file.write_bytes(pae_bytes)
            subprocess.run(
                [openssl_bin, "pkeyutl", "-sign", "-inkey", str(signing_key_path), "-rawin", "-in", str(payload_file), "-out", str(sig_file)],
                check=True,
                capture_output=True,
            )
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


def _verify_ed25519_signature(
    *,
    payload: bytes,
    sig_bytes: bytes,
    public_key_path: Path,
    expected_hint: str | None = None,
) -> list[str]:
    errors: list[str] = []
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
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import load_der_public_key
    except ImportError:
        InvalidSignature = None  # type: ignore[assignment,misc]
        Ed25519PublicKey = None  # type: ignore[assignment,misc]
        load_der_public_key = None  # type: ignore[assignment]

    if load_der_public_key is not None and Ed25519PublicKey is not None and InvalidSignature is not None:
        try:
            pub = load_der_public_key(verify_spki)
            if not isinstance(pub, Ed25519PublicKey):
                raise TypeError("Public key is not Ed25519")
            pub.verify(sig_bytes, payload)
            return errors
        except InvalidSignature:
            return ["Ed25519 DSSE signature verification failed"]
        except Exception as exc:
            return [f"Signature verification error: {exc}"]

    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        return ["Neither `cryptography` nor `openssl` is available to verify signature."]
    with tempfile.TemporaryDirectory(prefix="witness_ver_") as tmp:
        tmp_path = Path(tmp)
        pub_pem = tmp_path / "pub.pem"
        payload_file = tmp_path / "pae.bin"
        sig_file = tmp_path / "sig.bin"
        pub_pem.write_text(_spki_der_to_pem(verify_spki))
        payload_file.write_bytes(payload)
        sig_file.write_bytes(sig_bytes)
        proc = subprocess.run(
            [openssl_bin, "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_pem), "-rawin", "-sigfile", str(sig_file), "-in", str(payload_file)],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            errors.append("Ed25519 DSSE signature verification failed")
    return errors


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
    """Translate `dfy_path` (plus synthesized `pre_*`/`post_*` boolean checkers)
    via `dafny translate java --enforce-determinism --include-runtime`.

    Falls back cleanly if a postcondition/clause uses ghost-only syntax inside
    a compiled function body, without ever modifying the proven method itself.
    """
    raw_source = dfy_path.read_text()
    strategies = [
        (True, True, True),
        (True, True, False),
        (True, False, False),
        (False, False, False),
    ]
    last_err = ""
    for inc_pre, inc_post, inc_indiv in strategies:
        if not inc_pre and not inc_post and not inc_indiv:
            src_to_compile = raw_source
            meta = {
                "pre_check_method": None,
                "post_check_method": None,
                "preconditions": [{"text": c, "check_method": None} for c in requires],
                "postconditions": [{"text": c, "check_method": None} for c in ensures],
            }
        else:
            src_to_compile, meta = _build_contract_checkers_source(
                raw_source,
                sig,
                returns,
                requires,
                ensures,
                include_pre=inc_pre,
                include_post=inc_post,
                include_individual=inc_indiv,
            )

        cand_dfy = tmp_out.parent / f"{tmp_out.name}_unit.dfy"
        cand_dfy.write_text(src_to_compile)
        java_out_dir = tmp_out.parent / f"{tmp_out.name}-java"
        if java_out_dir.exists():
            shutil.rmtree(java_out_dir)

        cmd = [
            str(binary),
            "translate",
            "java",
            "--enforce-determinism",
            "--include-runtime",
            str(cand_dfy),
            "--output",
            str(tmp_out),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode == 0:
            return True, meta, ""
        last_err = (proc.stdout + "\n" + proc.stderr).strip()

    return False, {}, last_err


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
    require_locked_specs: bool = False,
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
    else:
        key_path = Path(signing_key) if signing_key is not None else None

    triage_src: Path | None = None
    if triage_path is not None:
        triage_src = Path(triage_path)
        if not triage_src.exists():
            return BundleResult(success=False, bundle_dir=resolved_out, error=f"Triage file not found: {triage_src}")
        try:
            json.loads(triage_src.read_text())
        except json.JSONDecodeError as exc:
            return BundleResult(success=False, bundle_dir=resolved_out, error=f"Invalid triage JSON {triage_src}: {exc}")

    javac_bin = _resolve_javac_bin()
    if javac_bin is None:
        return BundleResult(
            success=False,
            bundle_dir=resolved_out,
            error="`javac` not found on PATH; JDK 17+ is required to compile `code.jar`.",
        )

    binary = dafny_bin or os.environ.get("WITNESS_DAFNY_PATH") or DEFAULT_DAFNY_PATH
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
                locked_spec_hash: str | None = _sha256_file(locked_cand)
                spec_hash = locked_spec_hash
                spec_lock_status = "locked"
            else:
                if require_locked_specs:
                    return BundleResult(
                        success=False,
                        bundle_dir=resolved_out,
                        error=f"Locked spec required (--require-locked-specs) for {sig.method_name}, missing: {locked_cand}",
                    )
                locked_spec_hash = None
                spec_lock_status = "inline"

            impl_hash = _sha256_file(dfy_path)
            spec_hashes.append(f"{sig.method_name}:{spec_hash}")
            impl_hashes.append(f"{sig.method_name}:{impl_hash}")

            tmp_out = tmp_path / f"tr_{pkg_slug}" / pkg_slug
            tmp_out.parent.mkdir(parents=True, exist_ok=True)
            ok, contract_meta, err = _translate_with_contract_checkers(
                dfy_path,
                binary=binary,
                tmp_out=tmp_out,
                sig=sig,
                returns=returns,
                requires=requires,
                ensures=ensures,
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

            fn_entries.append(
                {
                    "name": sig.method_name,
                    "source_file": dfy_path.name,
                    "verdict": "VERIFIED",
                    "purity": "pure",
                    "invocation": {
                        "kind": "static",
                        "class": f"{internal_pkg}.__default",
                        "method": sig.method_name,
                    },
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
        if triage_src is not None:
            out_triage_path = resolved_out / "triage.json"
            shutil.copy2(triage_src, out_triage_path)
            triage_sha256 = _sha256_file(out_triage_path)

        exports = [fn["name"] for fn in fn_entries]
        manifest_obj = {
            "format_version": BUNDLE_FORMAT_VERSION,
            "bundle_name": bundle_name,
            "bundle_version": bundle_version,
            "witness_version": witness_ver,
            "toolchain": toolchain_info,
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
                manifest_obj=manifest_obj,
            )
            sig_path = resolved_out / SIGSTORE_BUNDLE_FILENAME
            sig_path.write_text(json.dumps(sig_obj, indent=2) + "\n")

        return BundleResult(
            success=True,
            bundle_dir=resolved_out,
            code_jar_path=code_jar_path,
            manifest_path=manifest_path,
            sig_path=sig_path,
            triage_path=out_triage_path,
            code_jar_sha256=code_jar_sha256,
            manifest_sha256=manifest_sha256,
            proof_certificate_id=proof_cert_id,
            functions=exports,
        )


def verify_jvm_bundle(
    bundle_dir: str | Path,
    *,
    public_key: str | Path | None = None,
    allow_unsigned: bool = False,
) -> BundleVerifyResult:
    """Verify a Witness JVM bundle's manifest, hashes, bytecode attestations, and Sigstore signature."""
    root = Path(bundle_dir)
    errors: list[str] = []
    warnings: list[str] = []

    jar_path = root / "code.jar"
    manifest_path = root / "witness-manifest.json"
    sig_path = root / SIGSTORE_BUNDLE_FILENAME

    if not jar_path.exists():
        errors.append(f"Missing required artifact: {jar_path}")
    if not manifest_path.exists():
        errors.append(f"Missing required manifest: {manifest_path}")
    if errors:
        return BundleVerifyResult(valid=False, errors=errors)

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

    actual_jar_sha = _sha256_file(jar_path)
    expected_jar_sha = manifest.get("code_jar", {}).get("sha256")
    if actual_jar_sha != expected_jar_sha:
        errors.append(f"code.jar SHA-256 mismatch: manifest={expected_jar_sha}, actual={actual_jar_sha}")

    attestations = scan_jar_bytecode(jar_path)
    attestations.pop("runtime_classes", None)
    if attestations["violations"]:
        errors.extend(attestations["violations"])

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
                        if subj_digests.get("code.jar") != actual_jar_sha:
                            errors.append("in-toto subject digest mismatch for code.jar")
                        if subj_digests.get("witness-manifest.json") != manifest_sha256:
                            errors.append("in-toto subject digest mismatch for witness-manifest.json")
                        triage_rel = manifest.get("triage_file")
                        if triage_rel:
                            triage_p = root / str(triage_rel)
                            if not triage_p.exists():
                                errors.append(f"Missing triage file declared in manifest: {triage_p}")
                            elif subj_digests.get(str(triage_rel)) != _sha256_file(triage_p):
                                errors.append(f"in-toto subject digest mismatch for {triage_rel}")

                    if not errors:
                        if public_key is None:
                            if not allow_unsigned:
                                errors.append(
                                    f"Pinned --public-key <pub.pem> is required to verify {SIGSTORE_BUNDLE_FILENAME} "
                                    "(pass allow_unsigned=True to inspect digest match without signature check)."
                                )
                            else:
                                warnings.append("Skipped Ed25519 signature check because no --public-key was supplied.")
                        else:
                            hint = sig_obj.get("verificationMaterial", {}).get("publicKey", {}).get("hint")
                            sig_bytes = base64.b64decode(sigs[0]["sig"])
                            pae_bytes = _dsse_pae(DSSE_PAYLOAD_TYPE, statement_bytes)
                            errors.extend(
                                _verify_ed25519_signature(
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
