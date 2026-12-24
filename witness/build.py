"""Verified target-language artifact exporter (`witness build`, v0.2 + Track 2).

Turns a formally verified `.dfy` file into a ready-to-import library artifact
without requiring downstream developers to touch Dafny syntax or runtime
internals (`module_.default__`, `_dafny.Seq`, `BigNumber`).

Safety invariants:
  1. Anti-cheat gate (`check_anti_cheat`) runs first: refuses to build any
     file containing `assume`, `{:axiom}`, `{:verify false}`, `{:extern}`, etc.
  2. Verification is MANDATORY (never passes `--no-verify`): Dafny must
     mathematically prove every contract before emitting artifacts.

Supported targets:
  - `py` : Collision-free Python wrapper (`<snake_name>.py`) with plain Python
           types (`int`, `bool`, `str`, `list[...]`) and algebraic `datatype`
           marshalling (`Enum` for pure enums, frozen `@dataclass` for records
           and tagged sums).
  - `js` / `ts` : Verified `dafny translate js --include-runtime` output wrapped
           as an idiomatic ES module (`<snake_name>.mjs`) + full TypeScript
           declarations (`<snake_name>.d.ts`), including camelCase exports,
           TypeScript unions/interfaces for algebraic `datatype`s, and a
           zero-dependency `BigInt` Euclidean `bignumber.js` fallback shim so
           exported modules run out of the box in Node.js without `npm install`.
  - `go`, `cs` : Verified `dafny build --target:<target>` artifact export.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import tomllib
from dataclasses import dataclass, field, replace
from pathlib import Path

from witness.build_native import build_cs_verified, build_go_verified, build_java_verified, build_rs_verified
from witness.contract_bind import check_contract_binding
from witness.dafny_runner import DEFAULT_DAFNY_PATH, default_dafny_timeout, resolve_dafny_bin
from witness.lock import load_locked_spec
from witness.sanity_gate import check_anti_cheat, run_dafny_audit

SUPPORTED_TARGETS = ("py", "js", "ts", "go", "cs", "rs", "java")
DEFAULT_TOOLCHAIN_LOCK = Path(__file__).resolve().parent.parent / "witness-toolchain.lock"


def format_js_import_path(wrapper_path: Path, base_dir: Path | None = None) -> str:
    """Return a clean ESM import specifier for `wrapper_path` (never './/abs/path')."""
    root = (base_dir or Path.cwd()).resolve()
    try:
        rel = wrapper_path.resolve().relative_to(root).as_posix()
        return f"./{rel}"
    except ValueError:
        p = wrapper_path.as_posix()
        if wrapper_path.is_absolute() or p.startswith(("./", "../")):
            return p
        return f"./{p}"

_METHOD_HEAD_RE = re.compile(
    r"\bmethod\s+(?:\{[^}]*\}\s*)*(?P<name>[A-Za-z_][A-Za-z0-9_']*)\s*\(",
    re.MULTILINE,
)


def _extract_balanced_parens(source: str, open_idx: int) -> tuple[str, int]:
    """Given the index of `(`, return `(inner_text, close_idx)` handling nested `(...)`."""
    depth = 0
    for i in range(open_idx, len(source)):
        ch = source[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return source[open_idx + 1 : i], i
    raise ValueError("Unbalanced parentheses in Dafny method signature")


def _split_top_level_commas(text: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in text:
        if ch in "(<":
            depth += 1
        elif ch in ")>":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())
    return [p for p in parts if p]


def _parse_tuple_types(dafny_type: str) -> list[str] | None:
    t = dafny_type.strip()
    if not (t.startswith("(") and t.endswith(")")):
        return None
    inner = t[1:-1].strip()
    if not inner:
        return None
    parts = _split_top_level_commas(inner)
    return parts if len(parts) >= 2 else None

_DATATYPE_START_RE = re.compile(
    r"^\s*datatype\s+(?P<name>[A-Za-z_][A-Za-z0-9_']*)\s*=\s*(?P<body>.+?)(?=\n\s*(?:datatype|function|ghost|predicate|lemma|method|class|module|\Z))",
    re.MULTILINE | re.DOTALL,
)

_VARIANT_RE = re.compile(r"^(?P<name>[A-Za-z_][A-Za-z0-9_']*)(?:\s*\((?P<fields>[^)]*)\))?$")


@dataclass(frozen=True)
class DatatypeVariant:
    name: str
    fields: list[tuple[str, str]] = field(default_factory=list)


@dataclass(frozen=True)
class DatatypeDef:
    name: str
    variants: list[DatatypeVariant] = field(default_factory=list)

    @property
    def is_enum(self) -> bool:
        return bool(self.variants) and all(not v.fields for v in self.variants)

    @property
    def is_single_record(self) -> bool:
        return len(self.variants) == 1 and bool(self.variants[0].fields)


@dataclass(frozen=True)
class ExportedSignature:
    method_name: str
    python_name: str
    js_name: str
    params: list[tuple[str, str]]  # [(name, dafny_type), ...]
    return_name: str | None
    return_type: str | None
    datatypes: list[DatatypeDef] = field(default_factory=list)
    return_fields: list[tuple[str, str]] = field(default_factory=list)
    is_multi_return: bool = False


@dataclass(frozen=True)
class BuildResult:
    success: bool
    target: str
    method_name: str
    out_dir: Path
    wrapper_path: Path | None = None
    types_path: Path | None = None
    artifact_dir: Path | None = None
    artifacts: list[Path] = field(default_factory=list)
    attestation_path: Path | None = None
    error: str | None = None


def _to_snake_case(name: str) -> str:
    s = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s).lower()


def _to_camel_case(name: str) -> str:
    if "_" in name:
        parts = [p for p in name.split("_") if p]
        return parts[0].lower() + "".join(p[:1].upper() + p[1:] for p in parts[1:])
    return name[:1].lower() + name[1:] if name else name


def _parse_param_list(raw: str) -> list[tuple[str, str]]:
    text = raw.strip()
    if not text:
        return []
    result: list[tuple[str, str]] = []
    for part in _split_top_level_commas(text):
        if ":" not in part:
            continue
        names_part, type_part = part.split(":", 1)
        dtype = type_part.strip()
        for pname in names_part.split():
            cleaned = pname.strip()
            if cleaned:
                result.append((cleaned, dtype))
    return result


def parse_datatypes(dfy_source: str) -> list[DatatypeDef]:
    """Parse top-level algebraic Dafny `datatype` declarations."""
    datatypes: list[DatatypeDef] = []
    for match in _DATATYPE_START_RE.finditer(dfy_source):
        dt_name = match.group("name").strip()
        body = match.group("body").strip()
        # Strip inline // comments inside multi-line datatype blocks.
        clean_lines = [line.split("//", 1)[0].strip() for line in body.splitlines()]
        joined = " ".join(l for l in clean_lines if l)

        # Split variants on top-level `|`.
        raw_variants: list[str] = []
        depth = 0
        buf: list[str] = []
        for ch in joined:
            if ch in "(<":
                depth += 1
            elif ch in ")>":
                depth = max(0, depth - 1)
            elif ch == "|" and depth == 0:
                seg = "".join(buf).strip()
                if seg:
                    raw_variants.append(seg)
                buf = []
                continue
            buf.append(ch)
        if buf:
            seg = "".join(buf).strip()
            if seg:
                raw_variants.append(seg)

        variants: list[DatatypeVariant] = []
        for rv in raw_variants:
            vm = _VARIANT_RE.match(rv)
            if not vm:
                continue
            v_name = vm.group("name")
            v_fields = _parse_param_list(vm.group("fields") or "")
            variants.append(DatatypeVariant(name=v_name, fields=v_fields))

        if variants:
            datatypes.append(DatatypeDef(name=dt_name, variants=variants))
    return datatypes


def parse_primary_signature(dfy_source: str, method_name: str | None = None) -> ExportedSignature:
    """Extract the primary Dafny method signature and algebraic datatypes."""
    parsed_methods: list[tuple[str, str, str]] = []
    for m in _METHOD_HEAD_RE.finditer(dfy_source):
        name = m.group("name")
        open_paren = m.end() - 1
        params_raw, close_idx = _extract_balanced_parens(dfy_source, open_paren)
        returns_raw = ""
        rest = dfy_source[close_idx + 1 :]
        ret_match = re.match(r"\s*returns\s*\(", rest)
        if ret_match:
            ret_open = close_idx + 1 + ret_match.end() - 1
            returns_raw, _ = _extract_balanced_parens(dfy_source, ret_open)
        parsed_methods.append((name, params_raw, returns_raw))

    if not parsed_methods:
        raise ValueError("Could not find any `method` declaration in Dafny source")

    chosen = None
    if method_name:
        for item in parsed_methods:
            if item[0] == method_name:
                chosen = item
                break
        if chosen is None:
            raise ValueError(f"Method {method_name!r} not found in Dafny source")
    else:
        for item in reversed(parsed_methods):
            if not item[0].startswith(("Check", "WitnessCheck")):
                chosen = item
                break
        chosen = chosen or parsed_methods[-1]

    name, params_raw, returns_raw = chosen
    params = _parse_param_list(params_raw)
    returns = _parse_param_list(returns_raw)
    if len(returns) > 1:
        ret_name = "result"
        ret_type = "(" + ", ".join(t for _, t in returns) + ")"
        return_fields = list(returns)
        is_multi_return = True
    elif len(returns) == 1:
        ret_name, ret_type = returns[0]
        return_fields = []
        is_multi_return = False
    else:
        ret_name, ret_type = None, None
        return_fields = []
        is_multi_return = False
    return ExportedSignature(
        method_name=name,
        python_name=_to_snake_case(name),
        js_name=_to_camel_case(name),
        params=params,
        return_name=ret_name,
        return_type=ret_type,
        datatypes=parse_datatypes(dfy_source),
        return_fields=return_fields,
        is_multi_return=is_multi_return,
    )


def _toolchain_label(lock_path: Path = DEFAULT_TOOLCHAIN_LOCK) -> str:
    if not lock_path.exists():
        return "Dafny (pinned)"
    with open(lock_path, "rb") as f:
        data = tomllib.load(f)
    return f"Dafny {data.get('dafny_version', '?')} / Z3 {data.get('z3_version', '?')}"


# ---------------------------------------------------------------------------
# Python wrapper generation (with Enum / @dataclass algebraic datatype support)
# ---------------------------------------------------------------------------


def _dafny_type_to_py_hint(dafny_type: str | None, dt_names: set[str]) -> str:
    if not dafny_type:
        return "None"
    t = dafny_type.strip()
    tup = _parse_tuple_types(t)
    if tup is not None:
        return "tuple[" + ", ".join(_dafny_type_to_py_hint(el, dt_names) for el in tup) + "]"
    if t in ("nat", "int"):
        return "int"
    if t == "bool":
        return "bool"
    if t == "real":
        return "float"
    if t == "string":
        return "str"
    if t.startswith("seq<") and t.endswith(">"):
        inner = _dafny_type_to_py_hint(t[4:-1], dt_names)
        return f"list[{inner}]"
    if t in dt_names:
        return t
    return "object"


def _py_to_dafny_expr(var_expr: str, dafny_type: str, dt_map: dict[str, DatatypeDef]) -> str:
    t = dafny_type.strip()
    tup = _parse_tuple_types(t)
    if tup is not None:
        elems = ", ".join(_py_to_dafny_expr(f"{var_expr}[{i}]", el, dt_map) for i, el in enumerate(tup))
        return f"({elems})"
    if t == "string":
        return f"mod._dafny.SeqWithoutIsStrInference(map(mod._dafny.CodePoint, {var_expr}))"
    if t.startswith("seq<") and t.endswith(">"):
        inner = t[4:-1].strip()
        return f"mod._dafny.Seq([{_py_to_dafny_expr('x', inner, dt_map)} for x in {var_expr}])"
    if t in dt_map:
        return f"_to_dafny_{t}({var_expr}, mod)"
    return var_expr


def _py_from_dafny_expr(var_expr: str, dafny_type: str | None, dt_map: dict[str, DatatypeDef]) -> str:
    if not dafny_type:
        return "None"
    t = dafny_type.strip()
    tup = _parse_tuple_types(t)
    if tup is not None:
        elems = ", ".join(_py_from_dafny_expr(f"{var_expr}[{i}]", el, dt_map) for i, el in enumerate(tup))
        return f"({elems})"
    if t == "string":
        return f"_to_plain({var_expr}, expect_str=True)"
    if t.startswith("seq<") and t.endswith(">"):
        inner = t[4:-1].strip()
        if inner in dt_map:
            return f"[_from_dafny_{inner}(item) for item in {var_expr}]"
        if inner == "string":
            return f"[_to_plain(item, expect_str=True) for item in {var_expr}]"
        return f"_to_plain({var_expr})"
    if t in dt_map:
        return f"_from_dafny_{t}({var_expr})"
    return f"_to_plain({var_expr})"


def _render_python_datatypes(datatypes: list[DatatypeDef]) -> tuple[str, list[str]]:
    if not datatypes:
        return "", []
    dt_map = {dt.name: dt for dt in datatypes}
    dt_names = set(dt_map)
    blocks: list[str] = []
    exports: list[str] = []

    for dt in datatypes:
        exports.append(dt.name)
        if dt.is_enum:
            lines = [f"class {dt.name}(str, Enum):"]
            for v in dt.variants:
                lines.append(f'    {v.name} = "{v.name}"')
            blocks.append("\n".join(lines))

            # Converters
            to_lines = [f"def _to_dafny_{dt.name}(value, mod):"]
            to_lines.append("    key = value.value if isinstance(value, Enum) else str(value)")
            for i, v in enumerate(dt.variants):
                kw = "if" if i == 0 else "elif"
                to_lines.append(f'    {kw} key == "{v.name}":')
                to_lines.append(f"        return mod.{dt.name}_{v.name}()")
            to_lines.append(f'    raise ValueError(f"Unknown {dt.name} variant: {{value!r}}")')
            blocks.append("\n".join(to_lines))

            from_lines = [f"def _from_dafny_{dt.name}(value) -> {dt.name}:"]
            for i, v in enumerate(dt.variants):
                kw = "if" if i == 0 else "elif"
                from_lines.append(f"    {kw} getattr(value, 'is_{v.name}', False):")
                from_lines.append(f"        return {dt.name}.{v.name}")
            from_lines.append(f'    raise ValueError(f"Unexpected Dafny {dt.name}: {{value!r}}")')
            blocks.append("\n".join(from_lines))

        elif dt.is_single_record:
            v = dt.variants[0]
            lines = ["@dataclass(frozen=True)", f"class {dt.name}:"]
            for fname, ftype in v.fields:
                lines.append(f"    {fname}: {_dafny_type_to_py_hint(ftype, dt_names)}")
            blocks.append("\n".join(lines))

            ctor_args = ", ".join(_py_to_dafny_expr(f"value.{fn}", ft, dt_map) for fn, ft in v.fields)
            blocks.append(
                f"def _to_dafny_{dt.name}(value: {dt.name}, mod):\n"
                f"    return mod.{dt.name}_{v.name}({ctor_args})"
            )
            field_assigns = ", ".join(f"{fn}={_py_from_dafny_expr(f'value.{fn}', ft, dt_map)}" for fn, ft in v.fields)
            blocks.append(
                f"def _from_dafny_{dt.name}(value) -> {dt.name}:\n"
                f"    return {dt.name}({field_assigns})"
            )
        else:
            # Tagged sum type with payload(s)
            variant_classes: list[str] = []
            for v in dt.variants:
                cls_name = f"{dt.name}{v.name}"
                variant_classes.append(cls_name)
                exports.append(cls_name)
                lines = ["@dataclass(frozen=True)", f"class {cls_name}:"]
                if v.fields:
                    for fname, ftype in v.fields:
                        lines.append(f"    {fname}: {_dafny_type_to_py_hint(ftype, dt_names)}")
                else:
                    lines.append("    pass")
                blocks.append("\n".join(lines))
            blocks.append(f"{dt.name} = " + " | ".join(variant_classes))

            to_lines = [f"def _to_dafny_{dt.name}(value, mod):"]
            for i, (v, cls_name) in enumerate(zip(dt.variants, variant_classes)):
                kw = "if" if i == 0 else "elif"
                ctor_args = ", ".join(_py_to_dafny_expr(f"value.{fn}", ft, dt_map) for fn, ft in v.fields)
                to_lines.append(f"    {kw} isinstance(value, {cls_name}):")
                to_lines.append(f"        return mod.{dt.name}_{v.name}({ctor_args})")
            to_lines.append(f'    raise TypeError(f"Expected {dt.name}, got {{type(value).__name__}}")')
            blocks.append("\n".join(to_lines))

            from_lines = [f"def _from_dafny_{dt.name}(value):"]
            for i, (v, cls_name) in enumerate(zip(dt.variants, variant_classes)):
                kw = "if" if i == 0 else "elif"
                field_assigns = ", ".join(
                    f"{fn}={_py_from_dafny_expr(f'value.{fn}', ft, dt_map)}" for fn, ft in v.fields
                )
                from_lines.append(f"    {kw} getattr(value, 'is_{v.name}', False):")
                from_lines.append(f"        return {cls_name}({field_assigns})")
            from_lines.append(f'    raise ValueError(f"Unexpected Dafny {dt.name}: {{value!r}}")')
            blocks.append("\n".join(from_lines))

    return "\n\n\n".join(blocks) + "\n\n", exports


def _render_python_wrapper(
    sig: ExportedSignature,
    *,
    artifact_rel_dir: str,
    source_name: str,
    source_sha256: str,
    toolchain: str,
) -> str:
    dt_map = {dt.name: dt for dt in sig.datatypes}
    dt_names = set(dt_map)
    py_params = ", ".join(f"{name}: {_dafny_type_to_py_hint(dtype, dt_names)}" for name, dtype in sig.params)
    ret_hint = _dafny_type_to_py_hint(sig.return_type, dt_names)
    call_args = ", ".join(_py_to_dafny_expr(name, dtype, dt_map) for name, dtype in sig.params)
    ret_conv = _py_from_dafny_expr("raw", sig.return_type, dt_map)
    dafny_attr = sig.method_name.replace("_", "__")
    unique_mod = f"_witness_compiled_{sig.python_name}"

    extra_imports: list[str] = []
    if any(not dt.is_enum for dt in sig.datatypes):
        extra_imports.append("from dataclasses import dataclass")
    if any(dt.is_enum for dt in sig.datatypes):
        extra_imports.append("from enum import Enum")
    extra_import_block = ("\n".join(extra_imports) + "\n") if extra_imports else ""

    dt_block, dt_exports = _render_python_datatypes(sig.datatypes)
    all_exports = [sig.python_name, *dt_exports]

    return f'''"""Formally verified against its Dafny contract (`{sig.python_name}`) exported by Witness.

Source:    {source_name} (sha256:{source_sha256[:16]})
Toolchain: {toolchain}

This module wraps the verified Dafny compilation output with collision-free
module loading and plain Python type conversions so you never have to touch
Dafny runtime internals (`module_`, `_dafny.Seq`).
"""

from __future__ import annotations

{extra_import_block}import importlib.util
import sys
from pathlib import Path

_ARTIFACT_DIR = Path(__file__).resolve().parent / {artifact_rel_dir!r}
_COMPILED_MODULE = None


def _load_compiled():
    global _COMPILED_MODULE
    if _COMPILED_MODULE is not None:
        return _COMPILED_MODULE

    artifact_str = str(_ARTIFACT_DIR)
    if artifact_str not in sys.path:
        sys.path.insert(0, artifact_str)

    module_path = _ARTIFACT_DIR / "module_.py"
    spec = importlib.util.spec_from_file_location({unique_mod!r}, module_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load compiled Dafny module from {{module_path}}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[{unique_mod!r}] = mod
    spec.loader.exec_module(mod)
    _COMPILED_MODULE = mod
    return mod


def _to_plain(value, *, expect_str: bool = False):
    if expect_str and hasattr(value, "VerbatimString"):
        return value.VerbatimString(False)
    if isinstance(value, (int, float, bool, str)) or value is None:
        return value
    try:
        return [_to_plain(item) for item in value]
    except TypeError:
        return value


{dt_block}def {sig.python_name}({py_params}) -> {ret_hint}:
    """Execute the formally verified `{sig.method_name}` implementation."""
    mod = _load_compiled()
    raw = mod.default__.{dafny_attr}({call_args})
    return {ret_conv}


__all__ = {all_exports!r}
'''


# ---------------------------------------------------------------------------
# JavaScript / TypeScript ESM + .d.ts wrapper generation
# ---------------------------------------------------------------------------

_BIGNUMBER_SHIM_CJS = """\
// Minimal zero-dependency BigInt-backed fallback for Dafny's JS runtime when
// `bignumber.js` is not installed in node_modules. Supports Euclidean modulo
// (`MODULO_MODE: BigNumber.EUCLID`) and all arbitrary-precision integer ops
// emitted by Dafny 4.11.0.
'use strict';

function toBigInt(v) {
  if (v instanceof BigNumber) return v._v;
  if (typeof v === 'bigint') return v;
  if (typeof v === 'number') return BigInt(Math.trunc(v));
  if (typeof v === 'string') return BigInt(v.trim());
  throw new TypeError(`Cannot convert ${typeof v} to BigNumber`);
}

function BigNumber(v) {
  if (!(this instanceof BigNumber)) return new BigNumber(v);
  this._v = toBigInt(v);
}

BigNumber.EUCLID = 9;
BigNumber.config = function () {};
BigNumber.isBigNumber = function (x) { return x instanceof BigNumber; };

BigNumber.prototype.plus = function (b) { return new BigNumber(this._v + toBigInt(b)); };
BigNumber.prototype.minus = function (b) { return new BigNumber(this._v - toBigInt(b)); };
BigNumber.prototype.multipliedBy = function (b) { return new BigNumber(this._v * toBigInt(b)); };
BigNumber.prototype.dividedToIntegerBy = function (b) { return new BigNumber(this._v / toBigInt(b)); };
BigNumber.prototype.mod = function (b) {
  const bv = toBigInt(b);
  const absB = bv < 0n ? -bv : bv;
  return new BigNumber(((this._v % absB) + absB) % absB);
};
BigNumber.prototype.modulo = BigNumber.prototype.mod;
BigNumber.prototype.exponentiatedBy = function (n) { return new BigNumber(this._v ** toBigInt(n)); };
BigNumber.prototype.negated = function () { return new BigNumber(-this._v); };
BigNumber.prototype.abs = function () { return new BigNumber(this._v < 0n ? -this._v : this._v); };
BigNumber.prototype.isEqualTo = function (b) { return this._v === toBigInt(b); };
BigNumber.prototype.eq = BigNumber.prototype.isEqualTo;
BigNumber.prototype.isLessThan = function (b) { return this._v < toBigInt(b); };
BigNumber.prototype.lt = BigNumber.prototype.isLessThan;
BigNumber.prototype.isLessThanOrEqualTo = function (b) { return this._v <= toBigInt(b); };
BigNumber.prototype.lte = BigNumber.prototype.isLessThanOrEqualTo;
BigNumber.prototype.isGreaterThan = function (b) { return this._v > toBigInt(b); };
BigNumber.prototype.gt = BigNumber.prototype.isGreaterThan;
BigNumber.prototype.isGreaterThanOrEqualTo = function (b) { return this._v >= toBigInt(b); };
BigNumber.prototype.gte = BigNumber.prototype.isGreaterThanOrEqualTo;
BigNumber.prototype.isZero = function () { return this._v === 0n; };
BigNumber.prototype.isNegative = function () { return this._v < 0n; };
BigNumber.prototype.isPositive = function () { return this._v >= 0n; };
BigNumber.prototype.isInteger = function () { return true; };
BigNumber.prototype.toNumber = function () { return Number(this._v); };
BigNumber.prototype.toFixed = function () { return this._v.toString(); };
BigNumber.prototype.toString = function (base) { return this._v.toString(base || 10); };

module.exports = BigNumber;
"""


def _dafny_type_to_ts(dafny_type: str | None, dt_names: set[str]) -> str:
    if not dafny_type:
        return "void"
    t = dafny_type.strip()
    tup = _parse_tuple_types(t)
    if tup is not None:
        return "[" + ", ".join(_dafny_type_to_ts(el, dt_names) for el in tup) + "]"
    if t in ("nat", "int", "real"):
        return "number"
    if t == "bool":
        return "boolean"
    if t == "string":
        return "string"
    if t.startswith("seq<") and t.endswith(">"):
        inner = _dafny_type_to_ts(t[4:-1], dt_names)
        return f"({inner})[]" if "|" in inner else f"{inner}[]"
    if t in dt_names:
        return t
    return "unknown"


def _js_to_dafny_expr(var_expr: str, dafny_type: str, dt_map: dict[str, DatatypeDef]) -> str:
    t = dafny_type.strip()
    tup = _parse_tuple_types(t)
    if tup is not None:
        elems = ", ".join(_js_to_dafny_expr(f"{var_expr}[{i}]", el, dt_map) for i, el in enumerate(tup))
        return f"_dafny.Tuple.of({elems})"
    if t == "nat":
        return f"_witnessCheckedNat({var_expr})"
    if t == "int":
        return f"_witnessCheckedInt({var_expr})"
    if t == "string":
        return f"_dafny.Seq.UnicodeFromString({var_expr})"
    if t.startswith("seq<") and t.endswith(">"):
        inner = t[4:-1].strip()
        return f"_dafny.Seq.of(...({var_expr}).map((x) => {_js_to_dafny_expr('x', inner, dt_map)}))"
    if t in dt_map:
        return f"_toDafny_{t}({var_expr})"
    return var_expr


def _js_from_dafny_expr(var_expr: str, dafny_type: str | None, dt_map: dict[str, DatatypeDef]) -> str:
    if not dafny_type:
        return "undefined"
    t = dafny_type.strip()
    tup = _parse_tuple_types(t)
    if tup is not None:
        elems = ", ".join(_js_from_dafny_expr(f"{var_expr}[{i}]", el, dt_map) for i, el in enumerate(tup))
        return f"[{elems}]"
    if t in ("nat", "int"):
        return f"_witnessCheckedSafeNumber({var_expr})"
    if t == "string":
        return f"({var_expr}).toVerbatimString(false)"
    if t.startswith("seq<") and t.endswith(">"):
        inner = t[4:-1].strip()
        return f"Array.from({var_expr}, (x) => {_js_from_dafny_expr('x', inner, dt_map)})"
    if t in dt_map:
        return f"_fromDafny_{t}({var_expr})"
    return var_expr


def _render_ts_declarations(
    sig: ExportedSignature,
    *,
    source_name: str,
    source_sha256: str,
    toolchain: str,
) -> str:
    dt_names = {dt.name for dt in sig.datatypes}
    lines = [
        f"// Formally verified TypeScript declarations against Dafny contract (`{sig.js_name}`) exported by Witness.",
        f"// Source:    {source_name} (sha256:{source_sha256[:16]})",
        f"// Toolchain: {toolchain}",
        "",
    ]
    for dt in sig.datatypes:
        if dt.is_enum:
            union = " | ".join(f'"{v.name}"' for v in dt.variants)
            lines.append(f"export type {dt.name} = {union};")
            lines.append("")
        elif dt.is_single_record:
            v = dt.variants[0]
            lines.append(f"export interface {dt.name} {{")
            for fn, ft in v.fields:
                lines.append(f"  readonly {fn}: {_dafny_type_to_ts(ft, dt_names)};")
            lines.append("}")
            lines.append("")
        else:
            parts: list[str] = []
            for v in dt.variants:
                field_parts = [f'readonly tag: "{v.name}"'] + [
                    f"readonly {fn}: {_dafny_type_to_ts(ft, dt_names)}" for fn, ft in v.fields
                ]
                parts.append("{ " + "; ".join(field_parts) + " }")
            lines.append(f"export type {dt.name} =\n  | " + "\n  | ".join(parts) + ";")
            lines.append("")

    ts_params = ", ".join(f"{name}: {_dafny_type_to_ts(dtype, dt_names)}" for name, dtype in sig.params)
    ret_ts = _dafny_type_to_ts(sig.return_type, dt_names)
    lines.append(f"export function {sig.js_name}({ts_params}): {ret_ts};")
    return "\n".join(lines) + "\n"


def _render_js_datatypes(datatypes: list[DatatypeDef]) -> str:
    if not datatypes:
        return ""
    dt_map = {dt.name: dt for dt in datatypes}
    blocks: list[str] = []
    for dt in datatypes:
        if dt.is_enum:
            to_lines = [f"function _toDafny_{dt.name}(value) {{"]
            for v in dt.variants:
                to_lines.append(f'  if (value === "{v.name}") return _module.{dt.name}.create_{v.name}();')
            to_lines.append(f'  throw new Error(`Unknown {dt.name} variant: ${{value}}`);')
            to_lines.append("}")
            blocks.append("\n".join(to_lines))

            from_lines = [f"function _fromDafny_{dt.name}(value) {{"]
            for v in dt.variants:
                from_lines.append(f'  if (value.is_{v.name}) return "{v.name}";')
            from_lines.append(f'  throw new Error(`Unexpected Dafny {dt.name}: ${{value}}`);')
            from_lines.append("}")
            blocks.append("\n".join(from_lines))
        elif dt.is_single_record:
            v = dt.variants[0]
            args = ", ".join(_js_to_dafny_expr(f"value.{fn}", ft, dt_map) for fn, ft in v.fields)
            blocks.append(
                f"function _toDafny_{dt.name}(value) {{\n"
                f"  return _module.{dt.name}.create_{v.name}({args});\n"
                f"}}"
            )
            props = ", ".join(f"{fn}: {_js_from_dafny_expr(f'value.dtor_{fn}', ft, dt_map)}" for fn, ft in v.fields)
            blocks.append(
                f"function _fromDafny_{dt.name}(value) {{\n"
                f"  return {{ {props} }};\n"
                f"}}"
            )
        else:
            to_lines = [f"function _toDafny_{dt.name}(value) {{"]
            for v in dt.variants:
                args = ", ".join(_js_to_dafny_expr(f"value.{fn}", ft, dt_map) for fn, ft in v.fields)
                to_lines.append(f'  if (value.tag === "{v.name}") return _module.{dt.name}.create_{v.name}({args});')
            to_lines.append(f'  throw new Error(`Unknown {dt.name} tag: ${{value?.tag}}`);')
            to_lines.append("}")
            blocks.append("\n".join(to_lines))

            from_lines = [f"function _fromDafny_{dt.name}(value) {{"]
            for v in dt.variants:
                props = [f'tag: "{v.name}"'] + [
                    f"{fn}: {_js_from_dafny_expr(f'value.dtor_{fn}', ft, dt_map)}" for fn, ft in v.fields
                ]
                from_lines.append(f"  if (value.is_{v.name}) return {{ {', '.join(props)} }};")
            from_lines.append(f'  throw new Error(`Unexpected Dafny {dt.name}: ${{value}}`);')
            from_lines.append("}")
            blocks.append("\n".join(from_lines))
    return "\n\n".join(blocks) + "\n\n"


def _render_js_wrapper(
    sig: ExportedSignature,
    *,
    artifact_rel_file: str,
    source_name: str,
    source_sha256: str,
    toolchain: str,
) -> str:
    dt_map = {dt.name: dt for dt in sig.datatypes}
    js_params = ", ".join(name for name, _ in sig.params)
    call_args = ", ".join(_js_to_dafny_expr(name, dtype, dt_map) for name, dtype in sig.params)
    ret_conv = _js_from_dafny_expr("raw", sig.return_type, dt_map)
    dt_helpers = _render_js_datatypes(sig.datatypes)
    body = (
        f"  const raw = _module.__default.{sig.method_name}({call_args});\n"
        f"  return {ret_conv};"
    )
    js_boundary_block = ""
    if "_witnessChecked" in (dt_helpers + "\n" + body):
        js_boundary_block = (
            "const _WITNESS_MIN_SAFE = new BigNumber(Number.MIN_SAFE_INTEGER);\n"
            "const _WITNESS_MAX_SAFE = new BigNumber(Number.MAX_SAFE_INTEGER);\n\n"
            "function _witnessCheckedSafeNumber(v) {\n"
            "  if (v.lt(_WITNESS_MIN_SAFE) || v.gt(_WITNESS_MAX_SAFE)) {\n"
            "    throw new RangeError(`witness: Dafny integer ${v.toFixed()} overflows JS safe integer boundary`);\n"
            "  }\n"
            "  return v.toNumber();\n"
            "}\n\n"
            "function _witnessCheckedInt(v) {\n"
            '  if (typeof v === "bigint") {\n'
            "    return new BigNumber(v.toString());\n"
            "  }\n"
            '  if (typeof v !== "number" || !Number.isSafeInteger(v)) {\n'
            "    throw new RangeError(`witness: value ${v} is not a safe integer for Dafny int boundary`);\n"
            "  }\n"
            "  return new BigNumber(v);\n"
            "}\n\n"
            "function _witnessCheckedNat(v) {\n"
            "  const bn = _witnessCheckedInt(v);\n"
            "  if (bn.isNegative()) {\n"
            "    throw new RangeError(`witness: negative value ${bn.toFixed()} violates Dafny nat boundary`);\n"
            "  }\n"
            "  return bn;\n"
            "}\n\n"
        )

    return f"""// Formally verified against its Dafny contract (`{sig.js_name}`) exported by Witness.
// Source:    {source_name} (sha256:{source_sha256[:16]})
// Toolchain: {toolchain}

import {{ createRequire }} from "node:module";

const require = createRequire(import.meta.url);
const {{ _dafny, _module, BigNumber }} = require({artifact_rel_file!r});

{js_boundary_block}{dt_helpers}export function {sig.js_name}({js_params}) {{
{body}
}}
"""


def _patch_dafny_js_bundle(raw_js: str) -> str:
    """Replace bare `require('bignumber.js')` with a safe fallback to our
    zero-dependency BigInt shim and export `{ _dafny, _module, BigNumber }`."""
    fallback = (
        "let BigNumber;\n"
        "try {\n"
        "  BigNumber = require('bignumber.js');\n"
        "} catch {\n"
        "  BigNumber = require('./bignumber_shim.cjs');\n"
        "}"
    )
    patched = raw_js.replace("const BigNumber = require('bignumber.js');", fallback, 1)
    return patched.rstrip() + "\n\nmodule.exports = { _dafny, _module, BigNumber };\n"


# ---------------------------------------------------------------------------
# Main build entrypoint
# ---------------------------------------------------------------------------


def _maybe_attest_build(
    res: BuildResult,
    *,
    dfy_path: Path,
    signing_key: Path | str | None,
    lock_path: Path,
) -> BuildResult:
    if not res.success or signing_key is None:
        return res
    from witness.bundle import attest_build_result

    att_path = attest_build_result(
        res,
        dfy_path=dfy_path,
        signing_key=Path(signing_key),
        toolchain_lock=lock_path,
    )
    return replace(res, attestation_path=att_path, artifacts=[*res.artifacts, att_path])


def build_verified(
    dfy_path: Path,
    *,
    target: str = "py",
    out_dir: Path | None = None,
    method_name: str | None = None,
    dafny_bin: Path | str | None = None,
    lock_path: Path = DEFAULT_TOOLCHAIN_LOCK,
    signing_key: Path | str | None = None,
    spec_path: Path | None = None,
) -> BuildResult:
    """Verify and compile `dfy_path` into a ready-to-use target-language artifact."""
    if target not in SUPPORTED_TARGETS:
        raise ValueError(f"Unsupported build target {target!r}; expected one of {', '.join(SUPPORTED_TARGETS)}")

    dfy_path = Path(dfy_path)
    source = dfy_path.read_text()
    sig = parse_primary_signature(source, method_name=method_name)
    resolved_out = Path(out_dir) if out_dir is not None else (Path.cwd() / "dist" / "verified")
    if signing_key is not None and not Path(signing_key).exists():
        return BuildResult(
            success=False,
            target=target,
            method_name=sig.method_name,
            out_dir=resolved_out,
            error=f"Signing key not found: {signing_key}",
        )

    # 1. Soundness & contract-binding gates.
    cheat = check_anti_cheat(source, backend="dafny")
    if not cheat.passed:
        return BuildResult(
            success=False,
            target=target,
            method_name=sig.method_name,
            out_dir=resolved_out,
            error="Refusing to build unverified/cheating source:\n" + "\n".join(cheat.format_errors()),
        )

    effective_spec: Path | None = Path(spec_path) if spec_path is not None else None
    if effective_spec is None and dfy_path.parent.name == "src":
        cand_lock = dfy_path.parent.parent / "specs" / f"{sig.method_name}.locked.json"
        if cand_lock.exists():
            effective_spec = cand_lock
    if effective_spec is not None:
        bind = check_contract_binding(source, load_locked_spec(effective_spec))
        if not bind.matched:
            return BuildResult(
                success=False,
                target=target,
                method_name=sig.method_name,
                out_dir=resolved_out,
                error="SPEC_DRIFT — contract does not match locked spec:\n" + "\n".join(bind.violations),
            )

    binary = resolve_dafny_bin(dafny_bin)
    audit = run_dafny_audit(dfy_path, dafny_bin=binary)
    if not audit.passed:
        return BuildResult(
            success=False,
            target=target,
            method_name=sig.method_name,
            out_dir=resolved_out,
            error="Refusing to build file with dafny audit findings:\n" + "\n".join(audit.format_errors()),
        )

    source_sha = hashlib.sha256(source.encode()).hexdigest()
    toolchain = _toolchain_label(lock_path)

    # Delegate native compiled targets (Go, C#, Rust, Java) to dedicated idiomatic wrappers.
    if target == "go":
        return _maybe_attest_build(
            build_go_verified(
                dfy_path,
                sig,
                resolved_out=resolved_out,
                binary=binary,
                source_sha=source_sha,
                toolchain=toolchain,
            ),
            dfy_path=dfy_path,
            signing_key=signing_key,
            lock_path=lock_path,
        )
    if target == "cs":
        return _maybe_attest_build(
            build_cs_verified(
                dfy_path,
                sig,
                resolved_out=resolved_out,
                binary=binary,
                source_sha=source_sha,
                toolchain=toolchain,
            ),
            dfy_path=dfy_path,
            signing_key=signing_key,
            lock_path=lock_path,
        )
    if target == "rs":
        return _maybe_attest_build(
            build_rs_verified(
                dfy_path,
                sig,
                resolved_out=resolved_out,
                binary=binary,
                source_sha=source_sha,
                toolchain=toolchain,
            ),
            dfy_path=dfy_path,
            signing_key=signing_key,
            lock_path=lock_path,
        )
    if target == "java":
        return _maybe_attest_build(
            build_java_verified(
                dfy_path,
                sig,
                resolved_out=resolved_out,
                binary=binary,
                source_sha=source_sha,
                toolchain=toolchain,
            ),
            dfy_path=dfy_path,
            signing_key=signing_key,
            lock_path=lock_path,
        )

    # 2. Verify + compile (NEVER `--no-verify`).
    with tempfile.TemporaryDirectory(prefix="witness_build_") as tmp:
        tmp_out = Path(tmp) / sig.python_name
        if target in ("js", "ts"):
            # `dafny translate js --include-runtime` verifies every proof first
            # and emits a self-contained JS bundle without requiring global
            # `bignumber.js` at compile time.
            cmd = [str(binary), "translate", "js", "--include-runtime", str(dfy_path), "--output", str(tmp_out)]
        else:
            cmd = [str(binary), "build", f"--target:{target}", str(dfy_path), "--output", str(tmp_out)]

        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=default_dafny_timeout())
        if proc.returncode != 0:
            err = (proc.stdout + "\n" + proc.stderr).strip()
            return BuildResult(
                success=False,
                target=target,
                method_name=sig.method_name,
                out_dir=resolved_out,
                error=f"Dafny verification/build failed (exit {proc.returncode}):\n{err}",
            )

        resolved_out.mkdir(parents=True, exist_ok=True)

        if target == "py":
            compiled_dir = tmp_out.parent / f"{tmp_out.name}-py"
            dest_artifact_dir = resolved_out / "_dafny_artifacts" / sig.python_name
            if dest_artifact_dir.exists():
                shutil.rmtree(dest_artifact_dir)
            dest_artifact_dir.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(compiled_dir, dest_artifact_dir)

            init_py = resolved_out / "__init__.py"
            if not init_py.exists():
                init_py.write_text('"""Verified modules exported by Witness."""\n')

            wrapper_path = resolved_out / f"{sig.python_name}.py"
            wrapper_code = _render_python_wrapper(
                sig,
                artifact_rel_dir=f"_dafny_artifacts/{sig.python_name}",
                source_name=dfy_path.name,
                source_sha256=source_sha,
                toolchain=toolchain,
            )
            wrapper_path.write_text(wrapper_code)
            return _maybe_attest_build(
                BuildResult(
                    success=True,
                    target=target,
                    method_name=sig.method_name,
                    out_dir=resolved_out,
                    wrapper_path=wrapper_path,
                    artifact_dir=dest_artifact_dir,
                    artifacts=[wrapper_path, dest_artifact_dir],
                ),
                dfy_path=dfy_path,
                signing_key=signing_key,
                lock_path=lock_path,
            )

        if target in ("js", "ts"):
            raw_js_path = tmp_out.parent / f"{tmp_out.name}.js"
            dest_artifact_dir = resolved_out / "_dafny_artifacts" / f"{sig.python_name}_js"
            if dest_artifact_dir.exists():
                shutil.rmtree(dest_artifact_dir)
            dest_artifact_dir.mkdir(parents=True, exist_ok=True)

            bundle_cjs = dest_artifact_dir / "bundle.cjs"
            bundle_cjs.write_text(_patch_dafny_js_bundle(raw_js_path.read_text()))
            shim_cjs = dest_artifact_dir / "bignumber_shim.cjs"
            shim_cjs.write_text(_BIGNUMBER_SHIM_CJS)

            wrapper_mjs = resolved_out / f"{sig.python_name}.mjs"
            wrapper_mjs.write_text(
                _render_js_wrapper(
                    sig,
                    artifact_rel_file=f"./_dafny_artifacts/{sig.python_name}_js/bundle.cjs",
                    source_name=dfy_path.name,
                    source_sha256=source_sha,
                    toolchain=toolchain,
                )
            )
            types_dts = resolved_out / f"{sig.python_name}.d.ts"
            types_dts.write_text(
                _render_ts_declarations(
                    sig,
                    source_name=dfy_path.name,
                    source_sha256=source_sha,
                    toolchain=toolchain,
                )
            )
            return _maybe_attest_build(
                BuildResult(
                    success=True,
                    target=target,
                    method_name=sig.method_name,
                    out_dir=resolved_out,
                    wrapper_path=wrapper_mjs,
                    types_path=types_dts,
                    artifact_dir=dest_artifact_dir,
                    artifacts=[wrapper_mjs, types_dts, dest_artifact_dir],
                ),
                dfy_path=dfy_path,
                signing_key=signing_key,
                lock_path=lock_path,
            )

        # Go / C# targets: copy all generated outputs into `<out>/<snake_name>-<target>/`.
        dest_dir = resolved_out / f"{sig.python_name}-{target}"
        if dest_dir.exists():
            shutil.rmtree(dest_dir)
        dest_dir.mkdir(parents=True, exist_ok=True)
        copied: list[Path] = []
        for item in Path(tmp).iterdir():
            dest_item = dest_dir / item.name
            if item.is_dir():
                shutil.copytree(item, dest_item)
            else:
                shutil.copy2(item, dest_item)
            copied.append(dest_item)

        return BuildResult(
            success=True,
            target=target,
            method_name=sig.method_name,
            out_dir=resolved_out,
            artifact_dir=dest_dir,
            artifacts=sorted(copied),
        )
