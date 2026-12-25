"""Backend-neutral typed Specification IR and multi-prover lowerers.

Replaces implicit Dafny-string coupling (DESIGN.md §1.3 / Roadmap #7) with a
clean, JSON-serializable typed contract representation (`SpecIR`) that can be
adapted losslessly to/from legacy `DraftSpec` objects and lowered cleanly to:

- Dafny (`lower_spec_ir_to_dafny`) — primary backend, all 7 build targets
- WhyML/Why3 (`lower_spec_ir_to_whyml`) — parked backend (DESIGN.md §1.1)
- Verus (`lower_spec_ir_to_verus`) — experimental Rust-prover lowering seam

Every lowerer emits contract syntax only (no implementation body or unproven
assumptions). Backend trust checks (§0 anti-cheat, audit, and contract binding)
are enforced separately in `witness/backends/`.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Literal

from witness.draft import DraftSpec

IR_FORMAT_VERSION = "1"
ClauseKind = Literal["requires", "ensures"]


# ---------------------------------------------------------------------------
# Typed IR Type AST
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class IntType:
    """Unbounded mathematical integer."""


@dataclass(frozen=True)
class NatType:
    """Non-negative mathematical integer (>= 0)."""


@dataclass(frozen=True)
class BoolType:
    """Boolean truth value."""


@dataclass(frozen=True)
class RealType:
    """Mathematical real number."""


@dataclass(frozen=True)
class StringType:
    """Unicode string."""


@dataclass(frozen=True)
class SeqType:
    """Immutable finite sequence of `element`."""

    element: IRType


@dataclass(frozen=True)
class TupleType:
    """Fixed-arity product/tuple type."""

    elements: tuple[IRType, ...]


@dataclass(frozen=True)
class NamedType:
    """User-defined datatype or opaque domain type."""

    name: str


IRType = IntType | NatType | BoolType | RealType | StringType | SeqType | TupleType | NamedType


def _split_top_level_commas(text: str) -> list[str]:
    parts: list[str] = []
    depth_angle = 0
    depth_paren = 0
    start = 0
    for idx, ch in enumerate(text):
        if ch == "<":
            depth_angle += 1
        elif ch == ">" and depth_angle > 0:
            depth_angle -= 1
        elif ch == "(":
            depth_paren += 1
        elif ch == ")" and depth_paren > 0:
            depth_paren -= 1
        elif ch == "," and depth_angle == 0 and depth_paren == 0:
            parts.append(text[start:idx].strip())
            start = idx + 1
    parts.append(text[start:].strip())
    return [p for p in parts if p]


def _has_matching_outer_parens(text: str) -> bool:
    if not (text.startswith("(") and text.endswith(")")):
        return False
    depth = 0
    for idx, ch in enumerate(text):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0 and idx < len(text) - 1:
                return False
    return depth == 0


def parse_ir_type(raw: str) -> IRType:
    """Parse a Dafny, WhyML, or Verus type annotation into an `IRType`."""
    s = raw.strip()
    if not s:
        raise ValueError("Empty type string cannot be parsed into IRType")

    if _has_matching_outer_parens(s):
        inner = s[1:-1].strip()
        parts = _split_top_level_commas(inner)
        if len(parts) > 1:
            return TupleType(tuple(parse_ir_type(p) for p in parts))
        return parse_ir_type(inner)

    low = s.lower()
    if low == "int":
        return IntType()
    if low == "nat":
        return NatType()
    if low == "bool":
        return BoolType()
    if low == "real":
        return RealType()
    if low == "string":
        return StringType()

    # Dafny `seq<T>` or Verus `Seq<T>`
    if (s.startswith("seq<") or s.startswith("Seq<")) and s.endswith(">"):
        inner = s[4:-1].strip()
        return SeqType(parse_ir_type(inner))

    # WhyML `Seq.seq T` or `Seq.seq (T)` or `seq T`
    whyml_seq = re.match(r"^(?:Seq\.seq|seq)\s+(.+)$", s)
    if whyml_seq:
        return SeqType(parse_ir_type(whyml_seq.group(1)))

    return NamedType(s)


def ir_type_to_dict(t: IRType) -> dict[str, Any]:
    if isinstance(t, IntType):
        return {"kind": "int"}
    if isinstance(t, NatType):
        return {"kind": "nat"}
    if isinstance(t, BoolType):
        return {"kind": "bool"}
    if isinstance(t, RealType):
        return {"kind": "real"}
    if isinstance(t, StringType):
        return {"kind": "string"}
    if isinstance(t, SeqType):
        return {"kind": "seq", "element": ir_type_to_dict(t.element)}
    if isinstance(t, TupleType):
        return {"kind": "tuple", "elements": [ir_type_to_dict(el) for el in t.elements]}
    if isinstance(t, NamedType):
        return {"kind": "named", "name": t.name}
    raise TypeError(f"Unsupported IRType: {t!r}")


def ir_type_from_dict(data: dict[str, Any]) -> IRType:
    kind = data.get("kind")
    if kind == "int":
        return IntType()
    if kind == "nat":
        return NatType()
    if kind == "bool":
        return BoolType()
    if kind == "real":
        return RealType()
    if kind == "string":
        return StringType()
    if kind == "seq":
        return SeqType(ir_type_from_dict(data["element"]))
    if kind == "tuple":
        return TupleType(tuple(ir_type_from_dict(el) for el in data["elements"]))
    if kind == "named":
        return NamedType(str(data["name"]))
    raise ValueError(f"Unknown IRType kind: {kind!r}")


def contains_type(t: IRType, target_cls: type[IRType]) -> bool:
    if isinstance(t, target_cls):
        return True
    if isinstance(t, SeqType):
        return contains_type(t.element, target_cls)
    if isinstance(t, TupleType):
        return any(contains_type(el, target_cls) for el in t.elements)
    return False


def format_type_dafny(t: IRType) -> str:
    if isinstance(t, IntType):
        return "int"
    if isinstance(t, NatType):
        return "nat"
    if isinstance(t, BoolType):
        return "bool"
    if isinstance(t, RealType):
        return "real"
    if isinstance(t, StringType):
        return "string"
    if isinstance(t, SeqType):
        return f"seq<{format_type_dafny(t.element)}>"
    if isinstance(t, TupleType):
        return "(" + ", ".join(format_type_dafny(el) for el in t.elements) + ")"
    if isinstance(t, NamedType):
        return t.name
    raise TypeError(f"Unsupported IRType: {t!r}")


def format_type_whyml(t: IRType) -> str:
    if isinstance(t, (IntType, NatType)):
        # WhyML has no built-in `nat`; non-negativity is emitted as requires/ensures.
        return "int"
    if isinstance(t, BoolType):
        return "bool"
    if isinstance(t, RealType):
        return "real"
    if isinstance(t, StringType):
        return "string"
    if isinstance(t, SeqType):
        elem = format_type_whyml(t.element)
        if isinstance(t.element, (SeqType, TupleType)):
            return f"Seq.seq ({elem})"
        return f"Seq.seq {elem}"
    if isinstance(t, TupleType):
        return "(" + ", ".join(format_type_whyml(el) for el in t.elements) + ")"
    if isinstance(t, NamedType):
        return t.name
    raise TypeError(f"Unsupported IRType: {t!r}")


def format_type_verus(t: IRType) -> str:
    if isinstance(t, IntType):
        return "int"
    if isinstance(t, NatType):
        return "nat"
    if isinstance(t, BoolType):
        return "bool"
    if isinstance(t, RealType):
        return "real"
    if isinstance(t, StringType):
        return "Seq<char>"
    if isinstance(t, SeqType):
        return f"Seq<{format_type_verus(t.element)}>"
    if isinstance(t, TupleType):
        return "(" + ", ".join(format_type_verus(el) for el in t.elements) + ")"
    if isinstance(t, NamedType):
        return t.name
    raise TypeError(f"Unsupported IRType: {t!r}")


def format_type_for_backend(t: IRType, target_backend: str) -> str:
    if target_backend == "dafny":
        return format_type_dafny(t)
    if target_backend == "whyml":
        return format_type_whyml(t)
    if target_backend == "verus":
        return format_type_verus(t)
    raise ValueError(f"Unsupported target backend: {target_backend!r}")


# ---------------------------------------------------------------------------
# Structured Contract & Declaration Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class IRParam:
    name: str
    ir_type: IRType

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "type": ir_type_to_dict(self.ir_type)}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> IRParam:
        raw_type = data["type"]
        ir_type = ir_type_from_dict(raw_type) if isinstance(raw_type, dict) else parse_ir_type(str(raw_type))
        return cls(name=str(data["name"]), ir_type=ir_type)


@dataclass(frozen=True)
class IRVariant:
    name: str
    fields: tuple[IRParam, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "fields": [f.to_dict() for f in self.fields]}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> IRVariant:
        return cls(
            name=str(data["name"]),
            fields=tuple(IRParam.from_dict(f) for f in data.get("fields", [])),
        )


@dataclass(frozen=True)
class IRDatatype:
    name: str
    variants: tuple[IRVariant, ...] = ()
    raw_backend_code: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "variants": [v.to_dict() for v in self.variants],
            "raw_backend_code": dict(self.raw_backend_code),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> IRDatatype:
        return cls(
            name=str(data["name"]),
            variants=tuple(IRVariant.from_dict(v) for v in data.get("variants", [])),
            raw_backend_code={str(k): str(v) for k, v in (data.get("raw_backend_code") or {}).items()},
        )


@dataclass(frozen=True)
class IRHelper:
    name: str
    params: tuple[IRParam, ...] = ()
    return_type: IRType | None = None
    body_expr: str | None = None
    raw_backend_code: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "params": [p.to_dict() for p in self.params],
            "return_type": ir_type_to_dict(self.return_type) if self.return_type is not None else None,
            "body_expr": self.body_expr,
            "raw_backend_code": dict(self.raw_backend_code),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> IRHelper:
        ret_raw = data.get("return_type")
        if ret_raw is None:
            ret_type = None
        elif isinstance(ret_raw, dict):
            ret_type = ir_type_from_dict(ret_raw)
        else:
            ret_type = parse_ir_type(str(ret_raw))
        return cls(
            name=str(data["name"]),
            params=tuple(IRParam.from_dict(p) for p in data.get("params", [])),
            return_type=ret_type,
            body_expr=data.get("body_expr"),
            raw_backend_code={str(k): str(v) for k, v in (data.get("raw_backend_code") or {}).items()},
        )


@dataclass(frozen=True)
class IRClause:
    expr: str
    kind: ClauseKind
    label: str | None = None
    backend_overrides: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"expr": self.expr, "kind": self.kind}
        if self.label is not None:
            out["label"] = self.label
        if self.backend_overrides:
            out["backend_overrides"] = dict(self.backend_overrides)
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any], default_kind: ClauseKind = "ensures") -> IRClause:
        return cls(
            expr=str(data["expr"]),
            kind=data.get("kind", default_kind),
            label=data.get("label"),
            backend_overrides={str(k): str(v) for k, v in (data.get("backend_overrides") or {}).items()},
        )


@dataclass(frozen=True)
class SpecIR:
    method_name: str
    params: tuple[IRParam, ...]
    return_name: str
    return_type: IRType
    requires: tuple[IRClause, ...]
    ensures: tuple[IRClause, ...]
    datatypes: tuple[IRDatatype, ...] = ()
    helpers: tuple[IRHelper, ...] = ()
    source_requirement: str | None = None
    format_version: str = IR_FORMAT_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "format_version": self.format_version,
            "method_name": self.method_name,
            "params": [p.to_dict() for p in self.params],
            "return_name": self.return_name,
            "return_type": ir_type_to_dict(self.return_type),
            "requires": [c.to_dict() for c in self.requires],
            "ensures": [c.to_dict() for c in self.ensures],
            "datatypes": [d.to_dict() for d in self.datatypes],
            "helpers": [h.to_dict() for h in self.helpers],
            "source_requirement": self.source_requirement,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SpecIR:
        ret_raw = data["return_type"]
        return_type = ir_type_from_dict(ret_raw) if isinstance(ret_raw, dict) else parse_ir_type(str(ret_raw))
        return cls(
            method_name=str(data["method_name"]),
            params=tuple(IRParam.from_dict(p) for p in data.get("params", [])),
            return_name=str(data["return_name"]),
            return_type=return_type,
            requires=tuple(IRClause.from_dict(c, default_kind="requires") for c in data.get("requires", [])),
            ensures=tuple(IRClause.from_dict(c, default_kind="ensures") for c in data.get("ensures", [])),
            datatypes=tuple(IRDatatype.from_dict(d) for d in data.get("datatypes", [])),
            helpers=tuple(IRHelper.from_dict(h) for h in data.get("helpers", [])),
            source_requirement=data.get("source_requirement"),
            format_version=str(data.get("format_version", IR_FORMAT_VERSION)),
        )

    def content_hash(self) -> str:
        """Return deterministic SHA-256 hex digest of canonical IR JSON."""
        canonical = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Expression Translation (Conservative, Outside String Literals)
# ---------------------------------------------------------------------------


_STRING_SPLIT_RE = re.compile(r'("(?:\\.|[^"\\])*")')
_CARDINALITY_RE = re.compile(r"\|\s*([A-Za-z_][A-Za-z0-9_.\[\]]*)\s*\|")


def _translate_code_segment(seg: str, target_backend: str, *, return_name: str) -> str:
    if target_backend == "dafny":
        return seg

    if target_backend == "verus":
        return _CARDINALITY_RE.sub(r"\1.len()", seg)

    if target_backend == "whyml":
        # Protect multi-character operators before single/double-char replacements.
        s = seg
        # Replace |s| cardinality with (Seq.length s) BEFORE converting `||` -> `\/`.
        s = _CARDINALITY_RE.sub(r"(Seq.length \1)", s)
        placeholders = {
            "<==>": "\x00IFF\x00",
            "==>": "\x00IMP\x00",
            "!=": "\x00NEQ\x00",
            "<=": "\x00LEQ\x00",
            ">=": "\x00GEQ\x00",
            "==": "\x00EQ\x00",
            "&&": "\x00AND\x00",
            "||": "\x00OR\x00",
        }
        for op, tok in placeholders.items():
            s = s.replace(op, tok)
        replacements = {
            "\x00IFF\x00": "<->",
            "\x00IMP\x00": "->",
            "\x00NEQ\x00": "<>",
            "\x00LEQ\x00": "<=",
            "\x00GEQ\x00": ">=",
            "\x00EQ\x00": "=",
            "\x00AND\x00": "/\\",
            "\x00OR\x00": "\\/",
        }
        for tok, whyml_op in replacements.items():
            s = s.replace(tok, whyml_op)
        if return_name and return_name != "result":
            s = re.sub(rf"\b{re.escape(return_name)}\b", "result", s)
        return s

    raise ValueError(f"Unsupported target backend: {target_backend!r}")


def translate_expr(expr: str, target_backend: str, *, return_name: str = "result") -> str:
    """Conservatively translate common contract operators across backends.

    String literals are preserved verbatim. Explicit `IRClause.backend_overrides`
    always take precedence over mechanical translation when lowering.
    """
    if target_backend == "dafny":
        return expr
    parts = _STRING_SPLIT_RE.split(expr)
    out: list[str] = []
    for idx, part in enumerate(parts):
        if idx % 2 == 1:
            out.append(part)
        else:
            out.append(_translate_code_segment(part, target_backend, return_name=return_name))
    return "".join(out)


def _render_clause(clause: IRClause, target_backend: str, *, return_name: str) -> str:
    override = clause.backend_overrides.get(target_backend)
    if override is not None:
        return override
    # Only rewrite return_name in postconditions (`ensures`).
    effective_return = return_name if clause.kind == "ensures" else "result"
    return translate_expr(clause.expr, target_backend, return_name=effective_return)


# ---------------------------------------------------------------------------
# Lossless DraftSpec <-> SpecIR Adapters
# ---------------------------------------------------------------------------


def _extract_raw_backend_code(entry: dict[str, Any]) -> dict[str, str]:
    raw: dict[str, str] = {}
    for key in ("dafny_code", "whyml_code", "verus_code"):
        val = entry.get(key)
        if val:
            raw[key.removesuffix("_code")] = str(val)
    return raw


def spec_ir_from_draft(spec: DraftSpec, *, requirement: str | None = None) -> SpecIR:
    """Convert a legacy `DraftSpec` into a backend-neutral `SpecIR`."""
    params = tuple(IRParam(name=str(p["name"]), ir_type=parse_ir_type(str(p["type"]))) for p in spec.parameters)
    datatypes = tuple(
        IRDatatype(
            name=str(dt.get("name", f"Datatype{idx}")),
            raw_backend_code=_extract_raw_backend_code(dt),
        )
        for idx, dt in enumerate(spec.datatypes)
    )
    helpers = tuple(
        IRHelper(
            name=str(hf["name"]),
            raw_backend_code=_extract_raw_backend_code(hf),
        )
        for hf in spec.helper_functions
    )
    return SpecIR(
        method_name=spec.method_name,
        params=params,
        return_name=spec.return_name,
        return_type=parse_ir_type(spec.return_type),
        requires=tuple(IRClause(expr=r, kind="requires") for r in spec.requires),
        ensures=tuple(IRClause(expr=e, kind="ensures") for e in spec.ensures),
        datatypes=datatypes,
        helpers=helpers,
        source_requirement=requirement,
    )


def draft_from_spec_ir(ir: SpecIR, *, target_backend: str = "dafny") -> DraftSpec:
    """Project a `SpecIR` back into a `DraftSpec` for legacy pipeline consumers."""
    code_key = f"{target_backend}_code"
    datatypes: list[dict[str, Any]] = []
    for dt in ir.datatypes:
        entry: dict[str, Any] = {"name": dt.name}
        code = dt.raw_backend_code.get(target_backend)
        if code is not None:
            entry[code_key] = code
            datatypes.append(entry)
        elif target_backend == "dafny" and dt.variants:
            variants_str = " | ".join(
                v.name
                + (
                    "(" + ", ".join(f"{f.name}: {format_type_dafny(f.ir_type)}" for f in v.fields) + ")"
                    if v.fields
                    else ""
                )
                for v in dt.variants
            )
            entry[code_key] = f"datatype {dt.name} = {variants_str}"
            datatypes.append(entry)

    helpers: list[dict[str, Any]] = []
    for hf in ir.helpers:
        entry = {"name": hf.name}
        code = hf.raw_backend_code.get(target_backend)
        if code is not None:
            entry[code_key] = code
            helpers.append(entry)
        elif target_backend == "dafny" and hf.return_type is not None and hf.body_expr is not None:
            p_str = ", ".join(f"{p.name}: {format_type_dafny(p.ir_type)}" for p in hf.params)
            entry[code_key] = f"function {hf.name}({p_str}): {format_type_dafny(hf.return_type)} {{ {hf.body_expr} }}"
            helpers.append(entry)

    return DraftSpec(
        method_name=ir.method_name,
        parameters=[
            {"name": p.name, "type": format_type_for_backend(p.ir_type, target_backend)} for p in ir.params
        ],
        return_name=ir.return_name,
        return_type=format_type_for_backend(ir.return_type, target_backend),
        requires=[_render_clause(c, target_backend, return_name=ir.return_name) for c in ir.requires],
        ensures=[_render_clause(c, target_backend, return_name=ir.return_name) for c in ir.ensures],
        helper_functions=helpers,
        datatypes=datatypes,
    )


# ---------------------------------------------------------------------------
# Backend Lowerers (Dafny, WhyML, Verus)
# ---------------------------------------------------------------------------


def lower_spec_ir_to_dafny(ir: SpecIR) -> str:
    """Lower a `SpecIR` into syntactically valid Dafny contract text (no body)."""
    lines: list[str] = []
    for dt in ir.datatypes:
        raw = dt.raw_backend_code.get("dafny")
        if raw:
            lines.append(raw.rstrip())
            lines.append("")
        elif dt.variants:
            variants_str = " | ".join(
                v.name
                + (
                    "(" + ", ".join(f"{f.name}: {format_type_dafny(f.ir_type)}" for f in v.fields) + ")"
                    if v.fields
                    else ""
                )
                for v in dt.variants
            )
            lines.append(f"datatype {dt.name} = {variants_str}")
            lines.append("")

    for hf in ir.helpers:
        raw = hf.raw_backend_code.get("dafny")
        if raw:
            lines.append(raw.rstrip())
            lines.append("")
        elif hf.return_type is not None and hf.body_expr is not None:
            p_str = ", ".join(f"{p.name}: {format_type_dafny(p.ir_type)}" for p in hf.params)
            lines.append(f"function {hf.name}({p_str}): {format_type_dafny(hf.return_type)} {{ {hf.body_expr} }}")
            lines.append("")

    params = ", ".join(f"{p.name}: {format_type_dafny(p.ir_type)}" for p in ir.params)
    lines.append(
        f"method {ir.method_name}({params}) returns ({ir.return_name}: {format_type_dafny(ir.return_type)})"
    )
    for c in ir.requires:
        lines.append(f"  requires {_render_clause(c, 'dafny', return_name=ir.return_name)}")
    for c in ir.ensures:
        lines.append(f"  ensures {_render_clause(c, 'dafny', return_name=ir.return_name)}")
    lines.append("{")
    lines.append("  // implementation goes here -- stage [6], not this stage")
    lines.append("}")
    return "\n".join(lines)


def _uses_seq_type(ir: SpecIR) -> bool:
    if contains_type(ir.return_type, SeqType):
        return True
    if any(contains_type(p.ir_type, SeqType) for p in ir.params):
        return True
    for hf in ir.helpers:
        if hf.return_type is not None and contains_type(hf.return_type, SeqType):
            return True
        if any(contains_type(p.ir_type, SeqType) for p in hf.params):
            return True
    return False


def _norm_clause(text: str) -> str:
    return " ".join(text.split())


def lower_spec_ir_to_whyml(ir: SpecIR) -> str:
    """Lower a `SpecIR` into WhyML module contract text (no real implementation)."""
    module_name = ir.method_name[0].upper() + ir.method_name[1:]
    lines: list[str] = [f"module {module_name}", "", "  use int.Int"]
    if _uses_seq_type(ir):
        lines.append("  use seq.Seq")
    lines.append("")

    for dt in ir.datatypes:
        raw = dt.raw_backend_code.get("whyml")
        if raw:
            for line in raw.rstrip().splitlines():
                lines.append(f"  {line}")
            lines.append("")
        elif dt.variants:
            lines.append(f"  type {dt.name[0].lower() + dt.name[1:]} =")
            for v in dt.variants:
                if v.fields:
                    field_types = " ".join(format_type_whyml(f.ir_type) for f in v.fields)
                    lines.append(f"    | {v.name} {field_types}")
                else:
                    lines.append(f"    | {v.name}")
            lines.append("")

    for hf in ir.helpers:
        raw = hf.raw_backend_code.get("whyml")
        if raw:
            for line in raw.rstrip().splitlines():
                lines.append(f"  {line}")
            lines.append("")
        elif hf.return_type is not None and hf.body_expr is not None:
            p_str = " ".join(f"({p.name}: {format_type_whyml(p.ir_type)})" for p in hf.params)
            body = translate_expr(hf.body_expr, "whyml")
            lines.append(f"  let function {hf.name} {p_str} : {format_type_whyml(hf.return_type)} = {body}")
            lines.append("")

    params = " ".join(f"({p.name}: {format_type_whyml(p.ir_type)})" for p in ir.params)
    ret_type = format_type_whyml(ir.return_type)
    lines.append(f"  let function {ir.method_name} {params} : {ret_type}")

    req_clauses = [_render_clause(c, "whyml", return_name=ir.return_name) for c in ir.requires]
    req_seen = {_norm_clause(r) for r in req_clauses}
    for p in ir.params:
        if isinstance(p.ir_type, NatType):
            nat_req = f"{p.name} >= 0"
            if _norm_clause(nat_req) not in req_seen:
                req_clauses.insert(0, nat_req)
                req_seen.add(_norm_clause(nat_req))

    ens_clauses = [_render_clause(c, "whyml", return_name=ir.return_name) for c in ir.ensures]
    ens_seen = {_norm_clause(e) for e in ens_clauses}
    if isinstance(ir.return_type, NatType):
        nat_ens = "result >= 0"
        if _norm_clause(nat_ens) not in ens_seen:
            ens_clauses.insert(0, nat_ens)
            ens_seen.add(_norm_clause(nat_ens))

    for r in req_clauses:
        lines.append(f"    requires {{ {r} }}")
    for e in ens_clauses:
        lines.append(f"    ensures  {{ {e} }}")
    lines.append(f"  = any {ret_type}")
    lines.append("")
    lines.append("end")
    return "\n".join(lines)


def _to_snake_case(name: str) -> str:
    s1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s1).lower()


def lower_spec_ir_to_verus(ir: SpecIR) -> str:
    """Lower a `SpecIR` into a Verus `verus! { ... }` contract skeleton."""
    lines: list[str] = ["use vstd::prelude::*;", "", "verus! {"]

    for dt in ir.datatypes:
        raw = dt.raw_backend_code.get("verus")
        if raw:
            for line in raw.rstrip().splitlines():
                lines.append(f"    {line}")
            lines.append("")
        elif dt.variants:
            lines.append(f"    pub enum {dt.name} {{")
            for v in dt.variants:
                if v.fields:
                    f_str = ", ".join(f"{f.name}: {format_type_verus(f.ir_type)}" for f in v.fields)
                    lines.append(f"        {v.name} {{ {f_str} }},")
                else:
                    lines.append(f"        {v.name},")
            lines.append("    }")
            lines.append("")

    for hf in ir.helpers:
        raw = hf.raw_backend_code.get("verus")
        if raw:
            for line in raw.rstrip().splitlines():
                lines.append(f"    {line}")
            lines.append("")
        elif hf.return_type is not None and hf.body_expr is not None:
            p_str = ", ".join(f"{p.name}: {format_type_verus(p.ir_type)}" for p in hf.params)
            body = translate_expr(hf.body_expr, "verus")
            lines.append(f"    pub open spec fn {hf.name}({p_str}) -> {format_type_verus(hf.return_type)} {{")
            lines.append(f"        {body}")
            lines.append("    }")
            lines.append("")

    fn_name = _to_snake_case(ir.method_name)
    params = ", ".join(f"{p.name}: {format_type_verus(p.ir_type)}" for p in ir.params)
    ret_type = format_type_verus(ir.return_type)
    lines.append(f"    pub fn {fn_name}({params}) -> ({ir.return_name}: {ret_type})")

    req_clauses = [_render_clause(c, "verus", return_name=ir.return_name) for c in ir.requires]
    if req_clauses:
        lines.append("        requires")
        for idx, r in enumerate(req_clauses):
            suffix = "," if idx < len(req_clauses) - 1 else ""
            lines.append(f"            {r}{suffix}")

    ens_clauses = [_render_clause(c, "verus", return_name=ir.return_name) for c in ir.ensures]
    if ens_clauses:
        lines.append("        ensures")
        for idx, e in enumerate(ens_clauses):
            suffix = "," if idx < len(ens_clauses) - 1 else ""
            lines.append(f"            {e}{suffix}")

    lines.append("    {")
    lines.append("        // implementation goes here -- stage [6], not this stage")
    lines.append("        unimplemented!()")
    lines.append("    }")
    lines.append("}")
    return "\n".join(lines)
