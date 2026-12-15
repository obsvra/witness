"""Mechanical contract binding between locked specs (`specs/<Name>.locked.json`)
and Dafny implementations (`src/<name>.dfy`).

Prevents Stage 7 (`verify`, `verify --all`), `build`, and `bundle` from reporting
``VERIFIED`` or shipping artifacts when the `.dfy` contract silently drifted
from the human-confirmed locked specification (weakened ensures, added requires,
modified helper function bodies, altered datatypes, or changed signatures).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from witness.lock import LockedSpec

_TOP_DECL_KEYWORDS = ("datatype", "function", "predicate", "lemma", "method", "ghost", "class", "module", "include")
_TOP_DECL_BOUNDARY_RE = re.compile(
    r"(?:^|\n)\s*(?:" + "|".join(_TOP_DECL_KEYWORDS) + r")\b",
)


@dataclass(frozen=True)
class ContractBindResult:
    matched: bool
    violations: list[str] = field(default_factory=list)


def strip_dafny_comments(source: str) -> str:
    """Strip `//` and nested `/* ... */` Dafny comments while preserving strings/chars."""
    out: list[str] = []
    i = 0
    n = len(source)
    block_depth = 0
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                out.extend((" ", " "))
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                out.extend((" ", " "))
                i += 2
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
            continue

        if ch == "/" and nxt == "/":
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
        elif ch == "/" and nxt == "*":
            block_depth = 1
            out.extend((" ", " "))
            i += 2
        elif ch == "@" and nxt == '"':
            out.extend((ch, nxt))
            i += 2
            while i < n:
                c = source[i]
                out.append(c)
                if c == '"' and i + 1 < n and source[i + 1] == '"':
                    out.append(source[i + 1])
                    i += 2
                elif c == '"':
                    i += 1
                    break
                else:
                    i += 1
        elif ch == "'" and (i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_")):
            j = i + 1
            closed = False
            while j < n and source[j] != "\n" and (j - i) <= 10:
                if source[j] == "\\" and j + 1 < n and source[j + 1] != "\n":
                    j += 2
                    continue
                if source[j] == "'":
                    closed = True
                    j += 1
                    break
                j += 1
            if closed:
                out.append(source[i:j])
                i = j
            else:
                out.append(ch)
                i += 1
        elif ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                c = source[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(source[i + 1])
                    i += 2
                elif c == '"':
                    i += 1
                    break
                else:
                    i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _norm_ws(text: str) -> str:
    s = " ".join(text.split()).strip().rstrip(";").strip()
    s = re.sub(r"\(\s+", "(", s)
    s = re.sub(r"\s+\)", ")", s)
    s = re.sub(r"\[\s+", "[", s)
    s = re.sub(r"\s+\]", "]", s)
    s = re.sub(r"\s*,\s*", ", ", s)
    return s


def _norm_type(type_str: str) -> str:
    s = " ".join(type_str.split()).strip()
    s = re.sub(r"\s*([<>(),])\s*", r"\1", s)
    return s.replace(",", ", ")


def _extract_balanced(text: str, open_idx: int, open_ch: str, close_ch: str) -> tuple[str, int]:
    depth = 0
    for i in range(open_idx, len(text)):
        c = text[i]
        if c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i], i
    raise ValueError(f"Unbalanced {open_ch}{close_ch} starting at {open_idx}")


def _split_top_level_commas(text: str) -> list[str]:
    parts: list[str] = []
    depth_paren = 0
    depth_angle = 0
    depth_bracket = 0
    start = 0
    for i, c in enumerate(text):
        if c == "(":
            depth_paren += 1
        elif c == ")":
            depth_paren = max(0, depth_paren - 1)
        elif c == "<":
            depth_angle += 1
        elif c == ">":
            depth_angle = max(0, depth_angle - 1)
        elif c == "[":
            depth_bracket += 1
        elif c == "]":
            depth_bracket = max(0, depth_bracket - 1)
        elif c == "," and depth_paren == 0 and depth_angle == 0 and depth_bracket == 0:
            chunk = text[start:i].strip()
            if chunk:
                parts.append(chunk)
            start = i + 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_params(raw_params: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for item in _split_top_level_commas(raw_params):
        if ":" not in item:
            continue
        name, dtype = item.split(":", 1)
        out.append((name.strip(), _norm_type(dtype)))
    return out


def _extract_datatypes(clean_src: str) -> dict[str, str]:
    found: dict[str, str] = {}
    dt_re = re.compile(r"(?:^|\n)\s*datatype\s+([A-Za-z_][A-Za-z0-9_']*)\s*=")
    for m in dt_re.finditer(clean_src):
        name = m.group(1)
        start = m.start()
        if clean_src[start] == "\n":
            start += 1
        nxt = _TOP_DECL_BOUNDARY_RE.search(clean_src, m.end())
        end = nxt.start() if nxt else len(clean_src)
        found[name] = _norm_ws(clean_src[start:end])
    return found


def _extract_functions(clean_src: str) -> dict[str, str]:
    found: dict[str, str] = {}
    fn_re = re.compile(
        r"(?:^|\n)\s*(?:ghost\s+)?(?:function|predicate)(?:\s+method)?\s+(?:\{[^}]*\}\s*)*([A-Za-z_][A-Za-z0-9_']*)\s*\(",
    )
    for m in fn_re.finditer(clean_src):
        name = m.group(1)
        start = m.start()
        if clean_src[start] == "\n":
            start += 1
        # Advance past parameter list `(...)` first.
        _, close_p = _extract_balanced(clean_src, m.end() - 1, "(", ")")
        cursor = close_p + 1
        nxt_decl = _TOP_DECL_BOUNDARY_RE.search(clean_src, cursor)
        bound = nxt_decl.start() if nxt_decl else len(clean_src)
        # Find body opening `{` (skipping attribute `{:...}` blocks if any).
        body_open = -1
        scan = cursor
        while scan < bound:
            idx = clean_src.find("{", scan, bound)
            if idx == -1:
                break
            if idx + 1 < len(clean_src) and clean_src[idx + 1] == ":":
                _, close_attr = _extract_balanced(clean_src, idx, "{", "}")
                scan = close_attr + 1
                continue
            body_open = idx
            break
        if body_open != -1:
            _, body_close = _extract_balanced(clean_src, body_open, "{", "}")
            end = body_close + 1
        else:
            end = bound
        found[name] = _norm_ws(clean_src[start:end])
    return found


def _find_body_brace(clean_src: str, start: int, end_bound: int) -> int:
    scan = start
    while scan < end_bound:
        idx = clean_src.find("{", scan, end_bound)
        if idx == -1:
            return -1
        if idx + 1 < len(clean_src) and clean_src[idx + 1] == ":":
            _, close_attr = _extract_balanced(clean_src, idx, "{", "}")
            scan = close_attr + 1
            continue
        return idx
    return -1


_CLAUSE_START_RE = re.compile(r"^\s*(requires|ensures|modifies|reads|decreases)\b(.*)$")


def _extract_methods(clean_src: str) -> dict[str, dict]:
    methods: dict[str, dict] = {}
    method_re = re.compile(
        r"(?:^|\n)\s*method\s+(?:\{[^}]*\}\s*)*([A-Za-z_][A-Za-z0-9_']*)\s*\(",
    )
    for m in method_re.finditer(clean_src):
        name = m.group(1)
        params_raw, close_p = _extract_balanced(clean_src, m.end() - 1, "(", ")")
        params = _parse_params(params_raw)
        cursor = close_p + 1
        rest = clean_src[cursor:]
        returns: list[tuple[str, str]] = []
        ret_m = re.match(r"\s*returns\s*\(", rest)
        if ret_m:
            ret_open = cursor + ret_m.end() - 1
            ret_raw, close_r = _extract_balanced(clean_src, ret_open, "(", ")")
            returns = _parse_params(ret_raw)
            cursor = close_r + 1

        nxt_decl = _TOP_DECL_BOUNDARY_RE.search(clean_src, cursor)
        bound = nxt_decl.start() if nxt_decl else len(clean_src)
        body_open = _find_body_brace(clean_src, cursor, bound)
        spec_section = clean_src[cursor:body_open] if body_open != -1 else clean_src[cursor:bound]

        requires: list[str] = []
        ensures: list[str] = []
        current_kind: str | None = None
        buf: list[str] = []

        def _flush() -> None:
            nonlocal current_kind, buf
            if current_kind and buf:
                joined = _norm_ws(" ".join(buf))
                if current_kind == "requires" and joined:
                    requires.append(joined)
                elif current_kind == "ensures" and joined:
                    ensures.append(joined)
            current_kind = None
            buf = []

        for raw_line in spec_section.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            cm = _CLAUSE_START_RE.match(line)
            if cm:
                _flush()
                kw, expr = cm.group(1), cm.group(2).strip()
                if kw in ("requires", "ensures"):
                    current_kind = kw
                    buf = [expr] if expr else []
                else:
                    current_kind = None
                    buf = []
            elif current_kind is not None:
                buf.append(line)
        _flush()

        methods[name] = {
            "params": params,
            "returns": returns,
            "requires": requires,
            "ensures": ensures,
        }
    return methods


def _normalize_tuple_return_ensures(
    lock_returns: list[tuple[str, str]],
    impl_returns: list[tuple[str, str]],
    lock_ensures: list[str],
) -> tuple[bool, list[str]]:
    """Allow locked single tuple return `(r: (T0, T1))` to match multi-return `(r0: T0, r1: T1)`."""
    if len(lock_returns) != 1 or len(impl_returns) <= 1:
        return False, lock_ensures
    ret_name, ret_type = lock_returns[0]
    if not (ret_type.startswith("(") and ret_type.endswith(")")):
        return False, lock_ensures
    tuple_types = [_norm_type(t) for t in _split_top_level_commas(ret_type[1:-1])]
    if tuple_types != [_norm_type(t) for _, t in impl_returns]:
        return False, lock_ensures

    rewritten: list[str] = []
    for clause in lock_ensures:
        c = clause
        for idx, (impl_rname, _) in enumerate(impl_returns):
            c = re.sub(rf"\b{re.escape(ret_name)}\.{idx}\b", impl_rname, c)
        rewritten.append(_norm_ws(c))
    return True, rewritten


def check_contract_binding(dfy_source: str, locked: LockedSpec) -> ContractBindResult:
    """Verify `dfy_source` faithfully implements the contract in `locked.spec_text`."""
    clean_impl = strip_dafny_comments(dfy_source)
    clean_lock = strip_dafny_comments(locked.spec_text)
    violations: list[str] = []

    lock_dts = _extract_datatypes(clean_lock)
    impl_dts = _extract_datatypes(clean_impl)
    for dt_name, dt_decl in lock_dts.items():
        if dt_name not in impl_dts:
            violations.append(f"Missing locked datatype `{dt_name}` in implementation.")
        elif impl_dts[dt_name] != dt_decl:
            violations.append(f"Datatype `{dt_name}` drifted from locked specification.")

    lock_fns = _extract_functions(clean_lock)
    impl_fns = _extract_functions(clean_impl)
    for fn_name, fn_decl in lock_fns.items():
        if fn_name not in impl_fns:
            violations.append(f"Missing locked helper function `{fn_name}` in implementation.")
        elif impl_fns[fn_name] != fn_decl:
            violations.append(f"Helper function `{fn_name}` drifted from locked specification.")

    lock_methods = _extract_methods(clean_lock)
    impl_methods = _extract_methods(clean_impl)
    if locked.method_name not in lock_methods:
        violations.append(f"Locked spec missing expected method `{locked.method_name}`.")
    for m_name, l_meta in lock_methods.items():
        if m_name not in impl_methods:
            violations.append(f"Missing locked method `{m_name}` in implementation.")
            continue
        i_meta = impl_methods[m_name]
        if l_meta["params"] != i_meta["params"]:
            violations.append(
                f"Input parameters for `{m_name}` do not match locked spec "
                f"(locked={l_meta['params']}, impl={i_meta['params']})."
            )

        l_rets = l_meta["returns"]
        i_rets = i_meta["returns"]
        l_ens = l_meta["ensures"]
        if l_rets != i_rets:
            ok_tuple, normalized_ens = _normalize_tuple_return_ensures(l_rets, i_rets, l_ens)
            if ok_tuple:
                l_ens = normalized_ens
            else:
                violations.append(
                    f"Return signature for `{m_name}` does not match locked spec "
                    f"(locked={l_rets}, impl={i_rets})."
                )

        if set(l_meta["requires"]) != set(i_meta["requires"]):
            violations.append(
                f"`requires` clauses for `{m_name}` drifted from locked spec "
                f"(locked={l_meta['requires']}, impl={i_meta['requires']})."
            )

        missing_ens = [e for e in l_ens if e not in set(i_meta["ensures"])]
        if missing_ens:
            violations.append(
                f"Missing/weakened `ensures` clause(s) for `{m_name}` compared to locked spec: {missing_ens}"
            )

    return ContractBindResult(matched=not violations, violations=violations)
