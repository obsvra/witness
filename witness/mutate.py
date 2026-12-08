"""W-2: Deterministic Spec-Strength & Testimony Mutation Analysis.

Evaluates two complementary, mechanically verified mutation metrics without LLM calls:
  - Mode A (`impl` — Spec Tightness): Mutates the verified implementation body and checks
    which mutants still satisfy `requires` / `ensures` via `dafny verify`. Surviving
    mutants are checked via Z3 (`method WitnessDistinguish`) to prove `EQUIVALENT`
    (excluded from score) or extract a concrete distinguishing input `(orig != mut)`.
  - Mode B (`spec` — Testimony Coverage): Mutates `requires` / `ensures` boundaries and
    clauses against the confirmed examples (`confirmations[]` in `specs/<Name>.locked.json`).
    Mutated specs that still agree with every confirmed example are checked via Z3 to
    eliminate equivalent rewrites and synthesize concrete unconfirmed boundary witnesses.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from witness.build import parse_primary_signature
from witness.bundle import _extract_balanced_parens, _parse_method_details
from witness.critique import Finding
from witness.lock import load_locked_spec
from witness.sanity_gate import DEFAULT_DAFNY_PATH
from witness.symbolic_critique import parse_dafny_counterexample

DEFAULT_MUTANT_TIMEOUT_SECONDS = 20
DEFAULT_MAX_MUTANTS = 24
DEFAULT_MUTATION_WORKERS = 4

_ASSIGN_FIELD_EQ_RE = re.compile(r"(?<![=!<>:])(\b[A-Za-z_][A-Za-z0-9_']*\b)\s*=(?!=)")
_QUALIFIED_CTOR_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\.\1\(")
_PROOF_ONLY_LINE_RE = re.compile(r"^\s*(?:invariant|decreases|assert|lemma|calc|reads|modifies)\b")
_ELSE_IF_OR_ELSE_RE = re.compile(r"\bif\s+([^{]+?)\s*\{")
_WORD_RETURN_RE = re.compile(r"\breturn\b")

_RELATIONAL_SWAPS = (
    ("<=", "<"),
    (">=", ">"),
    ("<", "<="),
    (">", ">="),
    ("==", "!="),
    ("!=", "=="),
)
_BOOL_SWAPS = (
    ("true", "false"),
    ("false", "true"),
)
_ARITH_SWAPS = (
    ("+", "-"),
    ("-", "+"),
)


@dataclass(frozen=True)
class MutantCase:
    mutant_id: str
    mode: str  # "impl" | "spec"
    operator: str
    location: str
    original_snippet: str
    mutated_snippet: str
    status: str  # "KILLED" | "SURVIVED" | "EQUIVALENT" | "INCONCLUSIVE"
    detail: str
    distinguishing_inputs: dict[str, str] = field(default_factory=dict)
    original_output: str | None = None
    mutant_output: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "mutant_id": self.mutant_id,
            "mode": self.mode,
            "operator": self.operator,
            "location": self.location,
            "original_snippet": self.original_snippet,
            "mutated_snippet": self.mutated_snippet,
            "status": self.status,
            "detail": self.detail,
            "distinguishing_inputs": dict(self.distinguishing_inputs),
            "original_output": self.original_output,
            "mutant_output": self.mutant_output,
        }


@dataclass(frozen=True)
class ModeSummary:
    mode: str  # "impl" | "spec"
    total: int
    killed: int
    survived: int
    equivalent: int
    inconclusive: int
    score: float | None
    mutants: list[MutantCase] = field(default_factory=list)
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "total": self.total,
            "killed": self.killed,
            "survived": self.survived,
            "equivalent": self.equivalent,
            "inconclusive": self.inconclusive,
            "score": round(self.score, 4) if self.score is not None else None,
            "note": self.note,
            "survivors": [m.to_dict() for m in self.mutants if m.status == "SURVIVED"],
        }


@dataclass(frozen=True)
class MutationReport:
    method_name: str
    source_file: str
    impl_summary: ModeSummary | None = None
    spec_summary: ModeSummary | None = None
    elapsed_seconds: float = 0.0

    def to_dict(self, *, include_all_mutants: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {
            "method_name": self.method_name,
            "source_file": self.source_file,
            "elapsed_seconds": round(self.elapsed_seconds, 2),
        }
        if self.impl_summary is not None:
            d = self.impl_summary.to_dict()
            if include_all_mutants:
                d["mutants"] = [m.to_dict() for m in self.impl_summary.mutants]
            out["spec_tightness"] = d
        if self.spec_summary is not None:
            d = self.spec_summary.to_dict()
            if include_all_mutants:
                d["mutants"] = [m.to_dict() for m in self.spec_summary.mutants]
            out["testimony_coverage"] = d
        return out

    def to_findings(self) -> list[Finding]:
        """Convert surviving mutants from both modes into confirmation-ready Findings."""
        findings: list[Finding] = []
        for summary in (self.impl_summary, self.spec_summary):
            if summary is None:
                continue
            for m in summary.mutants:
                if m.status != "SURVIVED":
                    continue
                if m.mode == "impl":
                    concern = (
                        f"Spec allows alternative behavior (`{m.original_snippet}` vs `{m.mutated_snippet}` "
                        f"at {m.location})"
                    )
                    if m.original_output is not None and m.mutant_output is not None:
                        concern += f": returns {m.original_output} vs {m.mutant_output}."
                    out_val = m.mutant_output or m.original_output
                    cat = "A"
                else:
                    concern = (
                        f"Boundary `{m.original_snippet}` vs `{m.mutated_snippet}` ({m.location}) was not pinned down "
                        f"by your previously confirmed examples."
                    )
                    out_val = m.original_output
                    cat = "B"
                findings.append(
                    Finding(
                        category=cat,
                        inputs=dict(m.distinguishing_inputs),
                        output=out_val,
                        spec_justification=m.detail,
                        human_concern=concern,
                        severity="substantive",
                        gate_passed=True,
                        gate_detail=f"W-2 {m.mode} survivor ({m.operator})",
                    )
                )
        return findings


def _dafny_bin(dafny_bin: Path | str | None = None) -> Path:
    return Path(dafny_bin or os.environ.get("WITNESS_DAFNY_PATH") or DEFAULT_DAFNY_PATH)


def _run_dafny_text(
    dfy_source: str,
    *,
    dafny_bin: Path,
    extract_counterexample: bool = False,
    timeout: int = DEFAULT_MUTANT_TIMEOUT_SECONDS,
) -> tuple[bool, int, str]:
    cmd = [str(dafny_bin), "verify"]
    if extract_counterexample:
        cmd.append("--extract-counterexample")
    with tempfile.TemporaryDirectory(prefix="witness_mut_") as tmp:
        dfy_path = Path(tmp) / "mutant.dfy"
        dfy_path.write_text(dfy_source, encoding="utf-8")
        cmd.append(str(dfy_path))
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return False, -1, "TimeoutExpired during Dafny verification"
    return proc.returncode == 0, proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def _build_code_mask(text: str) -> list[bool]:
    """Return True for character indices in real Dafny code (False inside comments/strings)."""
    n = len(text)
    mask = [True] * n
    i = 0
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            end = text.find("\n", i)
            if end == -1:
                end = n
            for j in range(i, end):
                mask[j] = False
            i = end
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            end = n if end == -1 else end + 2
            for j in range(i, end):
                mask[j] = False
            i = end
            continue
        if ch in ('"', "'"):
            quote = ch
            mask[i] = False
            i += 1
            while i < n:
                mask[i] = False
                if text[i] == "\\" and i + 1 < n:
                    i += 1
                    mask[i] = False
                elif text[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        i += 1
    return mask


def _find_method_spans(dfy_source: str, method_name: str) -> tuple[int, int, int]:
    """Return `(method_start, open_brace_idx, close_brace_idx)` for `method_name`."""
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
    ret_match = re.match(r"\s*returns\s*\(", rest)
    if ret_match:
        ret_open = cursor + ret_match.end() - 1
        _, ret_close = _extract_balanced_parens(dfy_source, ret_open)
        cursor = ret_close + 1

    # Walk forward past header clauses until top-level `{` starts the method body.
    n = len(dfy_source)
    mask = _build_code_mask(dfy_source)
    paren_depth = 0
    open_brace = -1
    i = cursor
    while i < n:
        if mask[i]:
            ch = dfy_source[i]
            if ch in "(":
                paren_depth += 1
            elif ch == ")":
                paren_depth = max(0, paren_depth - 1)
            elif ch == "{" and paren_depth == 0:
                # Skip `{:attribute}` annotations in the method header.
                if i + 1 < n and dfy_source[i + 1] == ":":
                    close_attr = dfy_source.find("}", i + 2)
                    if close_attr != -1:
                        i = close_attr + 1
                        continue
                open_brace = i
                break
        i += 1

    if open_brace == -1:
        raise ValueError(f"Method {method_name!r} has no body block")

    depth = 0
    close_brace = -1
    for i in range(open_brace, n):
        if not mask[i]:
            continue
        ch = dfy_source[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                close_brace = i
                break

    if close_brace == -1:
        raise ValueError(f"Unclosed body brace for method {method_name!r}")
    return m.start(), open_brace, close_brace


def _normalize_ce_value(expr: str) -> str:
    s = expr.strip()
    if s.startswith("(") and s.endswith(")") and len(s) >= 3:
        inner = s[1:-1].strip()
        if re.fullmatch(r"-?\d+", inner):
            s = inner
    # Dafny 4.11 prints record values as `LedgerState.LedgerState(...)`.
    return _QUALIFIED_CTOR_RE.sub(r"\1(", s)


def _normalize_dafny_literal(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    s = str(value).strip()
    s = _ASSIGN_FIELD_EQ_RE.sub(r"\1 := ", s)
    return s


def _split_top_level_csv(raw: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    in_str: str | None = None
    buf: list[str] = []
    i = 0
    while i < len(raw):
        ch = raw[i]
        if in_str:
            buf.append(ch)
            if ch == "\\" and i + 1 < len(raw):
                i += 1
                buf.append(raw[i])
            elif ch == in_str:
                in_str = None
        else:
            if ch in ('"', "'"):
                in_str = ch
                buf.append(ch)
            elif ch in "([<":
                depth += 1
                buf.append(ch)
            elif ch in ")]>":
                depth = max(0, depth - 1)
                buf.append(ch)
            elif ch == "," and depth == 0:
                parts.append("".join(buf).strip())
                buf = []
                i += 1
                continue
            else:
                buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_distinguish_counterexample(
    raw_output: str,
    param_types: dict[str, str],
    extra_vars: dict[str, str] | None = None,
) -> tuple[dict[str, str], dict[str, str]]:
    """Extract parameter bindings (from `initial state:`) and final-state extra vars."""
    initial_raw = parse_dafny_counterexample(raw_output, param_types)
    params_clean = {k: _normalize_ce_value(v) for k, v in initial_raw.items()}
    extras_clean: dict[str, str] = {}
    if not extra_vars:
        return params_clean, extras_clean

    # Scan later `assume ...;` state snapshots in reverse to grab the final failing values.
    assume_lines = [
        line.strip()
        for line in raw_output.splitlines()
        if line.strip().startswith("assume ")
    ]
    for assume_line in reversed(assume_lines):
        fake_block = "initial state:\n" + assume_line + "\n|\n"
        parsed = parse_dafny_counterexample(fake_block, extra_vars)
        for k, v in parsed.items():
            if k not in extras_clean:
                extras_clean[k] = _normalize_ce_value(v)
        if len(extras_clean) == len(extra_vars):
            break
    return params_clean, extras_clean


def _snippet_context(text: str, start: int, end: int) -> tuple[int, str]:
    line_num = text.count("\n", 0, start) + 1
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end == -1:
        line_end = len(text)
    return line_num, text[line_start:line_end].strip()


def _generate_expr_mutations(
    text: str,
    start_offset: int,
    end_offset: int,
    *,
    mode: str,
    location_prefix: str,
) -> list[dict[str, Any]]:
    """Generate prioritized mutations within `text[start_offset:end_offset]`."""
    region = text[start_offset:end_offset]
    mask = _build_code_mask(region)

    # Mask proof-only lines (loop invariants, assertions, decreases) in impl mode.
    if mode == "impl":
        pos = 0
        for line in region.splitlines(keepends=True):
            if _PROOF_ONLY_LINE_RE.match(line):
                for j in range(pos, min(pos + len(line), len(mask))):
                    mask[j] = False
            pos += len(line)

    candidates: list[dict[str, Any]] = []
    seen_texts: set[str] = set()

    def _add(priority: int, operator: str, rel_s: int, rel_e: int, replacement: str) -> None:
        new_region = region[:rel_s] + replacement + region[rel_e:]
        if new_region == region or new_region in seen_texts:
            return
        seen_texts.add(new_region)
        line_num, orig_line = _snippet_context(text, start_offset + rel_s, start_offset + rel_e)
        mut_text = text[:start_offset] + new_region + text[end_offset:]
        _, mut_line = _snippet_context(mut_text, start_offset + rel_s, start_offset + rel_s + len(replacement))
        candidates.append(
            {
                "priority": priority,
                "operator": operator,
                "location": f"{location_prefix}L{line_num}" if location_prefix else f"line {line_num}",
                "original_snippet": orig_line,
                "mutated_snippet": mut_line,
                "mutated_region": new_region,
            }
        )

    # 1. Relational operator flips (skip `<==>` / `==>` / `:=`).
    i = 0
    n = len(region)
    while i < n:
        if not mask[i]:
            i += 1
            continue
        if region.startswith("==>", i) or region.startswith("<==>", i) or region.startswith(":=", i):
            i += 3 if region.startswith("==>", i) else 4 if region.startswith("<==>", i) else 2
            continue
        matched = False
        for old, new in _RELATIONAL_SWAPS:
            if region.startswith(old, i):
                # Skip `<` / `>` inside type arguments `seq<nat>`.
                prev_c = region[i - 1] if i > 0 else " "
                next_c = region[i + len(old)] if i + len(old) < n else " "
                if old in ("<", ">"):
                    if prev_c == "=" or next_c == "=":
                        continue
                    if old == "<" and prev_c.isalnum():
                        continue
                    if old == ">" and (prev_c.isalnum() or prev_c == ">"):
                        continue
                rel_prio = 2 if old in ("==", "!=") else 0
                _add(rel_prio, "relational_flip", i, i + len(old), new)
                i += len(old)
                matched = True
                break
        if not matched:
            i += 1

    # 2. Numeric constants (`k` -> `k - 1`, `k + 1`). Prioritize non-0/1 thresholds first.
    for m in re.finditer(r"(?<![A-Za-z0-9_.])(-?\d+)(?![A-Za-z0-9_])", region):
        s, e = m.start(), m.end()
        if not all(mask[k] for k in range(s, e)):
            continue
        val = int(m.group(1))
        # Skip sequence indices like `s[0]` when mutating.
        prev_nonspace = region[:s].rstrip()[-1:]
        next_nonspace = region[e:].lstrip()[:1]
        if prev_nonspace == "[" and next_nonspace == "]":
            continue
        prio = 1 if abs(val) >= 2 else 3
        for delta in (-1, 1):
            shifted = val + delta
            # Never synthesize negative literals where grammar started with non-negative `0` in `nat` index.
            _add(prio, "const_shift", s, e, str(shifted))

    # 3. Boolean flips (impl mode only, priority 2).
    if mode == "impl":
        for m in re.finditer(r"\b(true|false)\b", region):
            s, e = m.start(), m.end()
            if all(mask[k] for k in range(s, e)):
                repl = "false" if m.group(1) == "true" else "true"
                _add(2, "bool_flip", s, e, repl)

    # 4. Arithmetic operator swaps `+` <-> `-` (impl mode, priority 3).
    if mode == "impl":
        for idx, ch in enumerate(region):
            if not mask[idx] or ch not in ("+", "-"):
                continue
            prev_c = region[idx - 1] if idx > 0 else " "
            next_c = region[idx + 1] if idx + 1 < n else " "
            # Skip unary signs like `-1500` or `->` arrows.
            if ch == "-" and (next_c.isdigit() or next_c == ">"):
                continue
            if prev_c != " " or next_c != " ":
                continue
            # Avoid sequence concatenation `xs + [next]`.
            if ch == "+" and region[idx + 1 :].lstrip().startswith("["):
                continue
            _add(3, "arith_swap", idx, idx + 1, "-" if ch == "+" else "+")

    candidates.sort(key=lambda c: c["priority"])
    return candidates


def _classify_impl_failure(raw_output: str, returncode: int) -> tuple[str, str]:
    if returncode == -1 or "TimeoutExpired" in raw_output:
        return "INCONCLUSIVE", "Mutant timed out during verification."
    lower = raw_output.lower()
    if "parse error" in lower or "resolution error" in lower or "type error" in lower:
        return "INCONCLUSIVE", "Mutant failed to parse or type-check."
    if (
        "postcondition could not be proved" in lower
        or "postcondition might not hold" in lower
        or "could not be proved" in lower
        and "postcondition" in lower
    ):
        return "KILLED", "Spec rejected mutated implementation (postcondition failed)."
    if "loop invariant" in lower or "decreases" in lower:
        return "INCONCLUSIVE", "Mutant broke an internal loop invariant without triggering postcondition failure."
    if returncode != 0:
        return "KILLED", "Spec rejected mutated implementation during Dafny verification."
    return "SURVIVED", "Mutated implementation satisfied formal specification."


def _format_output_tuple(vals: list[str]) -> str:
    if len(vals) == 1:
        return vals[0]
    return "(" + ", ".join(vals) + ")"


def _check_impl_survivor_equivalence(
    dfy_source: str,
    *,
    method_name: str,
    orig_body: str,
    mut_body: str,
    dafny_bin: Path,
) -> tuple[str, str, dict[str, str], str | None, str | None]:
    """Run Z3 equivalence & counterexample extraction between original and mutated body."""
    if _WORD_RETURN_RE.search(orig_body) or _WORD_RETURN_RE.search(mut_body):
        return (
            "SURVIVED",
            "Mutated implementation verified cleanly (contains early `return`, skipped Z3 equivalence inline).",
            {},
            None,
            None,
        )

    sig = parse_primary_signature(dfy_source, method_name=method_name)
    returns, requires, _ = _parse_method_details(dfy_source, method_name)
    if not returns:
        return "SURVIVED", "Mutated implementation verified cleanly (void method).", {}, None, None

    method_start, _, _ = _find_method_spans(dfy_source, method_name)
    prefix = dfy_source[:method_start].rstrip()

    params_decl = ", ".join(f"{p_name}: {p_type}" for p_name, p_type in sig.params)
    orig_ret_names = [f"witnessOrig{i}" for i in range(len(returns))]
    mut_ret_names = [f"witnessMut{i}" for i in range(len(returns))]
    ret_decls = [f"{orig_ret_names[i]}: {returns[i][1]}" for i in range(len(returns))] + [
        f"{mut_ret_names[i]}: {returns[i][1]}" for i in range(len(returns))
    ]
    local_ret_decls = "\n    ".join(f"var {r_name}: {r_type};" for r_name, r_type in returns)
    orig_assigns = "\n    ".join(f"{orig_ret_names[i]} := {returns[i][0]};" for i in range(len(returns)))
    mut_assigns = "\n    ".join(f"{mut_ret_names[i]} := {returns[i][0]};" for i in range(len(returns)))
    ens_eq = " && ".join(f"{orig_ret_names[i]} == {mut_ret_names[i]}" for i in range(len(returns)))

    dist_src = "\n".join(
        [
            prefix,
            "",
            f"method WitnessDistinguish({params_decl}) returns ({', '.join(ret_decls)})",
            *([f"  requires {req}" for req in requires] if requires else []),
            f"  ensures {ens_eq}",
            "{",
            "  {",
            f"    {local_ret_decls}",
            orig_body[1:-1],
            f"    {orig_assigns}",
            "  }",
            "  {",
            f"    {local_ret_decls}",
            mut_body[1:-1],
            f"    {mut_assigns}",
            "  }",
            "}",
        ]
    )
    ok, rc, raw_out = _run_dafny_text(dist_src, dafny_bin=dafny_bin, extract_counterexample=True)
    if ok:
        return (
            "EQUIVALENT",
            "Z3 proved original and mutated implementations semantically identical on all valid inputs.",
            {},
            None,
            None,
        )

    lower = raw_out.lower()
    if rc == -1 or "parse error" in lower or "resolution error" in lower:
        return (
            "SURVIVED",
            "Mutated implementation verified cleanly (equivalence check inconclusive).",
            {},
            None,
            None,
        )

    param_types = {p_name: p_type for p_name, p_type in sig.params}
    extra_types = {orig_ret_names[i]: returns[i][1] for i in range(len(returns))}
    extra_types.update({mut_ret_names[i]: returns[i][1] for i in range(len(returns))})
    ce_params, ce_outs = _parse_distinguish_counterexample(raw_out, param_types, extra_types)
    orig_vals = [ce_outs.get(orig_ret_names[i]) for i in range(len(returns))]
    mut_vals = [ce_outs.get(mut_ret_names[i]) for i in range(len(returns))]
    orig_out = _format_output_tuple([v for v in orig_vals if v is not None]) if all(v is not None for v in orig_vals) else None
    mut_out = _format_output_tuple([v for v in mut_vals if v is not None]) if all(v is not None for v in mut_vals) else None
    return (
        "SURVIVED",
        "Mutated implementation satisfies formal spec and differs on distinguishing input.",
        ce_params,
        orig_out,
        mut_out,
    )


def _evaluate_impl_mutant(
    idx: int,
    dfy_source: str,
    *,
    method_name: str,
    body_start: int,
    body_end: int,
    orig_body: str,
    cand: dict[str, Any],
    dafny_bin: Path,
) -> MutantCase:
    mut_body = cand["mutated_region"]
    mut_source = dfy_source[:body_start] + mut_body + dfy_source[body_end + 1 :]
    ok, rc, raw_out = _run_dafny_text(mut_source, dafny_bin=dafny_bin, extract_counterexample=False)
    if not ok:
        status, detail = _classify_impl_failure(raw_out, rc)
        return MutantCase(
            mutant_id=f"impl-{idx:02d}",
            mode="impl",
            operator=cand["operator"],
            location=cand["location"],
            original_snippet=cand["original_snippet"],
            mutated_snippet=cand["mutated_snippet"],
            status=status,
            detail=detail,
        )

    eq_status, eq_detail, dist_in, orig_out, mut_out = _check_impl_survivor_equivalence(
        dfy_source,
        method_name=method_name,
        orig_body=orig_body,
        mut_body=mut_body,
        dafny_bin=dafny_bin,
    )
    return MutantCase(
        mutant_id=f"impl-{idx:02d}",
        mode="impl",
        operator=cand["operator"],
        location=cand["location"],
        original_snippet=cand["original_snippet"],
        mutated_snippet=cand["mutated_snippet"],
        status=eq_status,
        detail=eq_detail,
        distinguishing_inputs=dist_in,
        original_output=orig_out,
        mutant_output=mut_out,
    )


def _summarize_mode(mode: str, cases: list[MutantCase], *, note: str = "") -> ModeSummary:
    killed = sum(1 for c in cases if c.status == "KILLED")
    survived = sum(1 for c in cases if c.status == "SURVIVED")
    equivalent = sum(1 for c in cases if c.status == "EQUIVALENT")
    inconclusive = sum(1 for c in cases if c.status == "INCONCLUSIVE")
    denom = killed + survived
    score = (killed / denom) if denom > 0 else None
    return ModeSummary(
        mode=mode,
        total=len(cases),
        killed=killed,
        survived=survived,
        equivalent=equivalent,
        inconclusive=inconclusive,
        score=score,
        mutants=cases,
        note=note,
    )


def _load_confirmations(
    dfy_path: Path,
    *,
    method_name: str,
    spec_path: Path | None,
    confirmations: list[dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    if confirmations is not None:
        return [c for c in confirmations if isinstance(c, dict) and c.get("accepted", True) and c.get("output") is not None]
    cand = spec_path or (dfy_path.parent.parent / "specs" / f"{method_name}.locked.json")
    if cand.exists():
        try:
            locked = load_locked_spec(cand)
            return [
                c
                for c in locked.confirmations
                if isinstance(c, dict) and c.get("accepted", True) and c.get("output") is not None
            ]
        except Exception:
            return []
    return []


def _generate_spec_mutants(
    requires: list[str],
    ensures: list[str],
    *,
    max_mutants: int,
) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    seen_specs: set[tuple[tuple[str, ...], tuple[str, ...]]] = set()

    def _push(prio: int, operator: str, location: str, orig_s: str, mut_s: str, new_reqs: list[str], new_ens: list[str]) -> None:
        key = (tuple(new_reqs), tuple(new_ens))
        if key == (tuple(requires), tuple(ensures)) or key in seen_specs:
            return
        seen_specs.add(key)
        candidates.append(
            {
                "priority": prio,
                "operator": operator,
                "location": location,
                "original_snippet": orig_s,
                "mutated_snippet": mut_s,
                "requires": new_reqs,
                "ensures": new_ens,
            }
        )

    for idx, clause in enumerate(ensures):
        for mut in _generate_expr_mutations(clause, 0, len(clause), mode="spec", location_prefix=f"ensures[{idx}] "):
            if mut["operator"] not in ("relational_flip", "const_shift"):
                continue
            new_ens = list(ensures)
            new_ens[idx] = mut["mutated_region"]
            _push(
                mut["priority"],
                mut["operator"],
                f"ensures[{idx}]",
                clause,
                new_ens[idx],
                list(requires),
                new_ens,
            )

    for idx, clause in enumerate(requires):
        for mut in _generate_expr_mutations(clause, 0, len(clause), mode="spec", location_prefix=f"requires[{idx}] "):
            if mut["operator"] not in ("relational_flip", "const_shift"):
                continue
            new_reqs = list(requires)
            new_reqs[idx] = mut["mutated_region"]
            _push(
                mut["priority"],
                mut["operator"],
                f"requires[{idx}]",
                clause,
                new_reqs[idx],
                new_reqs,
                list(ensures),
            )

    if len(ensures) >= 2:
        for idx, clause in enumerate(ensures):
            new_ens = [c for j, c in enumerate(ensures) if j != idx]
            _push(
                2,
                "clause_drop",
                f"ensures[{idx}]",
                clause,
                "<dropped>",
                list(requires),
                new_ens,
            )

    candidates.sort(key=lambda c: c["priority"])
    return candidates[:max_mutants]


def _build_testimony_lemma(
    header_prefix: str,
    params: list[tuple[str, str]],
    returns: list[tuple[str, str]],
    mut_reqs: list[str],
    mut_ens: list[str],
    confirmations: list[dict[str, Any]],
) -> str | None:
    blocks: list[str] = []
    for conf in confirmations:
        inputs = conf.get("inputs") or {}
        output_raw = conf.get("output")
        if not isinstance(inputs, dict) or output_raw is None:
            continue
        decls: list[str] = []
        ok = True
        for p_name, p_type in params:
            if p_name not in inputs:
                ok = False
                break
            decls.append(f"var {p_name}: {p_type} := {_normalize_dafny_literal(inputs[p_name])};")
        if not ok:
            continue

        if len(returns) == 1:
            r_name, r_type = returns[0]
            decls.append(f"var {r_name}: {r_type} := {_normalize_dafny_literal(output_raw)};")
        else:
            out_str = str(output_raw).strip()
            if out_str.startswith("(") and out_str.endswith(")"):
                out_str = out_str[1:-1]
            out_parts = _split_top_level_csv(out_str)
            if len(out_parts) != len(returns):
                continue
            for (r_name, r_type), val in zip(returns, out_parts):
                decls.append(f"var {r_name}: {r_type} := {_normalize_dafny_literal(val)};")

        checks = [f"assert {c};" for c in [*mut_reqs, *mut_ens]]
        blocks.append("  {\n    " + "\n    ".join([*decls, *checks]) + "\n  }")

    if not blocks:
        return None
    return "\n".join(
        [
            header_prefix.rstrip(),
            "",
            "lemma WitnessCheckTestimony()",
            "{",
            *blocks,
            "}",
        ]
    )


def _evaluate_spec_mutant(
    idx: int,
    *,
    header_prefix: str,
    params: list[tuple[str, str]],
    returns: list[tuple[str, str]],
    orig_reqs: list[str],
    orig_ens: list[str],
    cand: dict[str, Any],
    confirmations: list[dict[str, Any]],
    dafny_bin: Path,
) -> MutantCase:
    mut_reqs = cand["requires"]
    mut_ens = cand["ensures"]
    testimony_src = _build_testimony_lemma(
        header_prefix,
        params,
        returns,
        mut_reqs,
        mut_ens,
        confirmations,
    )
    if testimony_src is None:
        return MutantCase(
            mutant_id=f"spec-{idx:02d}",
            mode="spec",
            operator=cand["operator"],
            location=cand["location"],
            original_snippet=cand["original_snippet"],
            mutated_snippet=cand["mutated_snippet"],
            status="INCONCLUSIVE",
            detail="Could not bind confirmed examples to method signature.",
        )

    ok, rc, raw_out = _run_dafny_text(testimony_src, dafny_bin=dafny_bin, extract_counterexample=False)
    if not ok:
        lower = raw_out.lower()
        if rc == -1 or "parse error" in lower or "resolution error" in lower or "type error" in lower:
            return MutantCase(
                mutant_id=f"spec-{idx:02d}",
                mode="spec",
                operator=cand["operator"],
                location=cand["location"],
                original_snippet=cand["original_snippet"],
                mutated_snippet=cand["mutated_snippet"],
                status="INCONCLUSIVE",
                detail="Spec mutant failed Dafny type/syntax validation.",
            )
        return MutantCase(
            mutant_id=f"spec-{idx:02d}",
            mode="spec",
            operator=cand["operator"],
            location=cand["location"],
            original_snippet=cand["original_snippet"],
            mutated_snippet=cand["mutated_snippet"],
            status="KILLED",
            detail="Killed by confirmed interview example(s).",
        )

    # All confirmed examples pass the mutated spec. Now ask Z3 whether it differs anywhere.
    sig_params = ", ".join(f"{n}: {t}" for n, t in [*params, *returns])
    param_only_sig = ", ".join(f"{n}: {t}" for n, t in params)
    checks: list[tuple[str, str]] = []
    checks.append(
        (
            "MutAllowsExtra",
            "\n".join(
                [
                    header_prefix.rstrip(),
                    "",
                    f"lemma WitnessDistinguishSpec({sig_params})",
                    *[f"  requires {r}" for r in orig_reqs],
                    *[f"  requires {r}" for r in mut_reqs],
                    *[f"  requires {e}" for e in mut_ens],
                    *[f"  ensures {e}" for e in orig_ens],
                    "{}",
                ]
            ),
        )
    )
    checks.append(
        (
            "OrigAllowsExtra",
            "\n".join(
                [
                    header_prefix.rstrip(),
                    "",
                    f"lemma WitnessDistinguishSpec({sig_params})",
                    *[f"  requires {r}" for r in orig_reqs],
                    *[f"  requires {r}" for r in mut_reqs],
                    *[f"  requires {e}" for e in orig_ens],
                    *[f"  ensures {e}" for e in mut_ens],
                    "{}",
                ]
            ),
        )
    )
    if mut_reqs != orig_reqs and orig_reqs and mut_reqs:
        checks.append(
            (
                "RequiresDiverge",
                "\n".join(
                    [
                        header_prefix.rstrip(),
                        "",
                        f"lemma WitnessDistinguishReq({param_only_sig})",
                        f"  ensures ({' && '.join(orig_reqs)}) <==> ({' && '.join(mut_reqs)})",
                        "{}",
                    ]
                ),
            )
        )

    param_types = {n: t for n, t in params}
    ret_types = {n: t for n, t in returns}
    for tag, lemma_src in checks:
        eq_ok, eq_rc, eq_out = _run_dafny_text(lemma_src, dafny_bin=dafny_bin, extract_counterexample=True)
        if eq_ok:
            continue
        lower = eq_out.lower()
        if eq_rc == -1 or "parse error" in lower or "resolution error" in lower or "type error" in lower:
            return MutantCase(
                mutant_id=f"spec-{idx:02d}",
                mode="spec",
                operator=cand["operator"],
                location=cand["location"],
                original_snippet=cand["original_snippet"],
                mutated_snippet=cand["mutated_snippet"],
                status="INCONCLUSIVE",
                detail="Equivalence lemma failed Dafny check.",
            )
        ce_params, ce_rets = _parse_distinguish_counterexample(eq_out, param_types, ret_types if tag != "RequiresDiverge" else None)
        out_vals = [ce_rets.get(r_name) for r_name, _ in returns]
        out_summary = _format_output_tuple([v for v in out_vals if v is not None]) if all(v is not None for v in out_vals) else None
        return MutantCase(
            mutant_id=f"spec-{idx:02d}",
            mode="spec",
            operator=cand["operator"],
            location=cand["location"],
            original_snippet=cand["original_snippet"],
            mutated_snippet=cand["mutated_snippet"],
            status="SURVIVED",
            detail=f"Confirmed examples did not pin down this boundary ({tag}); Z3 synthesized an unconfirmed boundary input.",
            distinguishing_inputs=ce_params,
            original_output=out_summary if tag == "OrigAllowsExtra" else None,
            mutant_output=out_summary if tag == "MutAllowsExtra" else None,
        )

    return MutantCase(
        mutant_id=f"spec-{idx:02d}",
        mode="spec",
        operator=cand["operator"],
        location=cand["location"],
        original_snippet=cand["original_snippet"],
        mutated_snippet=cand["mutated_snippet"],
        status="EQUIVALENT",
        detail="Z3 proved the mutated specification mathematically equivalent to the original.",
    )


def run_mutation_analysis(
    dfy_path: str | Path,
    *,
    spec_path: str | Path | None = None,
    mode: str = "both",
    max_mutants: int = DEFAULT_MAX_MUTANTS,
    method_name: str | None = None,
    confirmations: list[dict[str, Any]] | None = None,
    dafny_bin: str | Path | None = None,
    max_workers: int = DEFAULT_MUTATION_WORKERS,
) -> MutationReport:
    """Run W-2 deterministic spec-tightness (`impl`) and testimony-coverage (`spec`) mutation checks."""
    norm_mode = mode.strip().lower()
    if norm_mode not in ("impl", "spec", "both"):
        raise ValueError(f"Unsupported mutation mode {mode!r}; expected 'impl', 'spec', or 'both'")

    t0 = time.monotonic()
    src_path = Path(dfy_path)
    raw_source = src_path.read_text(encoding="utf-8")
    sig = parse_primary_signature(raw_source, method_name=method_name)
    target_method = sig.method_name
    returns, requires, ensures = _parse_method_details(raw_source, target_method)
    binary = _dafny_bin(dafny_bin)

    impl_summary: ModeSummary | None = None
    spec_summary: ModeSummary | None = None

    method_start, body_open, body_close = _find_method_spans(raw_source, target_method)

    if norm_mode in ("impl", "both"):
        orig_body = raw_source[body_open : body_close + 1]
        impl_cands = _generate_expr_mutations(
            raw_source,
            body_open,
            body_close + 1,
            mode="impl",
            location_prefix="",
        )[:max_mutants]
        if impl_cands:
            with ThreadPoolExecutor(max_workers=max(1, max_workers)) as pool:
                impl_cases = list(
                    pool.map(
                        lambda pair: _evaluate_impl_mutant(
                            pair[0],
                            raw_source,
                            method_name=target_method,
                            body_start=body_open,
                            body_end=body_close,
                            orig_body=orig_body,
                            cand=pair[1],
                            dafny_bin=binary,
                        ),
                        enumerate(impl_cands, start=1),
                    )
                )
        else:
            impl_cases = []
        impl_summary = _summarize_mode(
            "impl",
            impl_cases,
            note="No mutable expressions found in method body." if not impl_cases else "",
        )

    if norm_mode in ("spec", "both"):
        sp_p = Path(spec_path) if spec_path is not None else None
        confs = _load_confirmations(
            src_path,
            method_name=target_method,
            spec_path=sp_p,
            confirmations=confirmations,
        )
        if not confs:
            spec_summary = ModeSummary(
                mode="spec",
                total=0,
                killed=0,
                survived=0,
                equivalent=0,
                inconclusive=0,
                score=None,
                mutants=[],
                note="No accepted confirmation transcript recorded in locked spec.",
            )
        else:
            header_prefix = raw_source[:method_start]
            spec_cands = _generate_spec_mutants(requires, ensures, max_mutants=max_mutants)
            if spec_cands:
                with ThreadPoolExecutor(max_workers=max(1, max_workers)) as pool:
                    spec_cases = list(
                        pool.map(
                            lambda pair: _evaluate_spec_mutant(
                                pair[0],
                                header_prefix=header_prefix,
                                params=sig.params,
                                returns=returns,
                                orig_reqs=requires,
                                orig_ens=ensures,
                                cand=pair[1],
                                confirmations=confs,
                                dafny_bin=binary,
                            ),
                            enumerate(spec_cands, start=1),
                        )
                    )
            else:
                spec_cases = []
            spec_summary = _summarize_mode(
                "spec",
                spec_cases,
                note=f"Evaluated against {len(confs)} confirmed interview example(s).",
            )

    return MutationReport(
        method_name=target_method,
        source_file=src_path.name,
        impl_summary=impl_summary,
        spec_summary=spec_summary,
        elapsed_seconds=time.monotonic() - t0,
    )


def format_mutation_report_text(report: MutationReport) -> str:
    lines: list[str] = [
        f"Witness Mutation Analysis — {report.method_name} ({report.source_file}) [{report.elapsed_seconds:.2f}s]"
    ]

    def _render_mode(label: str, s: ModeSummary | None) -> None:
        if s is None:
            return
        pct = f"{s.score * 100:.1f}%" if s.score is not None else "n/a"
        lines.append(
            f"  {label}: {pct} ({s.killed} killed, {s.survived} survived, "
            f"{s.equivalent} equivalent, {s.inconclusive} inconclusive; total={s.total})"
        )
        if s.note:
            lines.append(f"    note: {s.note}")
        for m in s.mutants:
            if m.status != "SURVIVED":
                continue
            lines.append(
                f"    SURVIVED [{m.mutant_id}] {m.operator} @ {m.location}: "
                f"`{m.original_snippet}` -> `{m.mutated_snippet}`"
            )
            if m.distinguishing_inputs:
                inp = ", ".join(f"{k}={v}" for k, v in m.distinguishing_inputs.items())
                lines.append(f"      Z3 witness inputs: {inp}")
            if m.original_output is not None or m.mutant_output is not None:
                lines.append(f"      outputs: orig={m.original_output} | mutant={m.mutant_output}")

    _render_mode("Spec Tightness (impl)", report.impl_summary)
    _render_mode("Testimony Coverage (spec)", report.spec_summary)
    return "\n".join(lines) + "\n"
