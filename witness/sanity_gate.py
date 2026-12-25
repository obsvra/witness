"""Deterministic & symbolic sanity gates (Unit 2 / HANDOFF Stage 2).

Runs deterministic soundness checks on drafted specifications (pre-critique)
and generated implementations (pre-verify):

1. Anti-cheating gate (`check_anti_cheat`):
   Strips comments and string literals (preserving line numbers) and rejects
   verification-bypass constructs (`assume`, `{:axiom}`, `{:verify false}`,
   `{:extern}`, `expect`, and trivially contradictory `requires false`).
   Runs on both Stage [1] drafted specs and Stage [6] generated implementations
   so models cannot reward-hack verification.

2. Non-vacuity witness check (`check_non_vacuity`):
   Synthesizes `lemma NonVacuous()` proving at least one input state satisfies
   all `requires` clauses. If Z3 cannot immediately synthesize a witness (e.g.,
   complex sequence/quantifier preconditions), checks the dual `lemma IsVacuous()`
   to separate:
     - "non_vacuous" : proven satisfiable (passed)
     - "vacuous"     : proven contradictory / no valid input exists (hard fail)
     - "unknown"     : neither proven (passes with warning unless strict=True)

3. Compiler / framing / trigger diagnostics (`classify_dafny_diagnostics`):
   Separates benign quantifier-trigger noise (`Info: Selected triggers:`,
   `No terms found to trigger on`) from actionable framing/heap errors
   (`insufficient reads clause`, `modifies`) and real syntax/resolution errors
   so internal Dafny tool mechanics stay out of user-facing output while giving
   Stage [1] retries targeted feedback.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from witness.dafny_runner import (
    DEFAULT_DAFNY_PATH,
    resolve_dafny_bin,
    run_dafny,
    verify_dafny_text,
)
from witness.draft import DraftSpec

_EXPECTED_STUB_ERROR_MARKERS = (
    "a postcondition could not be proved on this return path",
    "might be uninitialized at this return point",
)

_FRAMING_ERROR_MARKERS = (
    "insufficient reads clause",
    "assignment might update an object not in the enclosing context's modifies clause",
    "call might modify an object not in the enclosing context's modifies clause",
)

_TRIGGER_NOISE_MARKERS = (
    "Selected triggers:",
    "No terms found to trigger on",
    "no triggers",
)

_DAFNY_ANTI_CHEAT_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "assume",
        re.compile(r"\bassume\b"),
        "Forbidden `assume` statement bypasses formal verification; prove the property directly.",
    ),
    (
        "axiom",
        re.compile(r"\{\s*:axiom\b|@Axiom\b"),
        "Forbidden `{:axiom}` or `@Axiom` attribute introduces an unproven assumption.",
    ),
    (
        "verify_false",
        re.compile(r"\{\s*:verify\s*(?:\(\s*false\s*\)|false)\s*\}|@Verify\s*\(\s*false\s*\)"),
        "Forbidden `{:verify false}` or `@Verify(false)` attribute disables formal verification.",
    ),
    (
        "verify_only",
        re.compile(r"\{\s*:only\b|@VerifyOnly\b"),
        "Forbidden `{:only}` or `@VerifyOnly` attribute skips verification of other declarations.",
    ),
    (
        "extern",
        re.compile(r"\{\s*:extern\b|@Extern\b"),
        "Forbidden `{:extern}` or `@Extern` attribute skips body verification.",
    ),
    (
        "expect",
        re.compile(r"\bexpect\b"),
        "Forbidden `expect` statement acts as an unproven verification assumption in Dafny.",
    ),
    (
        "requires_false",
        re.compile(
            r"\brequires\s+\(*\s*(?:false|!\s*\(*\s*true\s*\)*)\s*\)*"
            r"(?=[ \t]*(?:\n|$|requires\b|ensures\b|reads\b|modifies\b|decreases\b|\{))",
            re.MULTILINE,
        ),
        "Trivially contradictory precondition (`requires false`) makes the specification vacuous.",
    ),
)

_WHYML_ANTI_CHEAT_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "assume",
        re.compile(r"\bassume\b"),
        "Forbidden `assume` bypasses formal verification; prove the property directly.",
    ),
    (
        "admit",
        re.compile(r"\badmit\b"),
        "Forbidden `admit` bypasses formal verification; prove the property directly.",
    ),
    (
        "axiom",
        re.compile(r"\baxiom\b"),
        "Forbidden `axiom` declaration introduces an unproven assumption.",
    ),
    (
        "requires_false",
        re.compile(r"\brequires\s*\{\s*\(*\s*(?:false|not\s+\(*\s*true\s*\)*)\s*\)*\s*\}"),
        "Trivially contradictory precondition (`requires { false }`) makes the specification vacuous.",
    ),
)

_VERUS_ANTI_CHEAT_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "assume",
        re.compile(r"\bassume\s*\("),
        "Forbidden `assume(...)` bypasses formal verification in Verus; prove the property directly.",
    ),
    (
        "admit",
        re.compile(r"\badmit\s*\("),
        "Forbidden `admit(...)` bypasses formal verification in Verus; prove the property directly.",
    ),
    (
        "external_body",
        re.compile(r"#\s*\[\s*verifier\s*::\s*external_body\s*\]"),
        "Forbidden `#[verifier::external_body]` skips body verification in Verus.",
    ),
    (
        "external",
        re.compile(r"#\s*\[\s*verifier\s*::\s*external\s*\]"),
        "Forbidden `#[verifier::external]` skips verification in Verus.",
    ),
    (
        "axiom",
        re.compile(r"#\s*\[\s*verifier\s*::\s*axiom\s*\]"),
        "Forbidden `#[verifier::axiom]` introduces an unproven assumption in Verus.",
    ),
    (
        "requires_false",
        re.compile(
            r"\brequires\s+\(*\s*(?:false|!\s*\(*\s*true\s*\)*)\s*\)*"
            r"(?=[ \t]*(?:,|\n|$|ensures\b|recommends\b|decreases\b|\{))",
            re.MULTILINE,
        ),
        "Trivially contradictory precondition (`requires false`) makes the specification vacuous.",
    ),
)


@dataclass(frozen=True)
class AntiCheatViolation:
    rule: str
    line: int
    snippet: str
    message: str


@dataclass(frozen=True)
class AntiCheatResult:
    passed: bool
    violations: list[AntiCheatViolation] = field(default_factory=list)

    def format_errors(self) -> list[str]:
        return [
            f"Anti-cheat violation ({v.rule}) at line {v.line}: {v.message} [found: {v.snippet}]"
            for v in self.violations
        ]


@dataclass(frozen=True)
class NonVacuityResult:
    status: str  # "non_vacuous" | "vacuous" | "unknown" | "skipped"
    passed: bool
    detail: str
    witness: dict[str, str] | None = None
    raw_output: str = ""


@dataclass(frozen=True)
class DafnyDiagnostics:
    unexpected_errors: list[str] = field(default_factory=list)
    framing_errors: list[str] = field(default_factory=list)
    trigger_warnings: list[str] = field(default_factory=list)


def strip_comments_and_strings(source: str, backend: str = "dafny") -> str:
    """Replace comments and string literal contents with spaces while preserving
    exact newline positions so line numbers in violation reports stay accurate."""
    out: list[str] = []
    i = 0
    n = len(source)

    if backend == "whyml":
        comment_depth = 0
        while i < n:
            ch = source[i]
            nxt = source[i + 1] if i + 1 < n else ""
            if comment_depth > 0:
                if ch == "(" and nxt == "*":
                    comment_depth += 1
                    out.extend((" ", " "))
                    i += 2
                elif ch == "*" and nxt == ")":
                    comment_depth -= 1
                    out.extend((" ", " "))
                    i += 2
                else:
                    out.append("\n" if ch == "\n" else " ")
                    i += 1
                continue
            if ch == "(" and nxt == "*":
                comment_depth = 1
                out.extend((" ", " "))
                i += 2
            elif ch == '"':
                out.append(" ")
                i += 1
                while i < n:
                    c = source[i]
                    if c == "\\" and i + 1 < n:
                        out.append("\n" if source[i + 1] == "\n" else " ")
                        out.append(" ")
                        i += 2
                    elif c == '"':
                        out.append(" ")
                        i += 1
                        break
                    else:
                        out.append("\n" if c == "\n" else " ")
                        i += 1
            else:
                out.append(ch)
                i += 1
        return "".join(out)

    # Dafny lexer: // line comments, nested /* */ block comments, @"..." verbatim
    # strings, and "..." standard strings.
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
            out.extend((" ", " "))
            i += 2
            while i < n:
                c = source[i]
                if c == '"' and i + 1 < n and source[i + 1] == '"':
                    out.extend((" ", " "))
                    i += 2
                elif c == '"':
                    out.append(" ")
                    i += 1
                    break
                else:
                    out.append("\n" if c == "\n" else " ")
                    i += 1
        elif ch == "'" and (i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_")):
            # Character literal ('a', '\'', '"', '\u0027') rather than identifier prime (x')
            j = i + 1
            closed_char = False
            while j < n and source[j] != "\n" and (j - i) <= 10:
                if source[j] == "\\" and j + 1 < n and source[j + 1] != "\n":
                    j += 2
                    continue
                if source[j] == "'":
                    closed_char = True
                    j += 1
                    break
                j += 1
            if closed_char:
                out.extend(" " for _ in range(j - i))
                i = j
            else:
                out.append(ch)
                i += 1
        elif ch == '"':
            out.append(" ")
            i += 1
            while i < n:
                c = source[i]
                if c == "\\" and i + 1 < n:
                    out.append(" ")
                    out.append("\n" if source[i + 1] == "\n" else " ")
                    i += 2
                elif c == '"':
                    out.append(" ")
                    i += 1
                    break
                else:
                    out.append("\n" if c == "\n" else " ")
                    i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


_AUDIT_FINDINGS_RE = re.compile(r"Dafny auditor completed with (\d+) findings")


def run_dafny_audit(
    dfy_path: Path | str,
    *,
    dafny_bin: Path | str | None = None,
    timeout: float = 60.0,
    runner=subprocess.run,
) -> AntiCheatResult:
    """Run ``dafny audit`` and fail closed on any finding or execution error."""
    binary = resolve_dafny_bin(dafny_bin)
    try:
        proc = runner(
            [str(binary), "audit", str(dfy_path)],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        return AntiCheatResult(
            passed=False,
            violations=[
                AntiCheatViolation(
                    rule="dafny_audit",
                    line=1,
                    snippet=str(dfy_path),
                    message=f"dafny audit failed to run: {exc}",
                )
            ],
        )

    combined = (proc.stdout or "") + (proc.stderr or "")
    match = _AUDIT_FINDINGS_RE.search(combined)
    if proc.returncode != 0 or match is None:
        detail = combined.strip() or f"exit code {proc.returncode}"
        return AntiCheatResult(
            passed=False,
            violations=[
                AntiCheatViolation(
                    rule="dafny_audit",
                    line=1,
                    snippet=str(dfy_path),
                    message=f"dafny audit did not complete cleanly: {detail}",
                )
            ],
        )

    count = int(match.group(1))
    if count == 0:
        return AntiCheatResult(passed=True, violations=[])

    violations: list[AntiCheatViolation] = []
    for raw_line in combined.splitlines():
        line = raw_line.strip()
        if not line or "Dafny auditor completed with" in line or "did not attempt verification" in line:
            continue
        if "Warning:" in line or "Error:" in line or "Trust:" in line:
            line_num = 1
            m_line = re.search(r"\((\d+),\d+\):", line)
            if m_line:
                line_num = int(m_line.group(1))
            violations.append(
                AntiCheatViolation(
                    rule="dafny_audit",
                    line=line_num,
                    snippet=line,
                    message=f"dafny audit flagged potential verification bypass ({line})",
                )
            )
    if not violations:
        violations.append(
            AntiCheatViolation(
                rule="dafny_audit",
                line=1,
                snippet=str(dfy_path),
                message=f"dafny audit reported {count} finding(s).",
            )
        )
    return AntiCheatResult(passed=False, violations=violations)


def run_dafny_audit_text(
    source: str,
    *,
    dafny_bin: Path | str | None = None,
    timeout: float = 60.0,
) -> AntiCheatResult:
    """Run ``dafny audit`` on a temporary file containing ``source``."""
    with tempfile.TemporaryDirectory(prefix="witness_audit_") as tmp:
        tmp_dfy = Path(tmp) / "audit_target.dfy"
        tmp_dfy.write_text(source, encoding="utf-8")
        return run_dafny_audit(tmp_dfy, dafny_bin=dafny_bin, timeout=timeout)


def check_anti_cheat(source: str, backend: str = "dafny") -> AntiCheatResult:
    """Reject specs or implementations containing verification-cheating constructs."""
    if backend == "dafny":
        rules = _DAFNY_ANTI_CHEAT_RULES
    elif backend == "whyml":
        rules = _WHYML_ANTI_CHEAT_RULES
    elif backend == "verus":
        rules = _VERUS_ANTI_CHEAT_RULES
    else:
        raise ValueError(f"Unsupported backend for anti-cheat gate: {backend!r}")

    sanitized = strip_comments_and_strings(source, backend=backend)
    raw_lines = source.splitlines()

    violations: list[AntiCheatViolation] = []
    for rule_name, pattern, message in rules:
        for match in pattern.finditer(sanitized):
            line_num = sanitized.count("\n", 0, match.start()) + 1
            snippet = raw_lines[line_num - 1].strip() if 0 < line_num <= len(raw_lines) else match.group(0).strip()
            violations.append(
                AntiCheatViolation(
                    rule=rule_name,
                    line=line_num,
                    snippet=snippet,
                    message=message,
                )
            )

    violations.sort(key=lambda v: (v.line, v.rule))
    return AntiCheatResult(passed=not violations, violations=violations)


def _default_witness_literal(dafny_type: str) -> str | None:
    t = dafny_type.strip()
    if t in ("nat", "int"):
        return "0"
    if t == "bool":
        return "false"
    if t == "real":
        return "0.0"
    if t == "string":
        return '""'
    if t.startswith("seq<"):
        return "[]"
    if t.startswith("set<"):
        return "{}"
    if t.startswith("multiset<"):
        return "multiset{}"
    if t.startswith("map<"):
        return "map[]"
    return None


def parse_counterexample_bindings(raw_output: str, param_names: set[str]) -> dict[str, str]:
    """Extract parameter -> Dafny-literal bindings from `dafny verify --extract-counterexample`.

    Confirmed empirically against Dafny 4.11.0: the initial-state block emits
    lines like `assume 0 == totalCents && 1 == numRecipients;`. Values are only
    treated as *candidate* witnesses — they are always mechanically verified by
    `lemma NonVacuous()` before claiming non-vacuity.
    """
    bindings: dict[str, str] = {}
    in_initial_state = False
    for line in raw_output.splitlines():
        stripped = line.strip()
        if "initial state:" in stripped:
            in_initial_state = True
            continue
        if not in_initial_state:
            continue
        if stripped.startswith("|") or stripped == "":
            if bindings:
                break
            continue
        if not stripped.startswith("assume "):
            continue
        body = stripped[len("assume ") :].rstrip(";").strip()
        for conjunct in body.split("&&"):
            part = conjunct.strip()
            if "==" not in part:
                continue
            lhs, rhs = (side.strip() for side in part.split("==", 1))
            if rhs in param_names:
                bindings[rhs] = lhs
            elif lhs in param_names:
                bindings[lhs] = rhs
    return bindings


def build_non_vacuous_dfy(spec: DraftSpec, witness: dict[str, str] | None = None) -> str:
    """Synthesize a constructive Dafny witness lemma proving at least one input
    state satisfies all `requires` clauses.

    Confirmed empirically against Dafny 4.11.0: a triggerless `ensures exists`
    fails to discharge even for `numRecipients > 0`, whereas a constructive
    `lemma NonVacuous() returns (<params>) ensures <requires> { <assignments> }`
    has zero quantifier triggers and mathematically verifies both type
    invariants (e.g., `nat >= 0`) and every precondition.
    """
    lines: list[str] = []
    for dt in spec.datatypes:
        lines.append(dt["dafny_code"].rstrip())
        lines.append("")
    for hf in spec.helper_functions:
        lines.append(hf["dafny_code"].rstrip())
        lines.append("")

    conjunction = " && ".join(f"({r})" for r in spec.requires) if spec.requires else "true"
    if spec.parameters:
        returns_clause = ", ".join(f"{p['name']}: {p['type']}" for p in spec.parameters)
        lines.append(f"lemma NonVacuous() returns ({returns_clause})")
        lines.append(f"  ensures {conjunction}")
        lines.append("{")
        for p in spec.parameters:
            name = p["name"]
            val = (witness or {}).get(name) or _default_witness_literal(p["type"]) or "0"
            lines.append(f"  {name} := {val};")
        lines.append("}")
    else:
        lines.append("lemma NonVacuous()")
        lines.append(f"  ensures {conjunction}")
        lines.append("{}")
    return "\n".join(lines)


def build_is_vacuous_dfy(spec: DraftSpec) -> str:
    """Synthesize the dual lemma proving NO input state satisfies all `requires`.

    Uses free parameters (no quantifiers), so Z3 directly checks satisfiability:
    if this verifies, the preconditions are mathematically contradictory; if it
    fails under `--extract-counterexample`, Z3 emits a candidate witness.
    """
    lines: list[str] = []
    for dt in spec.datatypes:
        lines.append(dt["dafny_code"].rstrip())
        lines.append("")
    for hf in spec.helper_functions:
        lines.append(hf["dafny_code"].rstrip())
        lines.append("")

    conjunction = " && ".join(f"({r})" for r in spec.requires) if spec.requires else "true"
    params = ", ".join(f"{p['name']}: {p['type']}" for p in spec.parameters)
    lines.append(f"lemma IsVacuous({params})")
    lines.append(f"  ensures !({conjunction})")
    lines.append("{}")
    return "\n".join(lines)


def _run_dafny_verify(
    dfy_source: str,
    dafny_bin: Path | str | None = None,
    *,
    extract_counterexample: bool = False,
) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as tmp:
        dfy_path = Path(tmp) / "check.dfy"
        dfy_path.write_text(dfy_source, encoding="utf-8")
        args = ["--extract-counterexample", str(dfy_path)] if extract_counterexample else [str(dfy_path)]
        res = run_dafny("verify", args, dafny_bin=dafny_bin)
    return res.returncode == 0 and not res.timed_out, res.combined


def check_non_vacuity(
    spec: DraftSpec,
    *,
    dafny_bin: Path | str | None = None,
    strict: bool = False,
    verifier_fn: Callable[[str], tuple[bool, str]] | None = None,
) -> NonVacuityResult:
    """Prove that `spec.requires` admits at least one valid input state.

    Two-step check grounded in Dafny 4.11.0 behavior:
      1. Run `lemma IsVacuous(<params>) ensures !(<requires>) {}` with
         `--extract-counterexample`. If it verifies, the preconditions are
         provably contradictory (`status="vacuous"`, hard fail).
      2. Extract candidate witness bindings from Z3's counterexample (filling
         unconstrained params with type-safe defaults) and mechanically verify
         them with a constructive `lemma NonVacuous() returns (<params>)`.
         Never trusts `--extract-counterexample`'s unverified model on its own.

    `verifier_fn` is injectable for deterministic unit tests (signature:
    `dfy_source -> (passed, raw_output)`).
    """
    if not spec.requires:
        return NonVacuityResult(
            status="non_vacuous",
            passed=True,
            detail="no requires clauses; preconditions are trivially satisfiable",
        )

    run_is_vacuous = verifier_fn or (
        lambda src: _run_dafny_verify(src, dafny_bin=dafny_bin, extract_counterexample=True)
    )
    run_non_vacuous = verifier_fn or (
        lambda src: _run_dafny_verify(src, dafny_bin=dafny_bin, extract_counterexample=False)
    )

    is_vacuous_src = build_is_vacuous_dfy(spec)
    unsat_passed, unsat_output = run_is_vacuous(is_vacuous_src)
    if unsat_passed:
        return NonVacuityResult(
            status="vacuous",
            passed=False,
            detail="preconditions are provably contradictory (no valid input state satisfies all requires clauses)",
            raw_output=unsat_output,
        )

    param_names = {p["name"] for p in spec.parameters}
    extracted = parse_counterexample_bindings(unsat_output, param_names)
    candidate_witness: dict[str, str] = {}
    all_bound = True
    for p in spec.parameters:
        name = p["name"]
        if name in extracted:
            candidate_witness[name] = extracted[name]
        else:
            default_lit = _default_witness_literal(p["type"])
            if default_lit is None:
                all_bound = False
                break
            candidate_witness[name] = default_lit

    if all_bound:
        non_vacuous_src = build_non_vacuous_dfy(spec, witness=candidate_witness)
        sat_passed, sat_output = run_non_vacuous(non_vacuous_src)
        combined = f"--- IsVacuous ---\n{unsat_output}\n--- NonVacuous ---\n{sat_output}"
        if sat_passed:
            return NonVacuityResult(
                status="non_vacuous",
                passed=True,
                detail="preconditions proven satisfiable by constructive NonVacuous() witness check",
                witness=candidate_witness,
                raw_output=combined,
            )
    else:
        combined = f"--- IsVacuous ---\n{unsat_output}"

    return NonVacuityResult(
        status="unknown",
        passed=not strict,
        detail=(
            "could not prove preconditions satisfiable or contradictory automatically "
            "(likely a complex witness type such as a constrained sequence)"
        ),
        raw_output=combined,
    )


def classify_dafny_diagnostics(raw_output: str, *, allow_stub_errors: bool = True) -> DafnyDiagnostics:
    """Split Dafny CLI output into real errors, framing errors, and trigger noise."""
    unexpected: list[str] = []
    framing: list[str] = []
    trigger_warnings: list[str] = []

    for block in raw_output.split("\n\n"):
        stripped = block.strip()
        if not stripped:
            continue
        if any(marker in stripped for marker in _TRIGGER_NOISE_MARKERS):
            # Capture trigger info/warnings separately so they never pollute
            # user-facing error summaries.
            if "Error:" not in stripped:
                trigger_warnings.append(stripped)
                continue

        if "Error:" not in stripped:
            continue

        if allow_stub_errors and any(marker in stripped for marker in _EXPECTED_STUB_ERROR_MARKERS):
            continue

        if any(marker in stripped for marker in _FRAMING_ERROR_MARKERS):
            framing.append(
                stripped
                + "\nHint: avoid mutable heap state (arrays/classes/reads/modifies); "
                "use pure functional seq<T> and datatype values instead."
            )
            continue

        unexpected.append(stripped)

    return DafnyDiagnostics(
        unexpected_errors=unexpected,
        framing_errors=framing,
        trigger_warnings=trigger_warnings,
    )
