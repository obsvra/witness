"""Symbolic adversarial critique via `lemma AdversaryAttack` + Z3 counterexamples (Unit 5).

Complements Stage [2]'s concrete-pair critique (`witness/critique.py`): instead
of asking the critic LLM to guess concrete `(inputs, output)` numbers by hand,
the critic expresses an undesired-but-spec-compliant behavior as a Dafny
boolean predicate (`attack_predicate`) over the parameters and return value.

Pipeline per proposed attack:
  1. Anti-cheat check on `attack_predicate`.
  2. Synthesize `lemma AdversaryAttack(<params>, <return_name>: <return_type>)`
     with all `spec.requires` and `spec.ensures` as `requires`, and
     `ensures !(<attack_predicate>) {}`.
  3. Run `dafny verify --extract-counterexample`:
       - exit 0 -> mathematically proven safe (`status="defended"`).
       - parse/type error -> discarded (`status="invalid_attack"`).
       - postcondition failure -> parse Z3's `initial state:` counterexample
         bindings (both scalars and sequences like `2 == |s| && 8856 == s[0]`).
  4. Never trust Dafny's unverified counterexample warning on its own: build a
     constructive witness lemma `lemma ConfirmAttack() returns (...)` asserting
     all `spec.requires`, all `spec.ensures`, AND `attack_predicate` on the
     extracted concrete literals, and run `dafny verify`. Only witnesses that
     verify constructively become gate-passed `Finding`s shown to the human.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from witness.critique import DEFAULT_MODEL, Finding
from witness.dafny_runner import DEFAULT_DAFNY_PATH, run_dafny
from witness.draft import DraftSpec
from witness.llm import StructuredRequest, call_structured, resolve_stage_config
from witness.sanity_gate import (
    _default_witness_literal,
    check_anti_cheat,
    classify_dafny_diagnostics,
)

MAX_RECONSTRUCTED_SEQ_LEN = 64

_LEN_EQ_LEFT_RE = re.compile(r"^(?P<len>\d+)\s*==\s*\|(?P<var>[A-Za-z_][A-Za-z0-9_']*)\|$")
_LEN_EQ_RIGHT_RE = re.compile(r"^\|(?P<var>[A-Za-z_][A-Za-z0-9_']*)\|\s*==\s*(?P<len>\d+)$")
_ELEM_EQ_LEFT_RE = re.compile(r"^(?P<val>.+?)\s*==\s*(?P<var>[A-Za-z_][A-Za-z0-9_']*)\[(?P<idx>\d+)\]$")
_ELEM_EQ_RIGHT_RE = re.compile(r"^(?P<var>[A-Za-z_][A-Za-z0-9_']*)\[(?P<idx>\d+)\]\s*==\s*(?P<val>.+?)$")
_SCALAR_EQ_RE = re.compile(r"^(?P<lhs>.+?)\s*==\s*(?P<rhs>.+?)$")

SYMBOLIC_CRITIQUE_PROMPT = """\
You are an adversarial formal-methods reviewer. You will be given:
1. The original natural-language requirement, verbatim.
2. A formal Dafny specification (signature, helpers, requires, ensures).

Your job is to find behaviors that SATISFY the literal Dafny specification
(`requires` and `ensures`) yet might surprise or violate the user's intent,
expressed as **symbolic Dafny attack predicates** that an SMT solver (Z3)
will try to satisfy with a concrete counterexample.

Produce 3-5 of the sharpest attacks across these categories:
A) WRONG IMPLEMENTATION, RIGHT INPUT — a Dafny boolean `attack_predicate` over
   the method's parameters AND return variable describing an unintended output
   that still obeys `requires` and `ensures` (e.g., `income > 10000 && tax < income * 20 / 100`,
   or `|shares| == 2 && shares[0] < shares[1]`).
B) DEGENERATE INPUT — a Dafny boolean `attack_predicate` describing a legal but
   suspicious boundary/degenerate case (e.g., `totalCents == 0 && numRecipients == 2`,
   or `cap == 0 && requestedFee > 0`).
C) SCOPE ASSUMPTION — an implicit exclusion from types or preconditions (leave
   `attack_predicate` empty for Category C).

Rules for `attack_predicate`:
- Must be a valid Dafny boolean expression referencing ONLY the exact parameter
  names, the exact return variable name, and helper functions already in the spec.
- For sequence variables, pin a small length (e.g., `|shares| == 2 && ...`) so
  Z3 synthesizes a short, human-readable counterexample.
- Never use `assume`, `{:axiom}`, or undefined functions.
- Set `severity` to `"substantive"` for real behavioral/edge-case risks or
  `"nitpick"` for purely stylistic points.
"""

SYMBOLIC_CRITIQUE_TOOL = {
    "type": "function",
    "function": {
        "name": "submit_symbolic_attacks",
        "description": "Submit symbolic adversarial attack predicates against a Dafny specification.",
        "parameters": {
            "type": "object",
            "properties": {
                "attacks": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "category": {"type": "string", "enum": ["A", "B", "C"]},
                            "attack_predicate": {
                                "type": "string",
                                "description": "Valid Dafny boolean expression over params and return var (empty for category C).",
                            },
                            "spec_justification": {"type": "string"},
                            "human_concern": {"type": "string"},
                            "severity": {"type": "string", "enum": ["substantive", "nitpick"]},
                        },
                        "required": ["category", "attack_predicate", "spec_justification", "human_concern"],
                    },
                }
            },
            "required": ["attacks"],
        },
    },
}


@dataclass(frozen=True)
class SymbolicAttack:
    category: str
    attack_predicate: str
    spec_justification: str
    human_concern: str
    severity: str = "substantive"


@dataclass(frozen=True)
class AttackExecutionResult:
    attack: SymbolicAttack
    status: str  # "attack_verified" | "defended" | "invalid_attack" | "unverified_witness" | "extraction_failed"
    finding: Finding | None = None
    extracted_bindings: dict[str, str] = field(default_factory=dict)
    detail: str = ""
    raw_output: str = ""


def _elem_type_of_seq(dafny_type: str) -> str | None:
    t = dafny_type.strip()
    if t.startswith("seq<") and t.endswith(">"):
        return t[4:-1].strip()
    return None


def _normalize_scalar_literal(expr: str) -> str:
    s = expr.strip()
    # Dafny counterexamples sometimes wrap negative numbers in parens: `(-5)`.
    if s.startswith("(") and s.endswith(")") and len(s) >= 3:
        inner = s[1:-1].strip()
        if re.fullmatch(r"-?\d+", inner):
            return inner
    return s


def parse_dafny_counterexample(raw_output: str, var_types: dict[str, str]) -> dict[str, str]:
    """Parse scalar and sequence variable bindings from Dafny 4.11.0
    `--extract-counterexample` output.

    Confirmed empirically against Dafny 4.11.0:
      - Scalars appear as `16185 == income && 2237 == tax;`
      - Sequences appear as `2 == |shares| && 8856 == shares[0] && 8857 == shares[1];`
    """
    var_names = set(var_types)
    scalars: dict[str, str] = {}
    seq_lengths: dict[str, int] = {}
    seq_elems: dict[str, dict[int, str]] = {}

    in_initial_state = False
    conjuncts: list[str] = []
    for line in raw_output.splitlines():
        stripped = line.strip()
        if "initial state:" in stripped:
            in_initial_state = True
            continue
        if not in_initial_state:
            continue
        if stripped.startswith("|") or (stripped == "" and conjuncts):
            break
        if not stripped.startswith("assume "):
            continue
        body = stripped[len("assume ") :].rstrip(";").strip()
        conjuncts.extend(part.strip() for part in body.split("&&") if part.strip())

    for part in conjuncts:
        m = _LEN_EQ_LEFT_RE.match(part) or _LEN_EQ_RIGHT_RE.match(part)
        if m and m.group("var") in var_names:
            seq_lengths[m.group("var")] = int(m.group("len"))
            continue

        m = _ELEM_EQ_LEFT_RE.match(part) or _ELEM_EQ_RIGHT_RE.match(part)
        if m and m.group("var") in var_names:
            seq_elems.setdefault(m.group("var"), {})[int(m.group("idx"))] = _normalize_scalar_literal(m.group("val"))
            continue

        m = _SCALAR_EQ_RE.match(part)
        if m:
            lhs = m.group("lhs").strip()
            rhs = m.group("rhs").strip()
            if rhs in var_names and lhs not in var_names:
                scalars[rhs] = _normalize_scalar_literal(lhs)
            elif lhs in var_names and rhs not in var_names:
                scalars[lhs] = _normalize_scalar_literal(rhs)

    bindings: dict[str, str] = {}
    for var, vtype in var_types.items():
        elem_type = _elem_type_of_seq(vtype)
        if elem_type is not None:
            if var in scalars and scalars[var].startswith("["):
                bindings[var] = scalars[var]
                continue
            elems = seq_elems.get(var, {})
            if var in seq_lengths:
                length = seq_lengths[var]
            elif elems:
                length = max(elems) + 1
            else:
                continue
            if length > MAX_RECONSTRUCTED_SEQ_LEN:
                continue
            default_elem = _default_witness_literal(elem_type) or "0"
            items = [elems.get(i, default_elem) for i in range(length)]
            bindings[var] = "[" + ", ".join(items) + "]"
        elif var in scalars:
            bindings[var] = scalars[var]

    return bindings


def build_adversary_attack_dfy(spec: DraftSpec, attack_predicate: str) -> str:
    """Synthesize `lemma AdversaryAttack` asserting `!(attack_predicate)` holds
    for every spec-compliant `(inputs, return_value)` pair."""
    lines: list[str] = []
    for dt in spec.datatypes:
        lines.append(dt["dafny_code"].rstrip())
        lines.append("")
    for hf in spec.helper_functions:
        lines.append(hf["dafny_code"].rstrip())
        lines.append("")

    all_params = [f"{p['name']}: {p['type']}" for p in spec.parameters]
    all_params.append(f"{spec.return_name}: {spec.return_type}")
    lines.append(f"lemma AdversaryAttack({', '.join(all_params)})")
    for r in spec.requires:
        lines.append(f"  requires {r}")
    for e in spec.ensures:
        lines.append(f"  requires {e}")
    lines.append(f"  ensures !({attack_predicate})")
    lines.append("{}")
    return "\n".join(lines)


def build_confirm_attack_dfy(spec: DraftSpec, attack_predicate: str, bindings: dict[str, str]) -> str:
    """Synthesize constructive `lemma ConfirmAttack()` proving that the exact
    extracted witness satisfies all type invariants, `spec.requires`,
    `spec.ensures`, AND `attack_predicate`."""
    lines: list[str] = []
    for dt in spec.datatypes:
        lines.append(dt["dafny_code"].rstrip())
        lines.append("")
    for hf in spec.helper_functions:
        lines.append(hf["dafny_code"].rstrip())
        lines.append("")

    returns_parts = [f"{p['name']}: {p['type']}" for p in spec.parameters]
    returns_parts.append(f"{spec.return_name}: {spec.return_type}")
    lines.append(f"lemma ConfirmAttack() returns ({', '.join(returns_parts)})")
    for r in spec.requires:
        lines.append(f"  ensures {r}")
    for e in spec.ensures:
        lines.append(f"  ensures {e}")
    lines.append(f"  ensures {attack_predicate}")
    lines.append("{")
    for p in spec.parameters:
        lines.append(f"  {p['name']} := {bindings[p['name']]};")
    lines.append(f"  {spec.return_name} := {bindings[spec.return_name]};")
    lines.append("}")
    return "\n".join(lines)


def _run_dafny_verify(
    dfy_source: str,
    dafny_bin: Path | str | None = None,
    *,
    extract_counterexample: bool = False,
) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as tmp:
        dfy_path = Path(tmp) / "attack.dfy"
        dfy_path.write_text(dfy_source, encoding="utf-8")
        args = ["--extract-counterexample", str(dfy_path)] if extract_counterexample else [str(dfy_path)]
        res = run_dafny("verify", args, dafny_bin=dafny_bin)
    return res.returncode == 0 and not res.timed_out, res.combined


def execute_symbolic_attack(
    spec: DraftSpec,
    attack: SymbolicAttack,
    *,
    dafny_bin: Path | str | None = None,
    attack_verifier_fn: Callable[[str], tuple[bool, str]] | None = None,
    confirm_verifier_fn: Callable[[str], tuple[bool, str]] | None = None,
) -> AttackExecutionResult:
    """Run one symbolic attack through Z3 counterexample extraction and
    constructive witness verification."""
    if attack.category == "C" or not attack.attack_predicate.strip():
        finding = Finding(
            category="C",
            inputs={},
            output=None,
            spec_justification=attack.spec_justification,
            human_concern=attack.human_concern,
            severity=attack.severity,
            gate_passed=True,
            gate_detail="category C, not mechanically checkable",
        )
        return AttackExecutionResult(
            attack=attack,
            status="attack_verified",
            finding=finding,
            detail="category C scope assumption passed through",
        )

    cheat = check_anti_cheat(attack.attack_predicate, backend="dafny")
    if not cheat.passed:
        return AttackExecutionResult(
            attack=attack,
            status="invalid_attack",
            detail="; ".join(cheat.format_errors()),
        )

    run_attack = attack_verifier_fn or (
        lambda src: _run_dafny_verify(src, dafny_bin=dafny_bin, extract_counterexample=True)
    )
    run_confirm = confirm_verifier_fn or (
        lambda src: _run_dafny_verify(src, dafny_bin=dafny_bin, extract_counterexample=False)
    )

    attack_src = build_adversary_attack_dfy(spec, attack.attack_predicate)
    defended, raw_attack_out = run_attack(attack_src)
    if defended:
        return AttackExecutionResult(
            attack=attack,
            status="defended",
            detail="spec mathematically prevents this attack (AdversaryAttack verified)",
            raw_output=raw_attack_out,
        )

    # Guard against syntax/type/resolution errors in the critic's predicate
    # masquerading as a counterexample failure.
    diag = classify_dafny_diagnostics(raw_attack_out, allow_stub_errors=True)
    if diag.unexpected_errors or diag.framing_errors:
        return AttackExecutionResult(
            attack=attack,
            status="invalid_attack",
            detail="attack predicate failed Dafny syntax/type check: "
            + " | ".join(diag.unexpected_errors + diag.framing_errors),
            raw_output=raw_attack_out,
        )

    var_types = {p["name"]: p["type"] for p in spec.parameters}
    var_types[spec.return_name] = spec.return_type
    extracted = parse_dafny_counterexample(raw_attack_out, var_types)

    # Fill unconstrained variables with type-safe defaults; ConfirmAttack will
    # reject any guess that does not actually satisfy requires/ensures/attack.
    full_bindings: dict[str, str] = {}
    missing: list[str] = []
    for var, vtype in var_types.items():
        if var in extracted:
            full_bindings[var] = extracted[var]
        else:
            default_lit = _default_witness_literal(vtype)
            if default_lit is not None:
                full_bindings[var] = default_lit
            else:
                missing.append(var)

    if missing or not extracted:
        return AttackExecutionResult(
            attack=attack,
            status="extraction_failed",
            extracted_bindings=extracted,
            detail=f"Z3 counterexample did not yield usable concrete bindings (missing: {', '.join(missing) or 'all'})",
            raw_output=raw_attack_out,
        )

    confirm_src = build_confirm_attack_dfy(spec, attack.attack_predicate, full_bindings)
    confirmed, raw_confirm_out = run_confirm(confirm_src)
    combined_out = f"--- AdversaryAttack ---\n{raw_attack_out}\n--- ConfirmAttack ---\n{raw_confirm_out}"

    if not confirmed:
        return AttackExecutionResult(
            attack=attack,
            status="unverified_witness",
            extracted_bindings=full_bindings,
            detail="extracted Z3 counterexample failed constructive ConfirmAttack() verification",
            raw_output=combined_out,
        )

    inputs = {p["name"]: full_bindings[p["name"]] for p in spec.parameters}
    output = full_bindings[spec.return_name]
    finding = Finding(
        category=attack.category,
        inputs=inputs,
        output=output,
        spec_justification=attack.spec_justification,
        human_concern=attack.human_concern,
        severity=attack.severity,
        gate_passed=True,
        gate_detail="symbolic Z3 counterexample verified constructively against spec and attack predicate",
    )
    return AttackExecutionResult(
        attack=attack,
        status="attack_verified",
        finding=finding,
        extracted_bindings=full_bindings,
        detail="symbolic attack verified with constructive witness",
        raw_output=combined_out,
    )


def build_symbolic_critique_request(
    draft_spec: DraftSpec,
    requirement: str,
    *,
    model: str | None = None,
    provider: str | None = None,
    thinking_budget: int | None = None,
    cached_content: str | None = None,
    prior_decisions_summary: str | None = None,
    load_dotenv: bool = True,
    auto_detect_key: bool = True,
) -> StructuredRequest:
    """Build the Stage [2] symbolic critique `StructuredRequest`."""
    config = resolve_stage_config(
        2,
        model=model,
        provider=provider,
        default_model=DEFAULT_MODEL,
        thinking_budget=thinking_budget,
        cached_content=cached_content,
        load_dotenv=load_dotenv,
        auto_detect_key=auto_detect_key,
    )

    sections = [
        f"Original natural-language requirement:\n\n{requirement}",
        f"Formal spec (Dafny):\n\n{draft_spec.to_dafny()}",
    ]
    if prior_decisions_summary:
        sections.append(
            "Already-settled user decisions from earlier review rounds "
            "(do NOT target behaviors the user already accepted; return an empty "
            "attacks list if no substantive gaps remain):\n\n"
            + prior_decisions_summary
        )

    fn = SYMBOLIC_CRITIQUE_TOOL["function"]
    return StructuredRequest(
        system_prompt=SYMBOLIC_CRITIQUE_PROMPT,
        user_content="\n\n".join(sections),
        tool_name=fn["name"],
        tool_description=fn["description"],
        json_schema=fn["parameters"],
        model=config.model,
        max_tokens=2048,
        provider=config.provider,
        thinking_budget=config.thinking_budget,
        cached_content=config.cached_content,
    )


def attacks_from_data(data: dict[str, Any]) -> list[SymbolicAttack]:
    """Parse structured symbolic critique JSON output into `SymbolicAttack` instances."""
    return [
        SymbolicAttack(
            category=a["category"],
            attack_predicate=a.get("attack_predicate", ""),
            spec_justification=a["spec_justification"],
            human_concern=a["human_concern"],
            severity=a.get("severity") or "substantive",
        )
        for a in data.get("attacks", [])
    ]


def propose_symbolic_attacks(
    draft_spec: DraftSpec,
    requirement: str,
    *,
    model: str | None = None,
    client: Any = None,
    provider: str | None = None,
    thinking_budget: int | None = None,
    cached_content: str | None = None,
    prior_decisions_summary: str | None = None,
) -> list[SymbolicAttack]:
    """Call Stage [2]'s critic model to synthesize symbolic Dafny attack predicates."""
    request = build_symbolic_critique_request(
        draft_spec,
        requirement,
        model=model,
        provider=provider,
        thinking_budget=thinking_budget,
        cached_content=cached_content,
        prior_decisions_summary=prior_decisions_summary,
        load_dotenv=(client is None),
        auto_detect_key=(client is None),
    )
    data = call_structured(request, client=client, sleep_fn=time.sleep)
    return attacks_from_data(data)


def symbolic_critique_and_verify(
    draft_spec: DraftSpec,
    requirement: str,
    *,
    model: str | None = None,
    client: Any = None,
    provider: str | None = None,
    thinking_budget: int | None = None,
    cached_content: str | None = None,
    prior_decisions_summary: str | None = None,
    dafny_bin: Path | str | None = None,
    attack_executor: Callable[[DraftSpec, SymbolicAttack], AttackExecutionResult] | None = None,
) -> tuple[list[Finding], list[AttackExecutionResult]]:
    """Propose symbolic attacks and execute/verify each via Z3 + ConfirmAttack.

    Returns `(verified_findings, all_execution_results)`.
    """
    attacks = propose_symbolic_attacks(
        draft_spec,
        requirement,
        model=model,
        client=client,
        provider=provider,
        thinking_budget=thinking_budget,
        cached_content=cached_content,
        prior_decisions_summary=prior_decisions_summary,
    )
    executor = attack_executor or (lambda s, atk: execute_symbolic_attack(s, atk, dafny_bin=dafny_bin))
    results = [executor(draft_spec, atk) for atk in attacks]
    findings = [r.finding for r in results if r.status == "attack_verified" and r.finding is not None]
    return findings, results
