"""Stage [2]: adversarial critique of a draft spec.

Two pieces, deliberately kept separate:
1. Candidate search (LLM B, via OpenRouter -- a genuinely different
   provider/lineage from stage [1]'s Claude, per DESIGN.md's diversity
   principle) -- finds plausible-but-wrong readings of the draft spec.
2. A mechanical verification gate -- per DESIGN.md, "the more important
   half of this stage." LLM B's claim that a candidate satisfies the
   spec is exactly the kind of unverified model claim this project's
   whole premise says not to trust. Every finding is independently
   re-checked by actually evaluating the spec's own ensures clauses
   against the candidate's claimed (input, output) pair -- reusing the
   same compile-to-Python approach as witness/fuzz.py, applied to a
   checker method built on the fly from the DraftSpec rather than a
   hand-written one.

Assumes the DraftSpec has already passed witness.syntax_gate -- critiquing
something that doesn't even parse is a wasted call.

Retries on a real, confirmed failure mode, not a hypothetical one:
OpenRouter's free tier can return a response with choices=None/empty --
no exception raised, no error field set, just a malformed success
response -- confirmed by reproducing it live (2026-08-24) with the
literal request that crashed witness draft, then watching the identical
request succeed on the very next call. That's a transient provider
issue, not a bug in the request, so this retries a few times before
giving up rather than crashing the whole pipeline (and burning stage
[1]'s already-spent API call) on a single bad response.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from witness.dafny_runner import DEFAULT_DAFNY_PATH, default_dafny_timeout, resolve_dafny_bin
from witness.draft import DraftSpec
from witness.fuzz import run_compiled_checker_subprocess
from witness.llm import (
    OPENROUTER_BASE_URL,
    StructuredRequest,
    call_structured,
    resolve_stage_config,
)

DEFAULT_MODEL = "nvidia/nemotron-3-ultra-550b-a55b:free"
MAX_API_RETRIES = 3
RETRY_DELAY_SECONDS = 2

# DESIGN.md's Prompt 1, adapted: inputs/output are now structured
# (a dict of param name -> Dafny literal value, and a single Dafny
# literal expression string) rather than freeform prose, so the
# verification gate can mechanically reconstruct a checker method
# instead of parsing natural language back into values.
SYSTEM_PROMPT = """\
You are a hostile-but-honest reviewer of a formal specification. You will be given:
1. The original natural-language requirement, verbatim.
2. A formal spec (Dafny) an AI drafted to capture it.

Find every case in one of these three categories:

A) WRONG IMPLEMENTATION, RIGHT INPUT — a concrete (input, output) pair that
   provably satisfies the spec's ensures clauses, but that a reasonable
   person reading the original requirement would call wrong or surprising.
B) DEGENERATE INPUT — an input within the spec's stated domain (satisfies
   all requires clauses) whose obviously-correct output is still worth
   confirming with a human before you assume it's fine.
C) SCOPE ASSUMPTION — an exclusion implied by the type signature or
   preconditions that was never explicitly stated in the requirement.

For each finding, give:
- category (A/B/C)
- inputs: an object mapping EACH parameter name (exactly as given) to a
  Dafny literal value, e.g. {"totalCents": "1", "numRecipients": "2"}
- output: a single Dafny literal expression for the return value, e.g.
  "[0, 1]" (omit for category C -- it has no concrete output)
- spec_justification: one sentence citing the specific spec clause
- human_concern: one sentence on why a human might object
- severity: "substantive" for a real behavioral gap, edge case, or scope
  assumption that could violate user intent; "nitpick" for purely stylistic
  or naming preferences that do not change allowed behaviors
- card_title: optional 5-10 word plain-English headline summarizing the concrete case for a non-engineer reviewer
- plain_summary: optional 1-2 sentence plain-English explanation of why this edge case matters without Dafny syntax
- accept_consequence: optional 1 sentence explaining what accepting this behavior permits in production

Only report what you can justify against the literal spec text — do not
guess at intent beyond what's written. Prioritize the 3-5 sharpest findings
over exhaustive enumeration. Output as structured JSON via the tool call.
"""

CRITIQUE_TOOL = {
    "type": "function",
    "function": {
        "name": "submit_critique",
        "description": "Submit the adversarial critique findings.",
        "parameters": {
            "type": "object",
            "properties": {
                "findings": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "category": {"type": "string", "enum": ["A", "B", "C"]},
                            "inputs": {"type": "object", "additionalProperties": {"type": "string"}},
                            "output": {"type": "string"},
                            "spec_justification": {"type": "string"},
                            "human_concern": {"type": "string"},
                            "severity": {"type": "string", "enum": ["substantive", "nitpick"]},
                            "card_title": {"type": "string"},
                            "plain_summary": {"type": "string"},
                            "accept_consequence": {"type": "string"},
                        },
                        "required": ["category", "inputs", "spec_justification", "human_concern"],
                    },
                }
            },
            "required": ["findings"],
        },
    },
}


@dataclass(frozen=True)
class Finding:
    category: str
    inputs: dict[str, str]
    spec_justification: str
    human_concern: str
    output: str | None = None
    severity: str = "substantive"
    gate_passed: bool | None = None  # None until verify_finding runs
    gate_detail: str | None = None
    output_unique: bool | None = None
    card_title: str | None = None
    plain_summary: str | None = None
    accept_consequence: str | None = None


def _findings_from_data(args: dict[str, Any]) -> list[Finding]:
    return [
        Finding(
            category=f["category"],
            inputs=f.get("inputs") or {},
            output=f.get("output"),
            spec_justification=f.get("spec_justification") or "",
            human_concern=f.get("human_concern") or "",
            severity=f.get("severity") or "substantive",
            card_title=(str(f["card_title"]).strip() or None) if f.get("card_title") is not None else None,
            plain_summary=(str(f["plain_summary"]).strip() or None) if f.get("plain_summary") is not None else None,
            accept_consequence=(
                (str(f["accept_consequence"]).strip() or None)
                if f.get("accept_consequence") is not None
                else None
            ),
        )
        for f in args["findings"]
    ]


def build_critique_request(
    draft_spec: DraftSpec,
    requirement: str,
    *,
    model: str | None = None,
    backend: str = "dafny",
    provider: str | None = None,
    thinking_budget: int | None = None,
    cached_content: str | None = None,
    prior_decisions_summary: str | None = None,
    load_dotenv: bool = True,
    auto_detect_key: bool = True,
) -> StructuredRequest:
    """Build the Stage [2] concrete critique `StructuredRequest`."""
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

    label = "Dafny" if backend == "dafny" else "WhyML"
    rendered_spec = draft_spec.to_dafny() if backend == "dafny" else draft_spec.to_whyml()
    sections = [
        f"Original natural-language requirement:\n\n{requirement}",
        f"Formal spec ({label}):\n\n{rendered_spec}",
    ]
    if prior_decisions_summary:
        sections.append(
            "Already-settled user decisions from earlier review rounds "
            "(do NOT repeat findings the user already accepted; look only for "
            "new or unresolved behavioral gaps — return an empty findings list "
            "if no substantive gaps remain):\n\n"
            + prior_decisions_summary
        )
    user_content = "\n\n".join(sections)

    fn = CRITIQUE_TOOL["function"]
    return StructuredRequest(
        system_prompt=SYSTEM_PROMPT,
        user_content=user_content,
        tool_name=fn["name"],
        tool_description=fn["description"],
        json_schema=fn["parameters"],
        model=config.model,
        max_tokens=2048,
        provider=config.provider,
        thinking_budget=config.thinking_budget,
        cached_content=config.cached_content,
    )


def critique_spec(
    draft_spec: DraftSpec,
    requirement: str,
    model: str | None = None,
    client: Any = None,
    backend: str = "dafny",
    provider: str | None = None,
    thinking_budget: int | None = None,
    cached_content: str | None = None,
    prior_decisions_summary: str | None = None,
) -> list[Finding]:
    """Call stage [2]'s LLM to find plausible-but-wrong readings of `draft_spec`.

    Supports Gemini Developer API (`GOOGLE_API_KEY`), OpenRouter/OpenAI, and
    Anthropic via `witness.llm`. `client` is injectable for testing (duck-typed
    across `.call_structured`, `.models`, `.messages`, and `.chat`).

    `backend`: "dafny" (default) or "whyml" -- only changes which rendering
    of the spec is shown to the critique model; the finding schema and
    everything else here is already backend-agnostic.

    `prior_decisions_summary`: optional formatted list of behaviors the user
    already accepted or rejected in earlier convergence rounds so the critic
    focuses on remaining unexamined gaps rather than repeating settled points.
    """
    request = build_critique_request(
        draft_spec,
        requirement,
        model=model,
        backend=backend,
        provider=provider,
        thinking_budget=thinking_budget,
        cached_content=cached_content,
        prior_decisions_summary=prior_decisions_summary,
        load_dotenv=(client is None),
        auto_detect_key=(client is None),
    )
    data = call_structured(request, client=client, sleep_fn=time.sleep)
    return _findings_from_data(data)


def _parse_arg_literal(value: str, dafny_type: str) -> Any:
    """Parse a finding's Dafny-literal-text argument into a Python value
    for calling the compiled checker directly. Confirmed empirically
    (2026-08-24, after a real crash from blindly calling int() on every
    argument regardless of type -- every prior test case only had scalar
    inputs, this was the first with a seq<...> one): a plain Python list
    is transparently accepted for a seq<...> parameter, no _dafny.Seq
    wrapping needed. Dafny's numeric-sequence literal syntax matches
    JSON array syntax, so json.loads handles it directly. Scope limit,
    not yet hit: this doesn't handle non-JSON-compatible element types
    (nested seqs of seqs, custom datatypes) -- fine for now, revisit if
    a spec with one of those ever reaches this gate.
    """
    t = dafny_type.strip()
    if t.startswith("seq<"):
        return json.loads(value)
    if t == "bool":
        lower = value.strip().lower()
        if lower in ("true", "false"):
            return lower == "true"
        raise ValueError(f"Invalid Dafny bool literal: {value!r}")
    if t == "string":
        return json.loads(value)
    return int(value)


def _to_executable_bool(clause: str) -> str:
    """Rewrite a requires/ensures clause's logic-only `->` into program-
    executable boolean syntax (`not (A) || (B)`), a universally-valid
    rewrite of material implication.

    Necessary because WhyML draws a hard line between "logic" symbols/
    connectives (usable in requires/ensures and plain `function`/
    `predicate` bodies, where `->` is valid) and "program" code (`let`/
    `let function` bodies, where it's a syntax error) -- confirmed
    empirically (2026-08-25) after three failed attempts: a plain
    `function` helper can't be called from program code at all ("used in
    a non-ghost context"), and `->` is rejected outright inside any
    program-level expression. There is no supported bridge for this in
    the CLI (no oracle-injection flag for `any`-typed values), so the
    checker itself must be built in plain executable syntax from the
    start.

    Scope limit, not yet hit: only rewrites the FIRST top-level `->` in
    a clause. Every real clause drafted so far (see witness/draft.py's
    WhyML system prompt) is a single top-level implication or a plain
    comparison with no arrow at all -- fine for now, revisit if a
    genuinely nested/multi-arrow clause ever reaches this gate.
    """
    if " -> " not in clause:
        return clause
    antecedent, consequent = clause.split(" -> ", 1)
    return f"(not ({antecedent})) || ({consequent})"


_CHECKER_OUTPUT_PARAM = "witnessClaimedOutput"


def _build_checker_whyml(spec: DraftSpec) -> str:
    """WhyML equivalent of `_build_checker_dfy`: a plain executable `let`
    function taking the finding's claimed output as an explicit extra
    parameter (never the spec's own `any`-typed return value -- there is
    no implementation yet, and no CLI way to inject a specific claimed
    value into an `any` placeholder's execution), evaluating each
    `ensures` clause in turn and returning the first violated clause's
    text, or "" if all pass. Run directly via `why3 execute` -- no
    compile step, unlike the Dafny path.

    The claimed-output parameter is deliberately NOT named `spec.return_name`
    -- confirmed live (2026-08-25) that a real draft used "result" as its
    return_name (WhyML's own idiomatic convention), which collides with
    `result` being reserved for program-function contracts specifically
    (the same rule that broke a plain `let function` param earlier).
    Every occurrence of `spec.return_name` in each ensures clause is
    substituted for the safe internal name instead.
    """
    module_name = spec.method_name[0].upper() + spec.method_name[1:] + "Check"
    lines = [f"module {module_name}", "", "  use int.Int", ""]
    params = " ".join(f"({p['name']}: {p['type']})" for p in spec.parameters)
    lines.append(f"  let checkCandidate {params} ({_CHECKER_OUTPUT_PARAM}: {spec.return_type}) : string =")
    return_pattern = re.compile(rf"\b{re.escape(spec.return_name)}\b")
    for i, e in enumerate(spec.ensures):
        substituted = return_pattern.sub(_CHECKER_OUTPUT_PARAM, e)
        executable = _to_executable_bool(substituted)
        escaped = e.replace('"', '\\"')
        keyword = "if" if i == 0 else "else if"
        lines.append(f'    {keyword} not ({executable}) then "{escaped}"')
    lines.append('    else ""')
    lines.append("")
    lines.append("end")
    return "\n".join(lines)


def _build_checker_dfy(spec: DraftSpec, finding: Finding) -> str:
    """Build an executable Dafny checker that evaluates BOTH `requires` and
    `ensures` clauses at runtime.

    Explicitly checking `requires` inside the body is essential because
    `dafny build --no-verify --target:py` does not enforce `requires` at
    runtime -- without it, an out-of-domain input (or a degenerate input that
    a revised spec intentionally excluded by strengthening `requires`) would
    falsely appear to satisfy the spec.
    """
    lines = [dt["dafny_code"].rstrip() for dt in spec.datatypes]
    lines.extend(hf["dafny_code"].rstrip() for hf in spec.helper_functions)
    params = ", ".join(f"{p['name']}: {p['type']}" for p in spec.parameters)
    lines.append(f"method CheckCandidate({params}) returns (violated: string)")
    lines.append("{")
    for p in spec.parameters:
        if p["type"].strip() == "nat":
            lines.append(f'  if !({p["name"]} >= 0) {{ return "requires: {p["name"]} >= 0 (nat)"; }}')
    for r in spec.requires:
        escaped = r.replace('"', '\\"')
        lines.append(f'  if !({r}) {{ return "requires: {escaped}"; }}')
    lines.append(f"  var {spec.return_name} := {finding.output};")
    for e in spec.ensures:
        escaped = e.replace('"', '\\"')
        lines.append(f'  if !({e}) {{ return "{escaped}"; }}')
    lines.append('  return "";')
    lines.append("}")
    return "\n".join(lines)


def _verify_finding_whyml(spec: DraftSpec, finding: Finding, why3_bin: str) -> Finding:
    """WhyML equivalent of the Dafny compile-and-run gate: build the
    checker once, run it directly via `why3 execute` with the finding's
    claimed inputs and output as command-line arguments -- no compile
    step, no sys.modules handling, none of the machinery that exists
    only because Dafny's checker pattern requires a compile-to-Python
    round trip."""
    checker_source = _build_checker_whyml(spec)
    module_name = spec.method_name[0].upper() + spec.method_name[1:] + "Check"

    with tempfile.TemporaryDirectory() as tmp:
        mlw_path = Path(tmp) / "checker.mlw"
        mlw_path.write_text(checker_source)

        arg_values = [finding.inputs[p["name"]] for p in spec.parameters] + [finding.output]
        expr = f"checkCandidate {' '.join(arg_values)}"
        result = subprocess.run(
            [why3_bin, "execute", f"--use={module_name}", str(mlw_path), expr],
            capture_output=True,
            text=True,
            timeout=default_dafny_timeout(),
        )

    if result.returncode != 0:
        detail = f"could not mechanically verify this finding -- checker failed to run: {result.stderr.strip()}"
        return Finding(**{**finding.__dict__, "gate_passed": False, "gate_detail": detail})

    # `why3 execute`'s output shape (confirmed live): `result: string = "..."` or `result: string = ""`.
    violated = ""
    for line in result.stdout.splitlines():
        if line.strip().startswith("result:"):
            violated = line.split("=", 1)[1].strip().strip('"')
            break

    passed = violated == ""
    detail = "candidate genuinely satisfies the spec as claimed" if passed else f"model's claim was wrong: {violated}"
    output_unique: bool | None = finding.output_unique
    if passed and binary.exists():
        from witness.confirm import check_output_uniqueness

        output_unique = check_output_uniqueness(spec, finding, dafny_bin=binary)
    return Finding(**{**finding.__dict__, "gate_passed": passed, "gate_detail": detail, "output_unique": output_unique})


def verify_finding(
    spec: DraftSpec,
    finding: Finding,
    dafny_bin: Path | str | None = None,
    backend: str = "dafny",
    why3_bin: str | None = None,
) -> Finding:
    """Mechanically re-check a category A/B finding against the spec's own
    ensures clauses -- never trust the model's claim on its own.

    Category C findings aren't checkable this way (no concrete output to
    evaluate) and pass through with gate_passed=True unconditionally.

    `backend`: "dafny" (default) or "whyml".
    """
    if finding.category == "C" or finding.output is None:
        return Finding(**{**finding.__dict__, "gate_passed": True, "gate_detail": "category C, not mechanically checkable"})

    if backend == "whyml":
        binary = why3_bin or os.environ.get("WITNESS_WHY3_PATH") or "why3"
        return _verify_finding_whyml(spec, finding, binary)

    missing = [p["name"] for p in spec.parameters if p["name"] not in finding.inputs]
    if missing:
        detail = f"could not mechanically verify this finding -- missing parameter(s): {', '.join(missing)}"
        return Finding(**{**finding.__dict__, "gate_passed": False, "gate_detail": detail})

    try:
        arg_values = [_parse_arg_literal(finding.inputs[p["name"]], p["type"]) for p in spec.parameters]
    except (ValueError, json.JSONDecodeError) as e:
        detail = f"could not mechanically verify this finding -- could not parse input literal: {e}"
        return Finding(**{**finding.__dict__, "gate_passed": False, "gate_detail": detail})

    binary = resolve_dafny_bin(dafny_bin)
    checker_source = _build_checker_dfy(spec, finding)

    with tempfile.TemporaryDirectory() as tmp:
        dfy_path = Path(tmp) / "checker.dfy"
        dfy_path.write_text(checker_source)
        out_dir = Path(tmp) / "compiled"
        try:
            subprocess.run(
                [str(binary), "build", "--no-verify", "--target:py", str(dfy_path), "--output", str(out_dir)],
                capture_output=True,
                text=True,
                check=True,
                timeout=default_dafny_timeout(),
            )
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
            err_msg = e.stderr.strip() if getattr(e, "stderr", None) else str(e)
            detail = f"could not mechanically verify this finding -- checker failed to build: {err_msg}"
            return Finding(**{**finding.__dict__, "gate_passed": False, "gate_detail": detail})

        module_dir = out_dir.parent / f"{out_dir.name}-py"
        violated = run_compiled_checker_subprocess(module_dir, "CheckCandidate", arg_values)

    passed = violated == ""
    detail = "candidate genuinely satisfies the spec as claimed" if passed else f"model's claim was wrong: {violated}"
    output_unique: bool | None = finding.output_unique
    if passed and binary.exists():
        from witness.confirm import check_output_uniqueness

        output_unique = check_output_uniqueness(spec, finding, dafny_bin=binary)
    return Finding(**{**finding.__dict__, "gate_passed": passed, "gate_detail": detail, "output_unique": output_unique})


def critique_and_verify(
    draft_spec: DraftSpec,
    requirement: str,
    model: str | None = None,
    client: Any = None,
    backend: str = "dafny",
    provider: str | None = None,
) -> list[Finding]:
    """Full stage [2]: find candidates, then mechanically verify each one.
    Returns only gate-passed findings -- a rejected finding means the
    model's claim didn't hold up, not a real spec/intent gap."""
    findings = critique_spec(draft_spec, requirement, model=model, client=client, backend=backend, provider=provider)
    verified = [verify_finding(draft_spec, f, backend=backend) for f in findings]
    return [f for f in verified if f.gate_passed]
