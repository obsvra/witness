"""Stage [6]: LLM-guided proof construction.

Given a spec (a DraftSpec, post-lock), generates a candidate
implementation and iterates against REAL Dafny verifier feedback until
it verifies or a retry budget is exhausted. This is the "off-the-shelf
model + scaffolding is adequate" claim from DESIGN.md's Model selection
section (citing DafnyPro's 86% on DafnyBench with plain Claude Sonnet
plus scaffolding) -- tested for real here against this project's own
hardest known case, not just cited from someone else's benchmark.

On success: a complete, verified .dfy. On exhaustion: falls through to
the EXISTING stage [5]-[7] machinery (witness.verifier + witness.fuzz,
via witness.cache) to determine REFUTED vs UNKNOWN -- stage 6 doesn't
reinvent that disambiguation, the CLI just hands off to what already
exists.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from witness.dafny_runner import DEFAULT_DAFNY_PATH, verify_dafny_text
from witness.draft import DraftSpec
from witness.llm import StructuredRequest, call_structured, resolve_stage_config
from witness.sanity_gate import check_anti_cheat, run_dafny_audit_text

DEFAULT_MODEL = "claude-sonnet-5"
DEFAULT_MAX_ATTEMPTS = 5

SYSTEM_PROMPT = """\
You are implementing a Dafny method body to satisfy a given formal \
specification. You will be given the full spec (helper functions, \
method signature, requires/ensures), and on retries, your previous \
attempt and the exact verifier error output.

Produce a method body that satisfies every ensures clause.

Rules:
- Loops need explicit `invariant` clauses -- Dafny does not infer them.
- If reasoning about a recursively-defined helper function requires an \
inductive fact Dafny can't derive automatically on its own (e.g. \
relating an operation on a sequence built by appending, to a \
definition that recurses from the head), define an additional Dafny \
`lemma` proving that fact with its own inductive proof body, and call \
it at the point where the invariant needs it -- don't try to force the \
reasoning entirely into the loop invariant.
- Read the verifier error carefully on retries -- it names the exact \
clause and location that failed.
"""

IMPLEMENT_TOOL = {
    "name": "submit_implementation",
    "description": "Submit the method body and any additional helper lemmas needed to verify it.",
    "input_schema": {
        "type": "object",
        "properties": {
            "method_body": {"type": "string", "description": "Full method body, WITHOUT the enclosing braces."},
            "additional_lemmas": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {"name": {"type": "string"}, "dafny_code": {"type": "string"}},
                    "required": ["name", "dafny_code"],
                },
            },
        },
        "required": ["method_body", "additional_lemmas"],
    },
}


@dataclass(frozen=True)
class ImplementResult:
    success: bool
    dfy_text: str
    attempts: int
    last_error: str | None = None


def assemble_dafny(spec: DraftSpec, method_body: str, additional_lemmas: list[dict]) -> str:
    lines = [dt["dafny_code"].rstrip() for dt in spec.datatypes]
    lines.extend(hf["dafny_code"].rstrip() for hf in spec.helper_functions)
    for lemma in additional_lemmas:
        lines.append(lemma["dafny_code"].rstrip())
    params = ", ".join(f"{p['name']}: {p['type']}" for p in spec.parameters)
    lines.append(f"method {spec.method_name}({params}) returns ({spec.return_name}: {spec.return_type})")
    for r in spec.requires:
        lines.append(f"  requires {r}")
    for e in spec.ensures:
        lines.append(f"  ensures {e}")
    lines.append("{")
    lines.append(method_body.rstrip())
    lines.append("}")
    return "\n".join(lines)


def build_implement_request(
    spec: DraftSpec,
    *,
    previous_attempt: str | None = None,
    previous_error: str | None = None,
    model: str | None = None,
    provider: str | None = None,
    thinking_budget: int | None = None,
    cached_content: str | None = None,
    load_dotenv: bool = True,
    auto_detect_key: bool = True,
) -> StructuredRequest:
    """Build the Stage [6] implementation synthesis `StructuredRequest`."""
    config = resolve_stage_config(
        6,
        model=model,
        provider=provider,
        default_model=DEFAULT_MODEL,
        thinking_budget=thinking_budget,
        cached_content=cached_content,
        load_dotenv=load_dotenv,
        auto_detect_key=auto_detect_key,
    )

    parts = [f"Spec to implement:\n\n{spec.to_dafny()}"]
    if previous_attempt is not None:
        parts.append(f"Previous attempt (failed verification):\n\n{previous_attempt}")
        parts.append(f"Verifier output:\n\n{previous_error}")

    return StructuredRequest(
        system_prompt=SYSTEM_PROMPT,
        user_content="\n\n".join(parts),
        tool_name=IMPLEMENT_TOOL["name"],
        tool_description=IMPLEMENT_TOOL["description"],
        json_schema=IMPLEMENT_TOOL["input_schema"],
        model=config.model,
        max_tokens=4096,
        provider=config.provider,
        thinking_budget=config.thinking_budget,
        cached_content=config.cached_content,
    )


def _generate_candidate(
    spec: DraftSpec,
    previous_attempt: str | None,
    previous_error: str | None,
    model: str | None,
    client: Any,
    provider: str | None = None,
    thinking_budget: int | None = None,
    cached_content: str | None = None,
) -> tuple[str, list[dict]]:
    request = build_implement_request(
        spec,
        previous_attempt=previous_attempt,
        previous_error=previous_error,
        model=model,
        provider=provider,
        thinking_budget=thinking_budget,
        cached_content=cached_content,
        load_dotenv=(client is None),
        auto_detect_key=(client is None),
    )
    data = call_structured(request, client=client)
    return data["method_body"], data.get("additional_lemmas", [])


def _verify_text(dfy_text: str, dafny_bin: Path | str | None = None) -> tuple[bool, str]:
    res = verify_dafny_text(dfy_text, dafny_bin=dafny_bin, filename="candidate.dfy")
    return res.returncode == 0 and not res.timed_out, res.combined


def implement_and_verify(
    spec: DraftSpec,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    model: str | None = None,
    client: Any = None,
    dafny_bin: Path | str | None = None,
    provider: str | None = None,
    thinking_budget: int | None = None,
    cached_content: str | None = None,
    check_cheat: bool = True,
    synthesizer: Any = None,
) -> ImplementResult:
    """Generate -> anti-cheat gate -> verify -> feed error back -> regenerate.

    When `synthesizer` is passed (a registered synthesizer name or a
    `ProofSynthesizer` instance), delegates through `witness.backends` so
    external engines (e.g. DafnyPro, custom LLM loops) run behind the exact
    same §0 anti-cheat, audit, and contract-binding gates.
    """
    if synthesizer is not None:
        from witness.backends import DafnyBackend, get_synthesizer
        from witness.spec_ir import spec_ir_from_draft

        synth = get_synthesizer(synthesizer) if isinstance(synthesizer, str) else synthesizer
        backend = DafnyBackend(dafny_bin=dafny_bin)
        ir = spec_ir_from_draft(spec)
        synth_res = synth.synthesize(
            ir,
            backend,
            max_attempts=max_attempts,
            model=model,
            client=client,
            dafny_bin=dafny_bin,
            provider=provider,
            thinking_budget=thinking_budget,
            cached_content=cached_content,
        )
        return ImplementResult(
            success=synth_res.success,
            dfy_text=synth_res.source_text,
            attempts=synth_res.attempts,
            last_error=synth_res.last_error,
        )

    previous_attempt: str | None = None
    previous_error: str | None = None
    dfy_text = ""

    for attempt in range(1, max_attempts + 1):
        method_body, lemmas = _generate_candidate(
            spec,
            previous_attempt,
            previous_error,
            model,
            client,
            provider=provider,
            thinking_budget=thinking_budget,
            cached_content=cached_content,
        )
        dfy_text = assemble_dafny(spec, method_body, lemmas)

        if check_cheat:
            cheat_result = check_anti_cheat(dfy_text, backend="dafny")
            if not cheat_result.passed:
                previous_attempt = dfy_text
                previous_error = "\n".join(cheat_result.format_errors())
                continue
            audit_result = run_dafny_audit_text(dfy_text, dafny_bin=dafny_bin)
            if not audit_result.passed:
                previous_attempt = dfy_text
                previous_error = "\n".join(audit_result.format_errors())
                continue

        passed, output = _verify_text(dfy_text, dafny_bin)
        if passed:
            return ImplementResult(success=True, dfy_text=dfy_text, attempts=attempt)
        previous_attempt = dfy_text
        previous_error = output

    return ImplementResult(success=False, dfy_text=dfy_text, attempts=max_attempts, last_error=previous_error)
