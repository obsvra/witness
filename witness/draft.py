"""Stage [1]: natural-language requirement -> draft Dafny spec, via LLM.

Deliberately produces ONLY a signature + requires/ensures contract, never
an implementation body -- stage [6] (not built yet) is responsible for
that, and stages [2]/[3] need to review the contract before anyone
commits to an implementation against it.

Model is config, not hardcoded (see DESIGN.md's model-selection
decision): resolution order is the `model` argument, then
WITNESS_STAGE1_MODEL, then DEFAULT_MODEL below.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any

from witness.llm import StructuredRequest, call_structured, resolve_stage_config

DEFAULT_MODEL = "claude-sonnet-5"

SYSTEM_PROMPT = """\
You are translating a natural-language software requirement into a \
formal specification in the Dafny verification language. Produce ONLY \
a specification (method signature plus requires/ensures contract) -- \
never write an implementation body. Someone else implements and proves \
it later.

Rules:
- Make every ambiguity in the requirement into a specific, concrete \
choice in the spec. Do not hedge or leave gaps -- pick the most \
natural reading and commit to it. A separate adversarial-review step \
exists specifically to catch cases where your choice was wrong; that \
is not your job here.
- Prefer types and constructs that keep verification automatable: \
nat/int, seq, bool, simple arithmetic and quantifiers over bounded \
ranges. Avoid needing anything beyond what an SMT solver can \
reasonably discharge.
- For any list/collection input or output, use `seq<T>`, never \
`array<T>`. Arrays are mutable, heap-allocated, and need `reads`/`new` \
-- everything downstream of this spec (the adversarial critique's \
verification gate, the fuzz harness) assumes purely functional, \
side-effect-free values throughout. This isn't a style preference, \
it's a hard requirement of the rest of the pipeline.
- Dafny has NO built-in `sum`, `min`, `max`, or `abs` functions. If the \
contract uses a helper concept (e.g. summing a sequence), you MUST define it \
as a complete pure Dafny `function` inside `helper_functions` (for example: \
`function SumSeq(s: seq<int>): int { if |s| == 0 then 0 else s[0] + SumSeq(s[1..]) }`), \
never inline or un-declared.
- Use `requires` for preconditions on the inputs, `ensures` for \
guarantees about the output.
"""

DRAFT_SPEC_TOOL = {
    "name": "submit_draft_spec",
    "description": "Submit the drafted Dafny specification.",
    "input_schema": {
        "type": "object",
        "properties": {
            "helper_functions": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "dafny_code": {"type": "string", "description": "Full Dafny `function` declaration."},
                    },
                    "required": ["name", "dafny_code"],
                },
            },
            "method_name": {"type": "string"},
            "parameters": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {"name": {"type": "string"}, "type": {"type": "string"}},
                    "required": ["name", "type"],
                },
            },
            "return_name": {"type": "string"},
            "return_type": {"type": "string"},
            "requires": {"type": "array", "items": {"type": "string"}},
            "ensures": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["helper_functions", "method_name", "parameters", "return_name", "return_type", "requires", "ensures"],
    },
}

WHYML_SYSTEM_PROMPT = """\
You are translating a natural-language software requirement into a \
formal specification in WhyML, the specification/programming language \
of the Why3 deductive verification platform. Produce ONLY a \
signature plus a requires/ensures contract -- never write a real \
implementation body. Someone else implements and proves it later.

Rules:
- Make every ambiguity in the requirement into a specific, concrete \
choice in the spec. Do not hedge or leave gaps -- pick the most \
natural reading and commit to it. A separate adversarial-review step \
exists specifically to catch cases where your choice was wrong; that \
is not your job here.
- Contracts (requires/ensures) can ONLY be attached to a `let function` \
(or `let`) declaration, never a plain `function`/`predicate` -- those \
are pure logic declarations with no Hoare-style contract syntax. This \
is a hard WhyML rule, not a style choice: a plain `function` with \
`requires`/`ensures` on it will not even parse.
- Give every parameter its own explicit type annotation, e.g. \
`(requested: int) (cap: int)`, not Dafny-style grouped parameters like \
`(requested cap: int)`.
- Refer to the return value in `ensures` clauses using WhyML's `result` \
keyword.
- Prefer `int` and simple arithmetic/quantifiers over bounded ranges -- \
keep verification automatable.
- If the contract needs a helper concept, define it as a separate \
WhyML `let function`, not inline.
"""

WHYML_SUBMIT_TOOL = {
    "name": "submit_draft_spec",
    "description": "Submit the drafted WhyML specification.",
    "input_schema": {
        "type": "object",
        "properties": {
            "helper_functions": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "whyml_code": {"type": "string", "description": "Full WhyML `let function` declaration."},
                    },
                    "required": ["name", "whyml_code"],
                },
            },
            "method_name": {"type": "string"},
            "parameters": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {"name": {"type": "string"}, "type": {"type": "string"}},
                    "required": ["name", "type"],
                },
            },
            "return_name": {"type": "string"},
            "return_type": {"type": "string"},
            "requires": {"type": "array", "items": {"type": "string"}},
            "ensures": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["helper_functions", "method_name", "parameters", "return_name", "return_type", "requires", "ensures"],
    },
}


@dataclass(frozen=True)
class DraftSpec:
    method_name: str
    parameters: list[dict]
    return_name: str
    return_type: str
    requires: list[str]
    ensures: list[str]
    helper_functions: list[dict] = field(default_factory=list)
    datatypes: list[dict] = field(default_factory=list)

    def to_dafny(self) -> str:
        """Render as .dfy-shaped text: datatypes + helpers + signature + contract, no body.

        Confirmed against the real toolchain: this renders as
        syntactically valid Dafny (no parse/resolution errors) -- the
        only errors `dafny verify` reports on it are the expected ones
        (unproven postconditions, plus a definite-assignment error on
        the out-parameter, both because the body is just a stub comment,
        not evidence of a malformed spec).
        """
        lines: list[str] = []
        for dt in self.datatypes:
            lines.append(dt["dafny_code"].rstrip())
            lines.append("")
        for hf in self.helper_functions:
            lines.append(hf["dafny_code"].rstrip())
            lines.append("")
        params = ", ".join(f"{p['name']}: {p['type']}" for p in self.parameters)
        lines.append(f"method {self.method_name}({params}) returns ({self.return_name}: {self.return_type})")
        for r in self.requires:
            lines.append(f"  requires {r}")
        for e in self.ensures:
            lines.append(f"  ensures {e}")
        lines.append("{")
        lines.append("  // implementation goes here -- stage [6], not this stage")
        lines.append("}")
        return "\n".join(lines)

    def to_whyml(self) -> str:
        """Render as .mlw-shaped text: a module wrapping a `let function`
        signature + contract, no real implementation.

        Confirmed against the real toolchain (2026-08-25): `why3 prove
        --type-only` and `--parse-only` both pass cleanly on exactly this
        shape, and a full `why3 prove -P Alt-Ergo` attempt against the
        `any <type>` stub correctly returns `Unknown` (an honest "can't
        prove an unimplemented stub", not a crash or a false verify) --
        the same "expected, not a malformed spec" signal Dafny's stub
        produces. Two WhyML-specific rules that don't exist in Dafny,
        confirmed empirically via a live draft/syntax-check/retry cycle,
        not guessed: contracts only attach to `let function`, never plain
        `function`; and every parameter needs its own type annotation
        (WhyML doesn't support Dafny-style grouped params).
        """
        module_name = self.method_name[0].upper() + self.method_name[1:]
        lines: list[str] = [f"module {module_name}", "", "  use int.Int", ""]
        for hf in self.helper_functions:
            code = hf.get("whyml_code", "")
            for line in code.rstrip().splitlines():
                lines.append(f"  {line}")
            lines.append("")
        params = " ".join(f"({p['name']}: {p['type']})" for p in self.parameters)
        lines.append(f"  let function {self.method_name} {params} : {self.return_type}")
        for r in self.requires:
            lines.append(f"    requires {{ {r} }}")
        for e in self.ensures:
            lines.append(f"    ensures  {{ {e} }}")
        lines.append(f"  = any {self.return_type}")
        lines.append("")
        lines.append("end")
        return "\n".join(lines)


def _draft_spec_from_data(data: dict[str, Any]) -> DraftSpec:
    return DraftSpec(
        method_name=data["method_name"],
        parameters=data["parameters"],
        return_name=data["return_name"],
        return_type=data["return_type"],
        requires=data["requires"],
        ensures=data["ensures"],
        helper_functions=data.get("helper_functions", []),
        datatypes=data.get("datatypes", []),
    )


def build_draft_request(
    requirement: str,
    *,
    model: str | None = None,
    previous_attempt: str | None = None,
    previous_error: str | None = None,
    backend: str = "dafny",
    provider: str | None = None,
    thinking_budget: int | None = None,
    cached_content: str | None = None,
    feedback_constraints: str | None = None,
    load_dotenv: bool = True,
    auto_detect_key: bool = True,
) -> StructuredRequest:
    """Build the Stage [1] `StructuredRequest` without executing the LLM call."""
    config = resolve_stage_config(
        1,
        model=model,
        provider=provider,
        default_model=DEFAULT_MODEL,
        thinking_budget=thinking_budget,
        cached_content=cached_content,
        load_dotenv=load_dotenv,
        auto_detect_key=auto_detect_key,
    )

    label = "Dafny" if backend == "dafny" else "WhyML"
    parts = [f"Natural-language requirement:\n\n{requirement}"]
    if feedback_constraints:
        parts.append(
            "User confirmation feedback from prior review round(s) -- revise the "
            "specification so that EVERY accepted behavior remains permitted and "
            "EVERY rejected behavior is excluded (keep the same method and "
            "parameter names unless a rejection specifically requires changing a "
            "type or signature):\n\n"
            + feedback_constraints
        )
    if previous_attempt is not None:
        parts.append(f"Previous attempt (failed {label} sanity/syntax/constraint gate):\n\n{previous_attempt}")
        err_text = previous_error or ""
        if backend == "dafny" and "unresolved identifier" in err_text.lower():
            err_text += (
                "\n\nHint: Dafny has no built-in `sum`/`min`/`max`/`abs` functions — "
                "declare every helper referenced in requires/ensures inside `helper_functions`."
            )
        parts.append(f"Gate error:\n\n{err_text}")

    system_prompt = SYSTEM_PROMPT if backend == "dafny" else WHYML_SYSTEM_PROMPT
    tool = DRAFT_SPEC_TOOL if backend == "dafny" else WHYML_SUBMIT_TOOL

    return StructuredRequest(
        system_prompt=system_prompt,
        user_content="\n\n".join(parts),
        tool_name=tool["name"],
        tool_description=tool["description"],
        json_schema=tool["input_schema"],
        model=config.model,
        max_tokens=2048,
        provider=config.provider,
        thinking_budget=config.thinking_budget,
        cached_content=config.cached_content,
    )


def draft_spec(
    requirement: str,
    model: str | None = None,
    client: Any = None,
    previous_attempt: str | None = None,
    previous_error: str | None = None,
    backend: str = "dafny",
    provider: str | None = None,
    thinking_budget: int | None = None,
    cached_content: str | None = None,
    feedback_constraints: str | None = None,
) -> DraftSpec:
    """Call stage [1]'s LLM to draft a spec from `requirement`.

    Supports Gemini Developer API (`GOOGLE_API_KEY`), Anthropic, and
    OpenRouter/OpenAI via `witness.llm`. `client` is injectable for testing
    (duck-typed across `.call_structured`, `.models`, `.messages`, and `.chat`).

    `previous_attempt`/`previous_error` mirror stage [6]'s retry-with-
    feedback pattern (witness/implement.py) -- pass the prior rendered
    spec and the exact sanity/syntax/constraint-gate error to ask for a
    corrected redraft.

    `feedback_constraints`: optional formatted summary of user-accepted and
    user-rejected behaviors from earlier confirmation rounds (used by
    `witness.converge` to revise a spec without regressing accepted examples).

    `backend`: "dafny" (default, unchanged behavior) or "whyml" -- selects
    the system prompt, tool schema, and rendering format.
    """
    request = build_draft_request(
        requirement,
        model=model,
        previous_attempt=previous_attempt,
        previous_error=previous_error,
        backend=backend,
        provider=provider,
        thinking_budget=thinking_budget,
        cached_content=cached_content,
        feedback_constraints=feedback_constraints,
        load_dotenv=(client is None),
        auto_detect_key=(client is None),
    )
    data = call_structured(request, client=client)
    return _draft_spec_from_data(data)
