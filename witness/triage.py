"""Stage 0: Triage & Formalizable Core Isolation (Unit 6 / HANDOFF Stage 0).

Prevents specification blowup on real-world multi-paragraph requirements by
separating:
  - Verifiable Core : pure business rules, state transitions, permissions,
    invariants, financial/data transformations — each distilled into a
    self-contained NL requirement ready for Stage [1].
  - Effectful Shell : UI rendering, HTTP/network I/O, database persistence,
    retries, logging, webhooks/notifications — explicitly excluded from formal
    proof and documented as interface boundaries.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from witness.draft import DEFAULT_MODEL
from witness.llm import StructuredRequest, call_structured, resolve_stage_config

TRIAGE_SYSTEM_PROMPT = """\
You are a formal-methods architect performing Stage 0 triage on an informal
software requirement. Your goal is to prevent specification blowup by cleanly
separating what belongs in formal verification from what belongs in effectful
application plumbing.

Classify the requirement into two lists:
1. `verifiable_core`: pure, deterministic logic suitable for Dafny formal
   verification — state machines, invariants, access/permission rules,
   financial calculations, allocation/scheduling rules, and pure data
   transformations. For EACH component, write a crisp, self-contained
   `requirement` describing ONLY its pure inputs, outputs, and rules (with
   no mention of HTTP, DB, UI, or retries) so it can be fed directly into
   Stage [1] formal spec synthesis.
2. `effectful_shell`: everything that should NOT be formally verified — UI
   rendering, network/HTTP calls, database queries/transactions, retries,
   caching, logging, queues, emails, webhooks, external API side effects.
   Document how each boundary interfaces with the verifiable core.

If the entire requirement is pure infrastructure/UI with no meaningful
formalizable business logic, return an empty `verifiable_core` list.
"""

TRIAGE_TOOL = {
    "name": "submit_triage",
    "description": "Submit the Stage 0 triage separating verifiable core components from effectful shell boundaries.",
    "input_schema": {
        "type": "object",
        "properties": {
            "verifiable_core": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string", "description": "Short PascalCase or snake_case component name."},
                        "summary": {"type": "string"},
                        "requirement": {
                            "type": "string",
                            "description": "Self-contained pure NL requirement ready for Stage [1] spec synthesis.",
                        },
                        "rationale": {"type": "string"},
                    },
                    "required": ["name", "summary", "requirement", "rationale"],
                },
            },
            "effectful_shell": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "summary": {"type": "string"},
                        "boundary_contract": {
                            "type": "string",
                            "description": "How this effectful component exchanges data with the verifiable core.",
                        },
                        "rationale": {"type": "string"},
                    },
                    "required": ["name", "summary", "boundary_contract", "rationale"],
                },
            },
        },
        "required": ["verifiable_core", "effectful_shell"],
    },
}


@dataclass(frozen=True)
class CoreComponent:
    name: str
    summary: str
    requirement: str
    rationale: str


@dataclass(frozen=True)
class ShellBoundary:
    name: str
    summary: str
    boundary_contract: str
    rationale: str


@dataclass(frozen=True)
class TriageResult:
    original_requirement: str
    verifiable_core: list[CoreComponent] = field(default_factory=list)
    effectful_shell: list[ShellBoundary] = field(default_factory=list)

    @property
    def formalizable(self) -> bool:
        return bool(self.verifiable_core)


def triage_requirement(
    requirement: str,
    *,
    model: str | None = None,
    client: Any = None,
    provider: str | None = None,
    thinking_budget: int | None = None,
    cached_content: str | None = None,
) -> TriageResult:
    """Classify an informal requirement into verifiable core vs. effectful shell."""
    config = resolve_stage_config(
        1,
        model=model,
        provider=provider,
        default_model=DEFAULT_MODEL,
        thinking_budget=thinking_budget,
        cached_content=cached_content,
        load_dotenv=(client is None),
        auto_detect_key=(client is None),
    )
    request = StructuredRequest(
        system_prompt=TRIAGE_SYSTEM_PROMPT,
        user_content=f"Informal feature requirement:\n\n{requirement}",
        tool_name=TRIAGE_TOOL["name"],
        tool_description=TRIAGE_TOOL["description"],
        json_schema=TRIAGE_TOOL["input_schema"],
        model=config.model,
        max_tokens=2048,
        provider=config.provider,
        thinking_budget=config.thinking_budget,
        cached_content=config.cached_content,
    )
    data = call_structured(request, client=client)
    core = [
        CoreComponent(
            name=c["name"],
            summary=c["summary"],
            requirement=c["requirement"],
            rationale=c["rationale"],
        )
        for c in data.get("verifiable_core", [])
    ]
    shell = [
        ShellBoundary(
            name=s["name"],
            summary=s["summary"],
            boundary_contract=s["boundary_contract"],
            rationale=s["rationale"],
        )
        for s in data.get("effectful_shell", [])
    ]
    return TriageResult(
        original_requirement=requirement,
        verifiable_core=core,
        effectful_shell=shell,
    )


def format_triage_report(triage: TriageResult) -> str:
    """Render a concise plain-text report of the Stage 0 triage split."""
    lines: list[str] = []
    if triage.verifiable_core:
        lines.append(f"Verifiable Core ({len(triage.verifiable_core)} component(s) targeted for formal spec):")
        for i, c in enumerate(triage.verifiable_core, 1):
            lines.append(f"  {i}. {c.name}: {c.summary}")
            lines.append(f"     Pure requirement: {c.requirement}")
            lines.append(f"     Why verifiable:   {c.rationale}")
    else:
        lines.append("Verifiable Core: NONE (no pure formalizable core identified).")

    if triage.effectful_shell:
        lines.append(f"\nEffectful Shell ({len(triage.effectful_shell)} boundary item(s) excluded from proof):")
        for i, s in enumerate(triage.effectful_shell, 1):
            lines.append(f"  {i}. {s.name}: {s.summary}")
            lines.append(f"     Boundary:         {s.boundary_contract}")
            lines.append(f"     Why excluded:     {s.rationale}")
    return "\n".join(lines)


def triage_result_to_dict(triage: TriageResult) -> dict[str, Any]:
    """Serialize a Stage 0 `TriageResult` into a tool-neutral JSON object (`triage.json`)."""
    return {
        "format_version": "1",
        "original_requirement": triage.original_requirement,
        "verifiable_core": [
            {
                "name": c.name,
                "summary": c.summary,
                "requirement": c.requirement,
                "rationale": c.rationale,
            }
            for c in triage.verifiable_core
        ],
        "unprovable_requirements": [
            {
                "name": s.name,
                "summary": s.summary,
                "boundary_contract": s.boundary_contract,
                "rationale": s.rationale,
            }
            for s in triage.effectful_shell
        ],
    }
