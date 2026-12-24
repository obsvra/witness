"""Stage [1] Two-Step Synthesis: Ontology Extraction + Locked-Vocabulary Contracts (Unit 6).

Splits NL -> Dafny spec synthesis into two sequential sub-steps (HANDOFF Stage 1)
to prevent ad-hoc predicate and signature drift on richer domain specs:

  Step 1a (`extract_ontology` / `extract_and_check_ontology`):
    Extracts pure domain `datatype` definitions, the method signature
    (parameters + return value), and upfront structured `ambiguity_questions`
    where the NL allows multiple valid readings. Mechanically syntax-checks
    the Dafny datatype/signature skeleton before proceeding.

  Ambiguity Elicitation (`elicit_ambiguities`):
    Walks structured clarifying questions past the user (or uses programmatic
    answers / defaults in automated evals) before heavy contract synthesis.

  Step 1b (`draft_from_ontology`):
    Synthesizes ONLY `helper_functions` (pure `function` / `ghost predicate`),
    `requires`, and `ensures` over the LOCKED `OntologyModel` — signature and
    datatype vocabulary drift are prevented by construction.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from witness.draft import DEFAULT_MODEL, DraftSpec
from witness.llm import StructuredRequest, call_structured, resolve_stage_config
from witness.syntax_gate import DEFAULT_MAX_DRAFT_ATTEMPTS, SyntaxCheckResult, check_draft_syntax

ONTOLOGY_SYSTEM_PROMPT = """\
You are performing Step 1a of formal specification synthesis in Dafny:
Ontology & State Model Extraction.

Extract ONLY the domain vocabulary and method signature — do NOT write
behavioral `requires`/`ensures` contracts yet.

Rules:
- Model domain entities, records, and finite state machines using pure
  algebraic Dafny `datatype` declarations (e.g., `datatype Pair = Pair(key: int, val: int)`
  or `datatype OrderState = Pending | Paid | Cancelled`).
- Avoid mutable heap classes (`class`, `array<T>`, `reads`, `modifies`). Use
  pure functional values (`nat`, `int`, `bool`, `seq<T>`, `set<T>`, `map<K,V>`,
  and algebraic `datatype`s) throughout.
- Only define `datatypes` when the requirement actually needs composite
  entities or enum states; leave `datatypes` empty for simple scalar/sequence
  functions.
- Emit 0-3 sharp `ambiguity_questions` ONLY when the requirement leaves a
  genuinely consequential interpretation open (e.g., inclusive vs. strict
  boundary, cliff vs. marginal rate, tie-break rule, empty-input behavior).
  For each question, provide 2-3 concrete `options` and a sensible
  `default_assumption`.
"""

ONTOLOGY_TOOL = {
    "name": "submit_ontology",
    "description": "Submit the extracted Dafny datatypes, method signature, and upfront ambiguity questions.",
    "input_schema": {
        "type": "object",
        "properties": {
            "datatypes": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "dafny_code": {"type": "string", "description": "Full Dafny `datatype` declaration."},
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
            "ambiguity_questions": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "question_id": {"type": "string"},
                        "question": {"type": "string"},
                        "options": {"type": "array", "items": {"type": "string"}},
                        "default_assumption": {"type": "string"},
                    },
                    "required": ["question_id", "question", "options", "default_assumption"],
                },
            },
        },
        "required": ["datatypes", "method_name", "parameters", "return_name", "return_type", "ambiguity_questions"],
    },
}

CONTRACT_SYNTHESIS_SYSTEM_PROMPT = """\
You are performing Step 1b of formal specification synthesis in Dafny:
Contract & Invariant Synthesis over a LOCKED domain ontology and method signature.

You MUST NOT change the method name, parameter names/types, return name/type,
or datatypes — they are already locked. Produce ONLY:
  - `helper_functions`: pure Dafny `function` or `ghost predicate` declarations
  - `requires`: precondition expressions
  - `ensures`: postcondition expressions

Rules:
- Use pure functional/ghost constructs (`function`, `ghost predicate`, `seq<T>`,
  `multiset(...)`, bounded `forall`). Never use mutable heap classes, `array<T>`,
  `reads`, `modifies`, `assume`, or `{:axiom}`.
- For relational / order-preservation properties (such as stable sorting), prefer
  an executable recursive projection helper (e.g., `function FilterKey(s: seq<Pair>, k: int): seq<Pair>`
  checking `FilterKey(sorted, k) == FilterKey(xs, k)`) rather than an unprovable
  let-such-that (`var j :| ...`) expression.
- Honor every user clarification from upfront ambiguity elicitation and every
  accepted/rejected constraint from prior review rounds.
"""

CONTRACT_SYNTHESIS_TOOL = {
    "name": "submit_locked_contracts",
    "description": "Submit pure helper functions, requires, and ensures over the locked ontology signature.",
    "input_schema": {
        "type": "object",
        "properties": {
            "helper_functions": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "dafny_code": {
                            "type": "string",
                            "description": "Full Dafny `function` or `ghost predicate` declaration.",
                        },
                    },
                    "required": ["name", "dafny_code"],
                },
            },
            "requires": {"type": "array", "items": {"type": "string"}},
            "ensures": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["helper_functions", "requires", "ensures"],
    },
}


@dataclass(frozen=True)
class AmbiguityQuestion:
    question_id: str
    question: str
    options: list[str]
    default_assumption: str


@dataclass(frozen=True)
class OntologyModel:
    method_name: str
    parameters: list[dict]
    return_name: str
    return_type: str
    datatypes: list[dict] = field(default_factory=list)
    ambiguity_questions: list[AmbiguityQuestion] = field(default_factory=list)

    def to_draft_skeleton(self) -> DraftSpec:
        """Render as an empty-contract DraftSpec for mechanical parse/type checking."""
        return DraftSpec(
            method_name=self.method_name,
            parameters=self.parameters,
            return_name=self.return_name,
            return_type=self.return_type,
            requires=[],
            ensures=[],
            helper_functions=[],
            datatypes=self.datatypes,
        )

    def to_dafny_skeleton(self) -> str:
        return self.to_draft_skeleton().to_dafny()


def _ontology_from_data(data: dict[str, Any]) -> OntologyModel:
    questions = [
        AmbiguityQuestion(
            question_id=q["question_id"],
            question=q["question"],
            options=list(q.get("options", [])),
            default_assumption=q["default_assumption"],
        )
        for q in data.get("ambiguity_questions", [])
    ]
    return OntologyModel(
        method_name=data["method_name"],
        parameters=list(data["parameters"]),
        return_name=data["return_name"],
        return_type=data["return_type"],
        datatypes=list(data.get("datatypes", [])),
        ambiguity_questions=questions,
    )


def extract_ontology(
    requirement: str,
    *,
    model: str | None = None,
    client: Any = None,
    provider: str | None = None,
    thinking_budget: int | None = None,
    cached_content: str | None = None,
    previous_attempt: str | None = None,
    previous_error: str | None = None,
) -> OntologyModel:
    """Step 1a: extract pure Dafny datatypes, method signature, and ambiguity questions."""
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
    parts = [f"Natural-language requirement:\n\n{requirement}"]
    if previous_attempt is not None:
        parts.append(f"Previous ontology skeleton (failed Dafny syntax/sanity check):\n\n{previous_attempt}")
        parts.append(f"Gate error:\n\n{previous_error}")

    request = StructuredRequest(
        system_prompt=ONTOLOGY_SYSTEM_PROMPT,
        user_content="\n\n".join(parts),
        tool_name=ONTOLOGY_TOOL["name"],
        tool_description=ONTOLOGY_TOOL["description"],
        json_schema=ONTOLOGY_TOOL["input_schema"],
        model=config.model,
        max_tokens=2048,
        provider=config.provider,
        thinking_budget=config.thinking_budget,
        cached_content=config.cached_content,
    )
    data = call_structured(request, client=client)
    return _ontology_from_data(data)


def check_ontology_syntax(
    ontology: OntologyModel,
    *,
    dafny_bin: Path | str | None = None,
) -> SyntaxCheckResult:
    """Verify the extracted datatype + signature skeleton passes anti-cheat and Dafny typechecking."""
    return check_draft_syntax(
        ontology.to_draft_skeleton(),
        dafny_bin=dafny_bin,
        backend="dafny",
        check_vacuity=False,
    )


def extract_and_check_ontology(
    requirement: str,
    *,
    max_attempts: int = DEFAULT_MAX_DRAFT_ATTEMPTS,
    model: str | None = None,
    client: Any = None,
    provider: str | None = None,
    dafny_bin: Path | str | None = None,
    ontology_checker: Callable[[OntologyModel], SyntaxCheckResult] | None = None,
) -> tuple[OntologyModel, SyntaxCheckResult]:
    """Extract ontology with bounded syntax/sanity retry loop."""
    run_check = ontology_checker or (lambda ont: check_ontology_syntax(ont, dafny_bin=dafny_bin))
    previous_attempt: str | None = None
    previous_error: str | None = None
    ontology: OntologyModel | None = None
    result: SyntaxCheckResult | None = None

    for _ in range(max_attempts):
        ontology = extract_ontology(
            requirement,
            model=model,
            client=client,
            provider=provider,
            previous_attempt=previous_attempt,
            previous_error=previous_error,
        )
        result = run_check(ontology)
        if result.passed:
            return ontology, result
        previous_attempt = ontology.to_dafny_skeleton()
        previous_error = "\n".join(result.unexpected_errors)

    assert ontology is not None and result is not None
    return ontology, result


def elicit_ambiguities(
    ontology: OntologyModel,
    *,
    ask: Callable[[str], str] = input,
    answers_fn: Callable[[AmbiguityQuestion], str] | None = None,
    interactive: bool = True,
) -> dict[str, str]:
    """Resolve upfront ambiguity questions before Step 1b contract synthesis.

    - If `answers_fn` is provided, calls `answers_fn(question)` programmatically.
    - Else if `interactive=False`, selects each question's `default_assumption`.
    - Else interactively prompts the user (accepting a 1-based option index,
      free-text answer, or Enter for the default assumption).
    """
    clarifications: dict[str, str] = {}
    for q in ontology.ambiguity_questions:
        if answers_fn is not None:
            clarifications[q.question_id] = answers_fn(q)
            continue
        if not interactive:
            clarifications[q.question_id] = q.default_assumption
            continue

        print(f"\nAmbiguity [{q.question_id}]: {q.question}")
        for idx, opt in enumerate(q.options, 1):
            print(f"  {idx}) {opt}")
        raw = ask(f"Choose option or enter answer [default: {q.default_assumption}]: ").strip()
        if not raw:
            clarifications[q.question_id] = q.default_assumption
        elif raw.isdigit() and 1 <= int(raw) <= len(q.options):
            clarifications[q.question_id] = q.options[int(raw) - 1]
        else:
            clarifications[q.question_id] = raw
    return clarifications


def _format_clarifications(ontology: OntologyModel, clarifications: dict[str, str]) -> str:
    if not clarifications:
        return ""
    q_lookup = {q.question_id: q.question for q in ontology.ambiguity_questions}
    lines: list[str] = []
    for qid, answer in clarifications.items():
        q_text = q_lookup.get(qid, qid)
        lines.append(f"- {q_text}\n  Resolved intent: {answer}")
    return "\n".join(lines)


def draft_from_ontology(
    requirement: str,
    ontology: OntologyModel,
    clarifications: dict[str, str] | None = None,
    *,
    model: str | None = None,
    client: Any = None,
    provider: str | None = None,
    thinking_budget: int | None = None,
    cached_content: str | None = None,
    previous_attempt: str | None = None,
    previous_error: str | None = None,
    feedback_constraints: str | None = None,
) -> DraftSpec:
    """Step 1b: synthesize contracts/helpers over a LOCKED `OntologyModel`."""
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

    parts = [
        f"Natural-language requirement:\n\n{requirement}",
        f"LOCKED Dafny ontology & method signature (do NOT alter names or types):\n\n{ontology.to_dafny_skeleton()}",
    ]
    if clarifications:
        parts.append(
            "User clarifications from upfront ambiguity elicitation:\n\n"
            + _format_clarifications(ontology, clarifications)
        )
    if feedback_constraints:
        parts.append(
            "User confirmation feedback from prior review round(s) -- revise the "
            "requires/ensures/helpers so EVERY accepted behavior remains permitted "
            "and EVERY rejected behavior is excluded:\n\n"
            + feedback_constraints
        )
    if previous_attempt is not None:
        parts.append(f"Previous attempt (failed Dafny sanity/syntax/constraint gate):\n\n{previous_attempt}")
        parts.append(f"Gate error:\n\n{previous_error}")

    request = StructuredRequest(
        system_prompt=CONTRACT_SYNTHESIS_SYSTEM_PROMPT,
        user_content="\n\n".join(parts),
        tool_name=CONTRACT_SYNTHESIS_TOOL["name"],
        tool_description=CONTRACT_SYNTHESIS_TOOL["description"],
        json_schema=CONTRACT_SYNTHESIS_TOOL["input_schema"],
        model=config.model,
        max_tokens=2048,
        provider=config.provider,
        thinking_budget=config.thinking_budget,
        cached_content=config.cached_content,
    )
    data = call_structured(request, client=client)
    return DraftSpec(
        method_name=ontology.method_name,
        parameters=list(ontology.parameters),
        return_name=ontology.return_name,
        return_type=ontology.return_type,
        requires=list(data["requires"]),
        ensures=list(data["ensures"]),
        helper_functions=list(data.get("helper_functions", [])),
        datatypes=list(ontology.datatypes),
    )


def two_step_draft_and_check(
    requirement: str,
    *,
    max_attempts: int = DEFAULT_MAX_DRAFT_ATTEMPTS,
    model: str | None = None,
    client: Any = None,
    provider: str | None = None,
    dafny_bin: Path | str | None = None,
    ask: Callable[[str], str] = input,
    answers_fn: Callable[[AmbiguityQuestion], str] | None = None,
    interactive: bool = True,
    check_vacuity: bool = True,
    strict_vacuity: bool = False,
    ontology_checker: Callable[[OntologyModel], SyntaxCheckResult] | None = None,
    syntax_checker: Callable[[DraftSpec], SyntaxCheckResult] | None = None,
) -> tuple[DraftSpec, SyntaxCheckResult, OntologyModel, dict[str, str]]:
    """Run full Step 1a (ontology + check) -> elicit ambiguities -> Step 1b (contracts + check)."""
    ontology, ont_result = extract_and_check_ontology(
        requirement,
        max_attempts=max_attempts,
        model=model,
        client=client,
        provider=provider,
        dafny_bin=dafny_bin,
        ontology_checker=ontology_checker,
    )
    if not ont_result.passed:
        return ontology.to_draft_skeleton(), ont_result, ontology, {}

    clarifications = elicit_ambiguities(
        ontology,
        ask=ask,
        answers_fn=answers_fn,
        interactive=interactive,
    )

    run_syntax = syntax_checker or (
        lambda s: check_draft_syntax(
            s,
            dafny_bin=dafny_bin,
            backend="dafny",
            check_vacuity=check_vacuity,
            strict_vacuity=strict_vacuity,
        )
    )

    previous_attempt: str | None = None
    previous_error: str | None = None
    spec: DraftSpec | None = None
    result: SyntaxCheckResult | None = None

    for _ in range(max_attempts):
        spec = draft_from_ontology(
            requirement,
            ontology,
            clarifications,
            model=model,
            client=client,
            provider=provider,
            previous_attempt=previous_attempt,
            previous_error=previous_error,
        )
        result = run_syntax(spec)
        if result.passed:
            return spec, result, ontology, clarifications
        previous_attempt = spec.to_dafny()
        previous_error = "\n".join(result.unexpected_errors)

    assert spec is not None and result is not None
    return spec, result, ontology, clarifications
