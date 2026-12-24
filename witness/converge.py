"""Closed-loop adversarial confirmation & redraft convergence engine (Unit 3).

Upgrades stages [1]-[3] from detect-and-halt into a bounded refinement loop:

  Round 1..max_rounds:
    1. Draft (or redraft against accumulated accepted + rejected decisions)
       and pass the deterministic sanity/syntax gates (anti-cheat, Dafny
       syntax/framing, constructive NonVacuous).
    2. Mechanically verify the revised spec against EVERY concrete accepted
       and rejected example from prior rounds via `verify_finding`:
         - Every previously accepted concrete (input, output) MUST still pass
           (no silent regressions).
         - Every previously rejected concrete (input, output) MUST now fail
           (violate a `requires` or `ensures` clause — not merely fail to build).
       Violations are fed straight back into Stage [1]'s retry budget before
       the human is ever asked again.
    3. Run Stage [2] adversarial critique (informed of settled decisions) +
       mechanical verification gate, filtering out purely stylistic "nitpick"
       findings and duplicates of already-accepted behaviors.
    4. If no new substantive findings remain — or the human accepts all of
       them — the loop CONVERGES and returns a lock-ready spec + aggregated
       confirmation record.
    5. On rejection, capture optional user clarification, accumulate the new
       constraint, and iterate to the next round up to `max_rounds`.
"""

from __future__ import annotations

from contextlib import nullcontext
from dataclasses import dataclass, field
from pathlib import Path
import re
from typing import Any, Callable

from witness.confirm import DEFAULT_LOG_PATH, ConfirmationResult, Decision, confirm_findings
from witness.critique import Finding, critique_spec, verify_finding
from witness.draft import DraftSpec, draft_spec
from witness.ontology import (
    AmbiguityQuestion,
    OntologyModel,
    draft_from_ontology,
    elicit_ambiguities,
    extract_and_check_ontology,
)
from witness.symbolic_critique import (
    AttackExecutionResult,
    SymbolicAttack,
    symbolic_critique_and_verify,
)
from witness.syntax_gate import DEFAULT_MAX_DRAFT_ATTEMPTS, SyntaxCheckResult, check_draft_syntax
from witness.timing import RunTimer

DEFAULT_MAX_ROUNDS = 3
SUPPORTED_CRITIQUE_MODES = ("concrete", "symbolic", "hybrid")
_UNCHECKABLE_PREFIX = "could not mechanically verify"


@dataclass(frozen=True)
class ConstraintCheckResult:
    passed: bool
    regressed_accepted: list[tuple[Decision, str]] = field(default_factory=list)
    still_permitted_rejected: list[tuple[Decision, str]] = field(default_factory=list)
    uncheckable: list[tuple[Decision, str]] = field(default_factory=list)

    def format_errors(self) -> list[str]:
        errors: list[str] = []
        for decision, detail in self.regressed_accepted:
            f = decision.finding
            errors.append(
                f"Regression on previously ACCEPTED behavior "
                f"inputs={f.inputs}, output={f.output}: revised spec now rejects it ({detail}). "
                f"Restore compatibility with this accepted behavior."
            )
        for decision, detail in self.still_permitted_rejected:
            f = decision.finding
            note_part = f" User note: {decision.note!r}." if decision.note else ""
            errors.append(
                f"Unfixed REJECTED behavior "
                f"inputs={f.inputs}, output={f.output}: revised spec STILL permits it ({detail}).{note_part} "
                f"Strengthen requires/ensures so this behavior is excluded."
            )
        return errors


@dataclass(frozen=True)
class RoundRecord:
    round_number: int
    spec: DraftSpec
    syntax_result: SyntaxCheckResult
    constraint_result: ConstraintCheckResult | None
    findings: list[Finding] = field(default_factory=list)
    skipped_findings: list[Finding] = field(default_factory=list)
    confirmation: ConfirmationResult | None = None


@dataclass(frozen=True)
class DraftCritiqueStepResult:
    status: str  # "findings_ready" | "zero_findings" | "syntax_failed" | "constraint_failed"
    round_number: int
    spec: DraftSpec
    syntax_result: SyntaxCheckResult
    constraint_result: ConstraintCheckResult | None
    substantive_findings: list[Finding] = field(default_factory=list)
    skipped_findings: list[Finding] = field(default_factory=list)
    last_errors: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class ConvergenceResult:
    converged: bool
    status: str  # "converged" | "syntax_failed" | "constraint_failed" | "max_rounds_exceeded"
    spec: DraftSpec | None
    confirmation: ConfirmationResult | None
    rounds: list[RoundRecord] = field(default_factory=list)
    accepted_decisions: list[Decision] = field(default_factory=list)
    rejected_decisions: list[Decision] = field(default_factory=list)
    last_errors: list[str] = field(default_factory=list)


def _is_concrete_checkable(finding: Finding) -> bool:
    return finding.category != "C" and bool(finding.output)


def finding_signature(finding: Finding) -> tuple[str, tuple[tuple[str, str], ...], str]:
    """Canonical key for detecting duplicate findings across rounds and critics.

    Concrete `(inputs, output)` findings ignore the A-vs-B category label so
    that when `hybrid` mode's Z3 symbolic critic and concrete critic surface
    the exact same counterexample under different category labels, only one
    card (the Z3 symbolic witness, which runs first) is shown to the user.
    """
    norm_inputs = tuple(sorted((k, str(v).strip()) for k, v in finding.inputs.items()))
    norm_output = (finding.output or "").strip()
    bucket = "CONCRETE" if (finding.category != "C" and norm_output) else finding.category
    return (bucket, norm_inputs, norm_output)


_SCOPE_STOPWORDS = frozenset(
    {
        "a", "an", "and", "are", "as", "at", "be", "by", "can", "could", "do",
        "does", "eg", "for", "from", "have", "in", "is", "it", "its", "may",
        "no", "not", "of", "on", "or", "should", "such", "that", "the", "their",
        "this", "to", "was", "were", "which", "will", "with", "would",
    }
)
_WORD_RE = re.compile(r"[a-z0-9]+")
_SCOPE_DEDUP_THRESHOLD = 0.40
_CONCERN_DEDUP_THRESHOLD = 0.65
_SAME_OUTPUT_CONCERN_THRESHOLD = 0.35


def _tokenize_prose(text: str) -> set[str]:
    tokens: set[str] = set()
    for tok in _WORD_RE.findall(text.lower()):
        if len(tok) <= 1 or tok in _SCOPE_STOPWORDS:
            continue
        if len(tok) > 3 and tok.endswith("s") and not tok.endswith("ss"):
            tok = tok[:-1]
        tokens.add(tok)
    return tokens


def _scope_content_tokens(finding: Finding) -> set[str]:
    """Normalize a Category C finding's prose into stem-ish content tokens for
    near-duplicate detection (e.g. hybrid mode surfacing the same scope
    assumption once with `inputs={}` and once with illustrative `inputs`)."""
    return _tokenize_prose(f"{finding.human_concern} {finding.spec_justification}")


def _is_duplicate_scope_finding(candidate: Finding, existing: list[Finding]) -> bool:
    """Return True if Category C `candidate` substantially duplicates an existing
    Category C finding (by Szymkiewicz-Simpson overlap coefficient)."""
    if candidate.category != "C":
        return False
    cand_tokens = _scope_content_tokens(candidate)
    if not cand_tokens:
        return False
    for other in existing:
        if other.category != "C":
            continue
        other_tokens = _scope_content_tokens(other)
        if not other_tokens:
            continue
        overlap = len(cand_tokens & other_tokens) / min(len(cand_tokens), len(other_tokens))
        if overlap >= _SCOPE_DEDUP_THRESHOLD:
            return True
    return False


def _is_duplicate_concrete_concern(candidate: Finding, existing: list[Finding]) -> bool:
    """Return True if a concrete Category A/B `candidate` repeats the exact
    same `human_concern` as an existing concrete finding in the same round
    (e.g. Z3 symbolic and concrete critique picking different sample numbers
    for the same underlying spec flaw)."""
    if candidate.category == "C":
        return False
    cand_tokens = _tokenize_prose(candidate.human_concern)
    if len(cand_tokens) < 4:
        return False
    for other in existing:
        if other.category == "C":
            continue
        other_tokens = _tokenize_prose(other.human_concern)
        if len(other_tokens) < 4:
            continue
        overlap = len(cand_tokens & other_tokens) / min(len(cand_tokens), len(other_tokens))
        same_output = bool((candidate.output or "").strip()) and (
            (candidate.output or "").strip() == (other.output or "").strip()
        )
        threshold = _SAME_OUTPUT_CONCERN_THRESHOLD if same_output else _CONCERN_DEDUP_THRESHOLD
        if overlap >= threshold:
            return True
    return False


def filter_substantive_new_findings(
    findings: list[Finding],
    accepted_decisions: list[Decision],
) -> tuple[list[Finding], list[Finding]]:
    """Split gate-passed findings into (substantive_new, skipped).

    Skips purely stylistic `"nitpick"` findings, exact duplicates of findings
    already accepted in earlier rounds, near-duplicate Category C scope
    assumptions, and cross-critic (Z3 + concrete) duplicate concerns.
    """
    accepted_findings = [d.finding for d in accepted_decisions]
    seen_accepted = {finding_signature(f) for f in accepted_findings}
    substantive: list[Finding] = []
    skipped: list[Finding] = []
    seen_this_round: set[tuple[str, tuple[tuple[str, str], ...], str]] = set()

    for finding in findings:
        sig = finding_signature(finding)
        if (
            finding.severity == "nitpick"
            or sig in seen_accepted
            or sig in seen_this_round
            or _is_duplicate_scope_finding(finding, accepted_findings + substantive)
            or _is_duplicate_concrete_concern(finding, substantive)
        ):
            skipped.append(finding)
        else:
            seen_this_round.add(sig)
            substantive.append(finding)

    return substantive, skipped


def _format_decision_line(decision: Decision) -> str:
    f = decision.finding
    args = ", ".join(f"{k}={v}" for k, v in f.inputs.items())
    if f.output:
        base = f"inputs=({args}) -> output={f.output} | concern: {f.human_concern}"
    else:
        base = f"scope assumption ({args}) | concern: {f.human_concern}"
    if decision.note:
        base += f" | user clarification: {decision.note}"
    return base


_UNIT_CHANGE_HINTS = (
    "cent", "cents", "decimal", "real", "float", "fractional", "unit", "units", "currency", "scale", "pennies",
)


def _has_representation_change(rejected: list[Decision]) -> bool:
    """Detect when the user rejected a Category C assumption to change data
    representation/units (e.g. whole dollars -> cents or int -> real), which
    invalidates literal numeric reuse of earlier-round concrete examples."""
    for d in rejected:
        if d.finding.category != "C":
            continue
        text = f"{d.finding.human_concern} {d.note or ''}".lower()
        if any(tok in text for tok in _UNIT_CHANGE_HINTS):
            return True
    return False


def format_feedback_constraints(
    prior_spec: DraftSpec | None,
    accepted: list[Decision],
    rejected: list[Decision],
    backend: str = "dafny",
) -> str:
    """Format accumulated user decisions as revision constraints for Stage [1]."""
    sections: list[str] = []
    if prior_spec is not None:
        rendered = prior_spec.to_whyml() if backend == "whyml" else prior_spec.to_dafny()
        sections.append(f"Prior specification:\n\n{rendered}")

    rep_change = _has_representation_change(rejected)
    if accepted:
        lines = [f"- {_format_decision_line(d)}" for d in accepted]
        header = (
            "PRESERVE BEHAVIORAL INTENT (adapted/scaled if units or types changed below):"
            if rep_change
            else "MUST STILL PERMIT (accepted by user):"
        )
        sections.append(header + "\n" + "\n".join(lines))

    if rejected:
        lines = [f"- {_format_decision_line(d)}" for d in rejected]
        sections.append("MUST NOW EXCLUDE / FIX (rejected by user):\n" + "\n".join(lines))

    if rep_change:
        sections.append(
            "REPRESENTATION CHANGE NOTE: If you change units (e.g. dollars -> cents), "
            "use unambiguous unit-suffixed parameter names (such as `balanceCents`, `amountCents`) "
            "and scale all monetary constants consistently (e.g. -$25 -> -2500, -$10 -> -1000)."
        )

    return "\n\n".join(sections)


def format_prior_decisions_for_critic(accepted: list[Decision], rejected: list[Decision]) -> str:
    """Format settled decisions so Stage [2] avoids repeating confirmed findings."""
    sections: list[str] = []
    if accepted:
        lines = [f"- ACCEPTED: {_format_decision_line(d)}" for d in accepted]
        sections.append("\n".join(lines))
    if rejected:
        lines = [f"- PREVIOUSLY REJECTED (should now be excluded): {_format_decision_line(d)}" for d in rejected]
        sections.append("\n".join(lines))
    return "\n".join(sections)


def check_constraints(
    spec: DraftSpec,
    accepted: list[Decision],
    rejected: list[Decision],
    *,
    backend: str = "dafny",
    dafny_bin: Path | str | None = None,
    why3_bin: str | None = None,
    finding_verifier: Callable[[DraftSpec, Finding], Finding] | None = None,
    strict_uncheckable: bool = False,
) -> ConstraintCheckResult:
    """Mechanically check that `spec` preserves all concrete accepted behaviors
    and excludes all concrete rejected behaviors."""
    verifier = finding_verifier or (
        lambda s, f: verify_finding(s, f, dafny_bin=dafny_bin, backend=backend, why3_bin=why3_bin)
    )

    regressed: list[tuple[Decision, str]] = []
    still_permitted: list[tuple[Decision, str]] = []
    uncheckable: list[tuple[Decision, str]] = []
    skip_stale_accepted = _has_representation_change(rejected)

    for decision in accepted:
        if skip_stale_accepted or not _is_concrete_checkable(decision.finding):
            continue
        checked = verifier(spec, decision.finding)
        detail = checked.gate_detail or ""
        if not checked.gate_passed:
            if detail.startswith(_UNCHECKABLE_PREFIX):
                uncheckable.append((decision, detail))
            else:
                regressed.append((decision, detail))

    for decision in rejected:
        if not _is_concrete_checkable(decision.finding):
            continue
        checked = verifier(spec, decision.finding)
        detail = checked.gate_detail or ""
        if checked.gate_passed:
            still_permitted.append((decision, detail))
        elif detail.startswith(_UNCHECKABLE_PREFIX):
            uncheckable.append((decision, detail))

    passed = not regressed and not still_permitted and (not strict_uncheckable or not uncheckable)
    return ConstraintCheckResult(
        passed=passed,
        regressed_accepted=regressed,
        still_permitted_rejected=still_permitted,
        uncheckable=uncheckable,
    )


def run_draft_and_critique_round(
    requirement: str,
    *,
    round_number: int = 1,
    prior_spec: DraftSpec | None = None,
    accepted: list[Decision] | None = None,
    rejected: list[Decision] | None = None,
    locked_ontology: OntologyModel | None = None,
    clarifications: dict[str, str] | None = None,
    max_draft_attempts: int = DEFAULT_MAX_DRAFT_ATTEMPTS,
    backend: str = "dafny",
    critique_mode: str = "concrete",
    provider: str | None = None,
    stage1_model: str | None = None,
    stage2_model: str | None = None,
    draft_client: Any = None,
    critique_client: Any = None,
    symbolic_client: Any = None,
    dafny_bin: Path | str | None = None,
    why3_bin: str | None = None,
    check_vacuity: bool = True,
    strict_vacuity: bool = False,
    timer: RunTimer | None = None,
    syntax_checker: Callable[[DraftSpec], SyntaxCheckResult] | None = None,
    finding_verifier: Callable[[DraftSpec, Finding], Finding] | None = None,
    symbolic_attack_executor: Callable[[DraftSpec, SymbolicAttack], AttackExecutionResult] | None = None,
    on_spec_ready: Callable[[int, DraftSpec, SyntaxCheckResult], None] | None = None,
) -> DraftCritiqueStepResult:
    """Run one stateless Stage [1] (draft + sanity/constraint gates) and Stage [2]
    (adversarial critique + mechanical verification gate) round.

    Shared by both synchronous `converge_spec()` and durable async `SessionStore`
    stepping so local/cloud workers checkpoint cleanly between rounds.
    """
    if critique_mode not in SUPPORTED_CRITIQUE_MODES:
        raise ValueError(
            f"Unsupported critique_mode {critique_mode!r}; expected one of {', '.join(SUPPORTED_CRITIQUE_MODES)}"
        )
    if backend != "dafny" and critique_mode == "symbolic":
        raise ValueError("critique_mode='symbolic' is currently supported for backend='dafny' only")

    run_syntax_check = syntax_checker or (
        lambda s: check_draft_syntax(
            s,
            dafny_bin=dafny_bin,
            backend=backend,
            why3_bin=why3_bin,
            check_vacuity=check_vacuity,
            strict_vacuity=strict_vacuity,
        )
    )
    run_finding_verify = finding_verifier or (
        lambda s, f: verify_finding(s, f, dafny_bin=dafny_bin, backend=backend, why3_bin=why3_bin)
    )

    def _stage_ctx(name: str):
        return timer.stage(name) if timer is not None else nullcontext()

    accepted_list = list(accepted or [])
    rejected_list = list(rejected or [])
    clarifs = dict(clarifications or {})
    feedback_constraints = (
        format_feedback_constraints(prior_spec, accepted_list, rejected_list, backend=backend)
        if (accepted_list or rejected_list)
        else None
    )

    previous_attempt: str | None = None
    previous_error: str | None = None
    candidate_spec: DraftSpec | None = None
    syntax_result: SyntaxCheckResult | None = None
    constraint_result: ConstraintCheckResult | None = None
    failure_status = "syntax_failed"

    with _stage_ctx(f"round{round_number}_draft_and_gates"):
        for _ in range(max_draft_attempts):
            if locked_ontology is not None:
                candidate_spec = draft_from_ontology(
                    requirement,
                    locked_ontology,
                    clarifs,
                    model=stage1_model,
                    client=draft_client,
                    provider=provider,
                    previous_attempt=previous_attempt,
                    previous_error=previous_error,
                    feedback_constraints=feedback_constraints,
                )
            else:
                candidate_spec = draft_spec(
                    requirement,
                    model=stage1_model,
                    client=draft_client,
                    previous_attempt=previous_attempt,
                    previous_error=previous_error,
                    backend=backend,
                    provider=provider,
                    feedback_constraints=feedback_constraints,
                )
            syntax_result = run_syntax_check(candidate_spec)
            if not syntax_result.passed:
                failure_status = "syntax_failed"
                previous_attempt = (
                    candidate_spec.to_whyml() if backend == "whyml" else candidate_spec.to_dafny()
                )
                previous_error = "\n".join(syntax_result.unexpected_errors)
                constraint_result = None
                continue

            if accepted_list or rejected_list:
                constraint_result = check_constraints(
                    candidate_spec,
                    accepted_list,
                    rejected_list,
                    backend=backend,
                    dafny_bin=dafny_bin,
                    why3_bin=why3_bin,
                    finding_verifier=run_finding_verify,
                )
                if not constraint_result.passed:
                    failure_status = "constraint_failed"
                    previous_attempt = (
                        candidate_spec.to_whyml() if backend == "whyml" else candidate_spec.to_dafny()
                    )
                    previous_error = "\n".join(constraint_result.format_errors())
                    continue
            else:
                constraint_result = None

            break

    assert candidate_spec is not None and syntax_result is not None
    if not syntax_result.passed or (constraint_result is not None and not constraint_result.passed):
        last_errors = (
            syntax_result.unexpected_errors
            if not syntax_result.passed
            else (constraint_result.format_errors() if constraint_result else [])
        )
        return DraftCritiqueStepResult(
            status=failure_status,
            round_number=round_number,
            spec=candidate_spec,
            syntax_result=syntax_result,
            constraint_result=constraint_result,
            last_errors=last_errors,
        )

    if on_spec_ready is not None:
        on_spec_ready(round_number, candidate_spec, syntax_result)

    prior_summary = (
        format_prior_decisions_for_critic(accepted_list, rejected_list)
        if (accepted_list or rejected_list)
        else None
    )
    gate_passed: list[Finding] = []
    if critique_mode in ("symbolic", "hybrid") and backend == "dafny":
        with _stage_ctx(f"round{round_number}_symbolic_critique"):
            sym_findings, _ = symbolic_critique_and_verify(
                candidate_spec,
                requirement,
                model=stage2_model,
                client=symbolic_client if symbolic_client is not None else critique_client,
                provider=provider,
                prior_decisions_summary=prior_summary,
                dafny_bin=dafny_bin,
                attack_executor=symbolic_attack_executor,
            )
        gate_passed.extend(sym_findings)

    if critique_mode in ("concrete", "hybrid") or backend != "dafny":
        with _stage_ctx(f"round{round_number}_critique_api_call"):
            raw_findings = critique_spec(
                candidate_spec,
                requirement,
                model=stage2_model,
                client=critique_client,
                backend=backend,
                provider=provider,
                prior_decisions_summary=prior_summary,
            )
        with _stage_ctx(f"round{round_number}_verification_gate"):
            gate_passed.extend(
                f for f in (run_finding_verify(candidate_spec, r) for r in raw_findings) if f.gate_passed
            )

    substantive, skipped = filter_substantive_new_findings(gate_passed, accepted_list)
    return DraftCritiqueStepResult(
        status="findings_ready" if substantive else "zero_findings",
        round_number=round_number,
        spec=candidate_spec,
        syntax_result=syntax_result,
        constraint_result=constraint_result,
        substantive_findings=substantive,
        skipped_findings=skipped,
    )


def converge_spec(
    requirement: str,
    *,
    max_rounds: int = DEFAULT_MAX_ROUNDS,
    max_draft_attempts: int = DEFAULT_MAX_DRAFT_ATTEMPTS,
    backend: str = "dafny",
    critique_mode: str = "concrete",
    two_step: bool = False,
    provider: str | None = None,
    stage1_model: str | None = None,
    stage2_model: str | None = None,
    draft_client: Any = None,
    critique_client: Any = None,
    symbolic_client: Any = None,
    ask: Callable[[str], str] = input,
    decision_fn: Callable[[DraftSpec, Finding], tuple[bool, str | None]] | None = None,
    confirm_round_fn: Callable[[DraftSpec, list[Finding]], ConfirmationResult] | None = None,
    ambiguity_answers_fn: Callable[[AmbiguityQuestion], str] | None = None,
    ambiguity_batch_fn: Callable[[OntologyModel], dict[str, str]] | None = None,
    log_path: Path = DEFAULT_LOG_PATH,
    dafny_bin: Path | str | None = None,
    why3_bin: str | None = None,
    check_vacuity: bool = True,
    strict_vacuity: bool = False,
    timer: RunTimer | None = None,
    ontology_checker: Callable[[OntologyModel], SyntaxCheckResult] | None = None,
    syntax_checker: Callable[[DraftSpec], SyntaxCheckResult] | None = None,
    finding_verifier: Callable[[DraftSpec, Finding], Finding] | None = None,
    symbolic_attack_executor: Callable[[DraftSpec, SymbolicAttack], AttackExecutionResult] | None = None,
    on_round_start: Callable[[int, int], None] | None = None,
    on_spec_ready: Callable[[int, DraftSpec, SyntaxCheckResult], None] | None = None,
) -> ConvergenceResult:
    """Run the bounded draft -> sanity/constraint gate -> critique -> confirm loop."""
    if max_rounds < 1:
        raise ValueError("max_rounds must be >= 1")
    if critique_mode not in SUPPORTED_CRITIQUE_MODES:
        raise ValueError(
            f"Unsupported critique_mode {critique_mode!r}; expected one of {', '.join(SUPPORTED_CRITIQUE_MODES)}"
        )
    if backend != "dafny" and critique_mode == "symbolic":
        raise ValueError("critique_mode='symbolic' is currently supported for backend='dafny' only")
    if backend != "dafny" and two_step:
        raise ValueError("two_step synthesis is currently supported for backend='dafny' only")

    def _stage_ctx(name: str):
        return timer.stage(name) if timer is not None else nullcontext()

    accepted: list[Decision] = []
    rejected: list[Decision] = []
    rounds: list[RoundRecord] = []
    current_spec: DraftSpec | None = None
    locked_ontology: OntologyModel | None = None
    clarifications: dict[str, str] = {}

    if two_step:
        with _stage_ctx("stage1a_ontology_extraction"):
            locked_ontology, ont_result = extract_and_check_ontology(
                requirement,
                max_attempts=max_draft_attempts,
                model=stage1_model,
                client=draft_client,
                provider=provider,
                dafny_bin=dafny_bin,
                ontology_checker=ontology_checker,
            )
        if not ont_result.passed:
            return ConvergenceResult(
                converged=False,
                status="syntax_failed",
                spec=locked_ontology.to_draft_skeleton(),
                confirmation=None,
                rounds=[],
                last_errors=ont_result.unexpected_errors,
            )
        if ambiguity_batch_fn is not None:
            clarifications = ambiguity_batch_fn(locked_ontology)
        else:
            clarifications = elicit_ambiguities(
                locked_ontology,
                ask=ask,
                answers_fn=ambiguity_answers_fn,
                interactive=(decision_fn is None),
            )

    for round_num in range(1, max_rounds + 1):
        if on_round_start is not None:
            on_round_start(round_num, max_rounds)

        step = run_draft_and_critique_round(
            requirement,
            round_number=round_num,
            prior_spec=current_spec,
            accepted=accepted,
            rejected=rejected,
            locked_ontology=locked_ontology,
            clarifications=clarifications,
            max_draft_attempts=max_draft_attempts,
            backend=backend,
            critique_mode=critique_mode,
            provider=provider,
            stage1_model=stage1_model,
            stage2_model=stage2_model,
            draft_client=draft_client,
            critique_client=critique_client,
            symbolic_client=symbolic_client,
            dafny_bin=dafny_bin,
            why3_bin=why3_bin,
            check_vacuity=check_vacuity,
            strict_vacuity=strict_vacuity,
            timer=timer,
            syntax_checker=syntax_checker,
            finding_verifier=finding_verifier,
            symbolic_attack_executor=symbolic_attack_executor,
            on_spec_ready=on_spec_ready,
        )

        if step.status in ("syntax_failed", "constraint_failed"):
            rounds.append(
                RoundRecord(
                    round_number=round_num,
                    spec=step.spec,
                    syntax_result=step.syntax_result,
                    constraint_result=step.constraint_result,
                )
            )
            return ConvergenceResult(
                converged=False,
                status=step.status,
                spec=step.spec,
                confirmation=None,
                rounds=rounds,
                accepted_decisions=accepted,
                rejected_decisions=rejected,
                last_errors=step.last_errors,
            )

        current_spec = step.spec
        substantive = step.substantive_findings
        skipped = step.skipped_findings

        # Convergence gate: zero remaining substantive findings -> converged!
        if step.status == "zero_findings":
            agg_confirmation = ConfirmationResult(all_accepted=True, decisions=list(accepted))
            rounds.append(
                RoundRecord(
                    round_number=round_num,
                    spec=step.spec,
                    syntax_result=step.syntax_result,
                    constraint_result=step.constraint_result,
                    findings=[],
                    skipped_findings=skipped,
                    confirmation=agg_confirmation,
                )
            )
            return ConvergenceResult(
                converged=True,
                status="converged",
                spec=step.spec,
                confirmation=agg_confirmation,
                rounds=rounds,
                accepted_decisions=accepted,
                rejected_decisions=rejected,
            )

        # Stage [3]: interactive human confirmation with optional feedback on reject.
        with _stage_ctx(f"round{round_num}_confirm"):
            if confirm_round_fn is not None:
                round_confirmation = confirm_round_fn(step.spec, substantive)
            else:
                round_confirmation = confirm_findings(
                    step.spec,
                    substantive,
                    ask=ask,
                    log_path=log_path,
                    collect_feedback=True,
                    decision_fn=decision_fn,
                )

        for d in round_confirmation.decisions:
            if d.accepted:
                accepted.append(d)
            else:
                rejected.append(d)

        rounds.append(
            RoundRecord(
                round_number=round_num,
                spec=step.spec,
                syntax_result=step.syntax_result,
                constraint_result=step.constraint_result,
                findings=substantive,
                skipped_findings=skipped,
                confirmation=round_confirmation,
            )
        )

        if round_confirmation.all_accepted:
            agg_confirmation = ConfirmationResult(all_accepted=True, decisions=list(accepted))
            return ConvergenceResult(
                converged=True,
                status="converged",
                spec=step.spec,
                confirmation=agg_confirmation,
                rounds=rounds,
                accepted_decisions=accepted,
                rejected_decisions=rejected,
            )

    return ConvergenceResult(
        converged=False,
        status="max_rounds_exceeded",
        spec=current_spec,
        confirmation=None,
        rounds=rounds,
        accepted_decisions=accepted,
        rejected_decisions=rejected,
        last_errors=[f"Did not converge within {max_rounds} confirmation round(s)."],
    )
