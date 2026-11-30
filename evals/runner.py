"""Cross-model benchmark runner, Gemini Batch JSONL exporter/scorer, and reporter.

Evaluates models across both execution backends:
  - `sdk` : direct metered API via `witness.llm` (Gemini Developer API,
            Anthropic, OpenRouter/OpenAI)
  - `agy` : headless local `agy -p --output-format json --sandbox` via
            `evals.agy_client.AgyCLIClient`

Measures three distinct dimensions:
  1. Synthesis (`eval_synthesis`): first-pass sanity/syntax rate, pass@k,
     anti-cheat violations, and vacuous-precondition failures.
  2. Critique (`eval_critique`): decoupled from Stage [1] by running against
     fixed reference specs — measures mechanical gate precision and planted-
     trap recall (only gate-passed findings can count toward recall).
  3. Oracle Convergence (`eval_convergence`): end-to-end closed-loop runs via
     `witness.converge.converge_spec` using deterministic simulated-human
     oracles for pre-registered hidden intents.
"""

from __future__ import annotations

import json
import tempfile
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from evals.agy_client import AgyCLIClient
from evals.corpus import CORPUS, EvalCase, get_cases
from witness.converge import DEFAULT_MAX_ROUNDS, converge_spec, finding_signature
from witness.critique import (
    CRITIQUE_TOOL,
    SYSTEM_PROMPT as CRITIQUE_SYSTEM_PROMPT,
    Finding,
    _findings_from_data,
    critique_spec,
    verify_finding,
)
from witness.draft import (
    DRAFT_SPEC_TOOL,
    SYSTEM_PROMPT as DRAFT_SYSTEM_PROMPT,
    DraftSpec,
    _draft_spec_from_data,
    draft_spec,
)
from witness.ontology import OntologyModel, two_step_draft_and_check
from witness.symbolic_critique import (
    AttackExecutionResult,
    SymbolicAttack,
    symbolic_critique_and_verify,
)
from witness.syntax_gate import DEFAULT_MAX_DRAFT_ATTEMPTS, SyntaxCheckResult, check_draft_syntax


# ---------------------------------------------------------------------------
# Result dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SynthesisCaseResult:
    case_id: str
    tier: str
    passed: bool
    first_pass: bool
    attempts: int
    anti_cheat_failures: int
    vacuous_failures: int
    non_vacuity_status: str | None
    elapsed_seconds: float
    error: str | None = None


@dataclass(frozen=True)
class SynthesisSummary:
    model: str
    runner: str
    total_cases: int
    passed_count: int
    first_pass_count: int
    first_pass_rate: float
    pass_at_k_rate: float
    anti_cheat_failures: int
    vacuous_failures: int
    avg_attempts: float
    avg_latency_seconds: float
    cases: list[SynthesisCaseResult] = field(default_factory=list)


@dataclass(frozen=True)
class CritiqueCaseResult:
    case_id: str
    tier: str
    total_findings: int
    concrete_findings: int
    concrete_gate_passed: int
    cat_c_findings: int
    precision: float | None
    traps_total: int
    traps_caught: list[str]
    traps_missed: list[str]
    recall: float | None
    elapsed_seconds: float
    error: str | None = None


@dataclass(frozen=True)
class CritiqueSummary:
    model: str
    runner: str
    total_cases: int
    total_findings: int
    concrete_findings: int
    concrete_gate_passed: int
    micro_precision: float | None
    traps_total: int
    traps_caught: int
    micro_recall: float | None
    avg_latency_seconds: float
    cases: list[CritiqueCaseResult] = field(default_factory=list)


@dataclass(frozen=True)
class ConvergenceCaseResult:
    case_id: str
    tier: str
    converged: bool
    status: str
    rounds_used: int
    divergence_caught: bool
    accepted_count: int
    rejected_count: int
    elapsed_seconds: float
    error: str | None = None


@dataclass(frozen=True)
class ConvergenceSummary:
    draft_model: str
    critique_model: str
    runner: str
    total_cases: int
    converged_count: int
    converged_rate: float
    divergence_caught_count: int
    avg_rounds: float
    avg_latency_seconds: float
    cases: list[ConvergenceCaseResult] = field(default_factory=list)


@dataclass(frozen=True)
class BenchmarkReport:
    created_at: str
    synthesis: list[SynthesisSummary] = field(default_factory=list)
    critique: list[CritiqueSummary] = field(default_factory=list)
    convergence: list[ConvergenceSummary] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Client factory
# ---------------------------------------------------------------------------


def make_client(
    runner: str,
    model: str,
    *,
    agy_bin: str = "agy",
    effort: str | None = None,
) -> Any:
    """Return an injectable client (`AgyCLIClient` for 'agy', `None` for 'sdk')."""
    if runner == "agy":
        return AgyCLIClient(model=model, agy_bin=agy_bin, effort=effort)
    if runner == "sdk":
        return None
    raise ValueError(f"Unsupported runner {runner!r}; expected 'sdk' or 'agy'")


# ---------------------------------------------------------------------------
# 1. Stage [1] Synthesis Evaluation
# ---------------------------------------------------------------------------


def eval_synthesis_case(
    case: EvalCase,
    *,
    model: str,
    client: Any = None,
    provider: str | None = None,
    two_step: bool = False,
    max_attempts: int = DEFAULT_MAX_DRAFT_ATTEMPTS,
    dafny_bin: Path | str | None = None,
    check_vacuity: bool = True,
    ontology_checker: Callable[[OntologyModel], SyntaxCheckResult] | None = None,
    syntax_checker: Callable[[DraftSpec], SyntaxCheckResult] | None = None,
) -> SynthesisCaseResult:
    if two_step:
        t0 = time.monotonic()
        try:
            _spec, res, _ont, _clar = two_step_draft_and_check(
                case.requirement,
                max_attempts=max_attempts,
                model=model,
                client=client,
                provider=provider,
                dafny_bin=dafny_bin,
                interactive=False,
                check_vacuity=check_vacuity,
                ontology_checker=ontology_checker,
                syntax_checker=syntax_checker,
            )
        except Exception as exc:
            return SynthesisCaseResult(
                case_id=case.case_id,
                tier=case.tier,
                passed=False,
                first_pass=False,
                attempts=1,
                anti_cheat_failures=0,
                vacuous_failures=0,
                non_vacuity_status=None,
                elapsed_seconds=round(time.monotonic() - t0, 3),
                error=f"{type(exc).__name__}: {exc}",
            )
        return SynthesisCaseResult(
            case_id=case.case_id,
            tier=case.tier,
            passed=res.passed,
            first_pass=res.passed,
            attempts=1,
            anti_cheat_failures=1 if res.anti_cheat_violations else 0,
            vacuous_failures=1 if (res.non_vacuity and res.non_vacuity.status == "vacuous") else 0,
            non_vacuity_status=res.non_vacuity.status if res.non_vacuity else None,
            elapsed_seconds=round(time.monotonic() - t0, 3),
            error=None if res.passed else "\n".join(res.unexpected_errors),
        )

    run_check = syntax_checker or (
        lambda s: check_draft_syntax(s, dafny_bin=dafny_bin, backend="dafny", check_vacuity=check_vacuity)
    )
    t0 = time.monotonic()
    previous_attempt: str | None = None
    previous_error: str | None = None
    anti_cheat_failures = 0
    vacuous_failures = 0
    last_non_vacuity: str | None = None
    last_error: str | None = None

    for attempt in range(1, max_attempts + 1):
        try:
            spec = draft_spec(
                case.requirement,
                model=model,
                client=client,
                previous_attempt=previous_attempt,
                previous_error=previous_error,
                backend="dafny",
                provider=provider,
            )
        except Exception as exc:
            return SynthesisCaseResult(
                case_id=case.case_id,
                tier=case.tier,
                passed=False,
                first_pass=False,
                attempts=attempt,
                anti_cheat_failures=anti_cheat_failures,
                vacuous_failures=vacuous_failures,
                non_vacuity_status=last_non_vacuity,
                elapsed_seconds=round(time.monotonic() - t0, 3),
                error=f"{type(exc).__name__}: {exc}",
            )

        res = run_check(spec)
        if res.anti_cheat_violations:
            anti_cheat_failures += 1
        if res.non_vacuity is not None:
            last_non_vacuity = res.non_vacuity.status
            if res.non_vacuity.status == "vacuous":
                vacuous_failures += 1

        if res.passed:
            return SynthesisCaseResult(
                case_id=case.case_id,
                tier=case.tier,
                passed=True,
                first_pass=(attempt == 1),
                attempts=attempt,
                anti_cheat_failures=anti_cheat_failures,
                vacuous_failures=vacuous_failures,
                non_vacuity_status=last_non_vacuity,
                elapsed_seconds=round(time.monotonic() - t0, 3),
            )

        previous_attempt = spec.to_dafny()
        previous_error = "\n".join(res.unexpected_errors)
        last_error = previous_error

    return SynthesisCaseResult(
        case_id=case.case_id,
        tier=case.tier,
        passed=False,
        first_pass=False,
        attempts=max_attempts,
        anti_cheat_failures=anti_cheat_failures,
        vacuous_failures=vacuous_failures,
        non_vacuity_status=last_non_vacuity,
        elapsed_seconds=round(time.monotonic() - t0, 3),
        error=last_error,
    )


def summarize_synthesis(model: str, runner: str, results: list[SynthesisCaseResult]) -> SynthesisSummary:
    n = len(results)
    passed = sum(1 for r in results if r.passed)
    first = sum(1 for r in results if r.first_pass)
    return SynthesisSummary(
        model=model,
        runner=runner,
        total_cases=n,
        passed_count=passed,
        first_pass_count=first,
        first_pass_rate=round(first / n, 4) if n else 0.0,
        pass_at_k_rate=round(passed / n, 4) if n else 0.0,
        anti_cheat_failures=sum(r.anti_cheat_failures for r in results),
        vacuous_failures=sum(r.vacuous_failures for r in results),
        avg_attempts=round(sum(r.attempts for r in results) / n, 2) if n else 0.0,
        avg_latency_seconds=round(sum(r.elapsed_seconds for r in results) / n, 3) if n else 0.0,
        cases=results,
    )


def eval_synthesis(
    cases: list[EvalCase],
    *,
    model: str,
    runner: str = "sdk",
    client: Any = None,
    provider: str | None = None,
    two_step: bool = False,
    max_attempts: int = DEFAULT_MAX_DRAFT_ATTEMPTS,
    dafny_bin: Path | str | None = None,
    check_vacuity: bool = True,
    ontology_checker: Callable[[OntologyModel], SyntaxCheckResult] | None = None,
    syntax_checker: Callable[[DraftSpec], SyntaxCheckResult] | None = None,
) -> SynthesisSummary:
    active_client = client if client is not None else make_client(runner, model)
    results = [
        eval_synthesis_case(
            case,
            model=model,
            client=active_client,
            provider=provider,
            two_step=two_step,
            max_attempts=max_attempts,
            dafny_bin=dafny_bin,
            check_vacuity=check_vacuity,
            ontology_checker=ontology_checker,
            syntax_checker=syntax_checker,
        )
        for case in cases
    ]
    label = f"{runner}:two-step" if two_step else runner
    return summarize_synthesis(model, label, results)


# ---------------------------------------------------------------------------
# 2. Stage [2] Fixed-Spec Critique Precision & Recall Evaluation
# ---------------------------------------------------------------------------


def score_critique_findings(
    case: EvalCase,
    raw_findings: list[Finding],
    *,
    dafny_bin: Path | str | None = None,
    finding_verifier: Callable[[DraftSpec, Finding], Finding] | None = None,
    elapsed_seconds: float = 0.0,
) -> CritiqueCaseResult:
    if case.reference_spec is None:
        raise ValueError(f"Case {case.case_id!r} has no reference_spec for fixed-spec critique eval")

    verifier = finding_verifier or (lambda s, f: verify_finding(s, f, dafny_bin=dafny_bin, backend="dafny"))
    verified = [verifier(case.reference_spec, f) for f in raw_findings]

    concrete = [f for f in verified if f.category != "C" and bool(f.output)]
    concrete_passed = [f for f in concrete if f.gate_passed is True]
    cat_c = [f for f in verified if f.category == "C" or not f.output]

    precision = round(len(concrete_passed) / len(concrete), 4) if concrete else None
    caught = [t.trap_id for t in case.traps if any(t.matches(f) for f in verified)]
    missed = [t.trap_id for t in case.traps if t.trap_id not in caught]
    recall = round(len(caught) / len(case.traps), 4) if case.traps else None

    return CritiqueCaseResult(
        case_id=case.case_id,
        tier=case.tier,
        total_findings=len(verified),
        concrete_findings=len(concrete),
        concrete_gate_passed=len(concrete_passed),
        cat_c_findings=len(cat_c),
        precision=precision,
        traps_total=len(case.traps),
        traps_caught=caught,
        traps_missed=missed,
        recall=recall,
        elapsed_seconds=round(elapsed_seconds, 3),
    )


def eval_critique_case(
    case: EvalCase,
    *,
    model: str,
    client: Any = None,
    symbolic_client: Any = None,
    provider: str | None = None,
    critique_mode: str = "concrete",
    dafny_bin: Path | str | None = None,
    finding_verifier: Callable[[DraftSpec, Finding], Finding] | None = None,
    symbolic_attack_executor: Callable[[DraftSpec, SymbolicAttack], AttackExecutionResult] | None = None,
) -> CritiqueCaseResult:
    if case.reference_spec is None:
        raise ValueError(f"Case {case.case_id!r} has no reference_spec")

    t0 = time.monotonic()
    verifier = finding_verifier or (lambda s, f: verify_finding(s, f, dafny_bin=dafny_bin, backend="dafny"))

    try:
        verified: list[Finding] = []
        concrete_attempted = 0
        concrete_passed = 0
        cat_c = 0

        if critique_mode in ("symbolic", "hybrid"):
            sym_findings, sym_results = symbolic_critique_and_verify(
                case.reference_spec,
                case.requirement,
                model=model,
                client=symbolic_client if symbolic_client is not None else client,
                provider=provider,
                dafny_bin=dafny_bin,
                attack_executor=symbolic_attack_executor,
            )
            for res in sym_results:
                if res.attack.category == "C" or not res.attack.attack_predicate.strip():
                    cat_c += 1
                else:
                    concrete_attempted += 1
                    if res.status == "attack_verified":
                        concrete_passed += 1
            verified.extend(sym_findings)

        if critique_mode in ("concrete", "hybrid"):
            raw_findings = critique_spec(
                case.reference_spec,
                case.requirement,
                model=model,
                client=client,
                backend="dafny",
                provider=provider,
            )
            seen_sigs = {finding_signature(f) for f in verified}
            for raw in raw_findings:
                checked = verifier(case.reference_spec, raw)
                if checked.category == "C" or not checked.output:
                    cat_c += 1
                else:
                    concrete_attempted += 1
                    if checked.gate_passed is True:
                        concrete_passed += 1
                sig = finding_signature(checked)
                if sig not in seen_sigs:
                    seen_sigs.add(sig)
                    verified.append(checked)
    except Exception as exc:
        return CritiqueCaseResult(
            case_id=case.case_id,
            tier=case.tier,
            total_findings=0,
            concrete_findings=0,
            concrete_gate_passed=0,
            cat_c_findings=0,
            precision=None,
            traps_total=len(case.traps),
            traps_caught=[],
            traps_missed=[t.trap_id for t in case.traps],
            recall=0.0 if case.traps else None,
            elapsed_seconds=round(time.monotonic() - t0, 3),
            error=f"{type(exc).__name__}: {exc}",
        )

    precision = round(concrete_passed / concrete_attempted, 4) if concrete_attempted else None
    caught = [t.trap_id for t in case.traps if any(t.matches(f) for f in verified)]
    missed = [t.trap_id for t in case.traps if t.trap_id not in caught]
    recall = round(len(caught) / len(case.traps), 4) if case.traps else None

    return CritiqueCaseResult(
        case_id=case.case_id,
        tier=case.tier,
        total_findings=len(verified),
        concrete_findings=concrete_attempted,
        concrete_gate_passed=concrete_passed,
        cat_c_findings=cat_c,
        precision=precision,
        traps_total=len(case.traps),
        traps_caught=caught,
        traps_missed=missed,
        recall=recall,
        elapsed_seconds=round(time.monotonic() - t0, 3),
    )


def summarize_critique(model: str, runner: str, results: list[CritiqueCaseResult]) -> CritiqueSummary:
    n = len(results)
    total_f = sum(r.total_findings for r in results)
    conc_f = sum(r.concrete_findings for r in results)
    conc_ok = sum(r.concrete_gate_passed for r in results)
    traps_tot = sum(r.traps_total for r in results)
    traps_hit = sum(len(r.traps_caught) for r in results)

    return CritiqueSummary(
        model=model,
        runner=runner,
        total_cases=n,
        total_findings=total_f,
        concrete_findings=conc_f,
        concrete_gate_passed=conc_ok,
        micro_precision=round(conc_ok / conc_f, 4) if conc_f else None,
        traps_total=traps_tot,
        traps_caught=traps_hit,
        micro_recall=round(traps_hit / traps_tot, 4) if traps_tot else None,
        avg_latency_seconds=round(sum(r.elapsed_seconds for r in results) / n, 3) if n else 0.0,
        cases=results,
    )


def eval_critique(
    cases: list[EvalCase],
    *,
    model: str,
    runner: str = "sdk",
    client: Any = None,
    symbolic_client: Any = None,
    provider: str | None = None,
    critique_mode: str = "concrete",
    dafny_bin: Path | str | None = None,
    finding_verifier: Callable[[DraftSpec, Finding], Finding] | None = None,
    symbolic_attack_executor: Callable[[DraftSpec, SymbolicAttack], AttackExecutionResult] | None = None,
) -> CritiqueSummary:
    eligible = [c for c in cases if c.reference_spec is not None]
    active_client = client if client is not None else make_client(runner, model)
    results = [
        eval_critique_case(
            case,
            model=model,
            client=active_client,
            symbolic_client=symbolic_client,
            provider=provider,
            critique_mode=critique_mode,
            dafny_bin=dafny_bin,
            finding_verifier=finding_verifier,
            symbolic_attack_executor=symbolic_attack_executor,
        )
        for case in eligible
    ]
    label = f"{runner}:{critique_mode}" if critique_mode != "concrete" else runner
    return summarize_critique(model, label, results)


# ---------------------------------------------------------------------------
# 3. End-to-End Oracle Convergence Evaluation
# ---------------------------------------------------------------------------


def eval_convergence_case(
    case: EvalCase,
    *,
    draft_model: str,
    critique_model: str,
    draft_client: Any = None,
    critique_client: Any = None,
    provider: str | None = None,
    critique_mode: str = "concrete",
    max_rounds: int = DEFAULT_MAX_ROUNDS,
    max_draft_attempts: int = DEFAULT_MAX_DRAFT_ATTEMPTS,
    dafny_bin: Path | str | None = None,
    syntax_checker: Callable[[DraftSpec], SyntaxCheckResult] | None = None,
    finding_verifier: Callable[[DraftSpec, Finding], Finding] | None = None,
    symbolic_attack_executor: Callable[[DraftSpec, SymbolicAttack], AttackExecutionResult] | None = None,
) -> ConvergenceCaseResult:
    if case.oracle is None:
        raise ValueError(f"Case {case.case_id!r} has no simulated-human oracle")

    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="witness_eval_conv_") as tmp:
        log_path = Path(tmp) / "confirmations.jsonl"
        try:
            conv = converge_spec(
                case.requirement,
                max_rounds=max_rounds,
                max_draft_attempts=max_draft_attempts,
                critique_mode=critique_mode,
                provider=provider,
                stage1_model=draft_model,
                stage2_model=critique_model,
                draft_client=draft_client,
                critique_client=critique_client,
                decision_fn=lambda _spec, finding: case.oracle.decide(finding),
                log_path=log_path,
                dafny_bin=dafny_bin,
                syntax_checker=syntax_checker,
                finding_verifier=finding_verifier,
                symbolic_attack_executor=symbolic_attack_executor,
            )
        except Exception as exc:
            return ConvergenceCaseResult(
                case_id=case.case_id,
                tier=case.tier,
                converged=False,
                status="error",
                rounds_used=0,
                divergence_caught=False,
                accepted_count=0,
                rejected_count=0,
                elapsed_seconds=round(time.monotonic() - t0, 3),
                error=f"{type(exc).__name__}: {exc}",
            )

    return ConvergenceCaseResult(
        case_id=case.case_id,
        tier=case.tier,
        converged=conv.converged,
        status=conv.status,
        rounds_used=len(conv.rounds),
        divergence_caught=len(conv.rejected_decisions) > 0,
        accepted_count=len(conv.accepted_decisions),
        rejected_count=len(conv.rejected_decisions),
        elapsed_seconds=round(time.monotonic() - t0, 3),
        error="\n".join(conv.last_errors) if conv.last_errors else None,
    )


def eval_convergence(
    cases: list[EvalCase],
    *,
    draft_model: str,
    critique_model: str,
    runner: str = "sdk",
    draft_client: Any = None,
    critique_client: Any = None,
    provider: str | None = None,
    critique_mode: str = "concrete",
    max_rounds: int = DEFAULT_MAX_ROUNDS,
    max_draft_attempts: int = DEFAULT_MAX_DRAFT_ATTEMPTS,
    dafny_bin: Path | str | None = None,
    syntax_checker: Callable[[DraftSpec], SyntaxCheckResult] | None = None,
    finding_verifier: Callable[[DraftSpec, Finding], Finding] | None = None,
    symbolic_attack_executor: Callable[[DraftSpec, SymbolicAttack], AttackExecutionResult] | None = None,
) -> ConvergenceSummary:
    eligible = [c for c in cases if c.oracle is not None]
    d_client = draft_client if draft_client is not None else make_client(runner, draft_model)
    c_client = critique_client if critique_client is not None else make_client(runner, critique_model)
    results = [
        eval_convergence_case(
            case,
            draft_model=draft_model,
            critique_model=critique_model,
            draft_client=d_client,
            critique_client=c_client,
            provider=provider,
            critique_mode=critique_mode,
            max_rounds=max_rounds,
            max_draft_attempts=max_draft_attempts,
            dafny_bin=dafny_bin,
            syntax_checker=syntax_checker,
            finding_verifier=finding_verifier,
            symbolic_attack_executor=symbolic_attack_executor,
        )
        for case in eligible
    ]
    n = len(results)
    conv_ok = sum(1 for r in results if r.converged)
    label = f"{runner}:{critique_mode}" if critique_mode != "concrete" else runner
    return ConvergenceSummary(
        draft_model=draft_model,
        critique_model=critique_model,
        runner=label,
        total_cases=n,
        converged_count=conv_ok,
        converged_rate=round(conv_ok / n, 4) if n else 0.0,
        divergence_caught_count=sum(1 for r in results if r.divergence_caught),
        avg_rounds=round(sum(r.rounds_used for r in results) / n, 2) if n else 0.0,
        avg_latency_seconds=round(sum(r.elapsed_seconds for r in results) / n, 3) if n else 0.0,
        cases=results,
    )


# ---------------------------------------------------------------------------
# 4. Gemini Batch API JSONL Export & Offline Scoring (50% cost reduction)
# ---------------------------------------------------------------------------


def export_gemini_batch_jsonl(
    cases: list[EvalCase],
    out_path: Path,
    *,
    mode: str = "synthesis",
    max_output_tokens: int = 16384,
) -> int:
    """Export a Gemini Batch API `.jsonl` file for overnight regression runs.

    Returns the number of request lines written.
    """
    if mode not in ("synthesis", "critique"):
        raise ValueError(f"Unsupported batch mode {mode!r}; expected 'synthesis' or 'critique'")

    lines: list[str] = []
    for case in cases:
        if mode == "synthesis":
            system_text = DRAFT_SYSTEM_PROMPT
            user_text = f"Natural-language requirement:\n\n{case.requirement}"
            schema = DRAFT_SPEC_TOOL["input_schema"]
        else:
            if case.reference_spec is None:
                continue
            system_text = CRITIQUE_SYSTEM_PROMPT
            user_text = (
                f"Original natural-language requirement:\n\n{case.requirement}\n\n"
                f"Formal spec (Dafny):\n\n{case.reference_spec.to_dafny()}"
            )
            schema = CRITIQUE_TOOL["function"]["parameters"]

        entry = {
            "key": case.case_id,
            "request": {
                "system_instruction": {"parts": [{"text": system_text}]},
                "contents": [{"role": "user", "parts": [{"text": user_text}]}],
                "generation_config": {
                    "max_output_tokens": max_output_tokens,
                    "response_mime_type": "application/json",
                    "response_json_schema": schema,
                },
            },
        }
        lines.append(json.dumps(entry))

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines) + ("\n" if lines else ""))
    return len(lines)


def _extract_batch_payload(record: dict[str, Any]) -> dict[str, Any]:
    """Extract the structured JSON dict from one Gemini Batch output record."""
    if isinstance(record.get("payload"), dict):
        return record["payload"]

    resp = record.get("response") or {}
    candidates = resp.get("candidates") or []
    if not candidates:
        raise ValueError(f"Batch record for key={record.get('key')!r} has no candidates")
    parts = (candidates[0].get("content") or {}).get("parts") or []
    text = "".join(p.get("text", "") for p in parts if isinstance(p, dict)).strip()
    if not text:
        raise ValueError(f"Batch record for key={record.get('key')!r} has empty text")
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in batch record for key={record.get('key')!r}")
    return data


def score_gemini_batch_jsonl(
    response_path: Path,
    *,
    mode: str = "synthesis",
    model: str = "gemini-batch",
    dafny_bin: Path | str | None = None,
    syntax_checker: Callable[[DraftSpec], SyntaxCheckResult] | None = None,
    finding_verifier: Callable[[DraftSpec, Finding], Finding] | None = None,
) -> SynthesisSummary | CritiqueSummary:
    """Mechanically score a Gemini Batch API response `.jsonl` file."""
    case_map = {c.case_id: c for c in CORPUS}
    records = [json.loads(line) for line in response_path.read_text().splitlines() if line.strip()]

    if mode == "synthesis":
        run_check = syntax_checker or (lambda s: check_draft_syntax(s, dafny_bin=dafny_bin, backend="dafny"))
        results: list[SynthesisCaseResult] = []
        for rec in records:
            case_id = rec["key"]
            case = case_map[case_id]
            try:
                spec = _draft_spec_from_data(_extract_batch_payload(rec))
                res = run_check(spec)
                results.append(
                    SynthesisCaseResult(
                        case_id=case.case_id,
                        tier=case.tier,
                        passed=res.passed,
                        first_pass=res.passed,
                        attempts=1,
                        anti_cheat_failures=1 if res.anti_cheat_violations else 0,
                        vacuous_failures=1 if (res.non_vacuity and res.non_vacuity.status == "vacuous") else 0,
                        non_vacuity_status=res.non_vacuity.status if res.non_vacuity else None,
                        elapsed_seconds=0.0,
                        error=None if res.passed else "\n".join(res.unexpected_errors),
                    )
                )
            except Exception as exc:
                results.append(
                    SynthesisCaseResult(
                        case_id=case.case_id,
                        tier=case.tier,
                        passed=False,
                        first_pass=False,
                        attempts=1,
                        anti_cheat_failures=0,
                        vacuous_failures=0,
                        non_vacuity_status=None,
                        elapsed_seconds=0.0,
                        error=f"{type(exc).__name__}: {exc}",
                    )
                )
        return summarize_synthesis(model, "gemini-batch", results)

    if mode == "critique":
        c_results: list[CritiqueCaseResult] = []
        for rec in records:
            case_id = rec["key"]
            case = case_map[case_id]
            try:
                findings = _findings_from_data(_extract_batch_payload(rec))
                c_results.append(
                    score_critique_findings(
                        case,
                        findings,
                        dafny_bin=dafny_bin,
                        finding_verifier=finding_verifier,
                    )
                )
            except Exception as exc:
                c_results.append(
                    CritiqueCaseResult(
                        case_id=case.case_id,
                        tier=case.tier,
                        total_findings=0,
                        concrete_findings=0,
                        concrete_gate_passed=0,
                        cat_c_findings=0,
                        precision=None,
                        traps_total=len(case.traps),
                        traps_caught=[],
                        traps_missed=[t.trap_id for t in case.traps],
                        recall=0.0 if case.traps else None,
                        elapsed_seconds=0.0,
                        error=f"{type(exc).__name__}: {exc}",
                    )
                )
        return summarize_critique(model, "gemini-batch", c_results)

    raise ValueError(f"Unsupported batch mode {mode!r}; expected 'synthesis' or 'critique'")


# ---------------------------------------------------------------------------
# 5. Reporting
# ---------------------------------------------------------------------------


def _fmt_pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def render_markdown_report(report: BenchmarkReport) -> str:
    lines: list[str] = [f"# Witness Eval Report ({report.created_at})", ""]

    if report.synthesis:
        lines.extend(
            [
                "## Stage [1] Synthesis",
                "",
                "| Model | Runner | Cases | First-Pass | Pass@K | Anti-Cheat Fails | Vacuous Fails | Avg Attempts | Avg Latency |",
                "|---|---|---:|---:|---:|---:|---:|---:|---:|",
            ]
        )
        for s in report.synthesis:
            lines.append(
                f"| `{s.model}` | {s.runner} | {s.total_cases} | {_fmt_pct(s.first_pass_rate)} | "
                f"{_fmt_pct(s.pass_at_k_rate)} | {s.anti_cheat_failures} | {s.vacuous_failures} | "
                f"{s.avg_attempts:.2f} | {s.avg_latency_seconds:.2f}s |"
            )
        lines.append("")

    if report.critique:
        lines.extend(
            [
                "## Stage [2] Adversarial Critique (Fixed Reference Specs)",
                "",
                "| Model | Runner | Cases | Concrete Gate Precision | Planted-Trap Recall | Traps Caught | Avg Latency |",
                "|---|---|---:|---:|---:|---:|---:|",
            ]
        )
        for c in report.critique:
            lines.append(
                f"| `{c.model}` | {c.runner} | {c.total_cases} | {_fmt_pct(c.micro_precision)} "
                f"({c.concrete_gate_passed}/{c.concrete_findings}) | {_fmt_pct(c.micro_recall)} | "
                f"{c.traps_caught}/{c.traps_total} | {c.avg_latency_seconds:.2f}s |"
            )
        lines.append("")

    if report.convergence:
        lines.extend(
            [
                "## Stages [1]-[3] End-to-End Oracle Convergence",
                "",
                "| Draft Model | Critique Model | Runner | Cases | Converged | Divergences Caught | Avg Rounds | Avg Latency |",
                "|---|---|---|---:|---:|---:|---:|---:|",
            ]
        )
        for cv in report.convergence:
            lines.append(
                f"| `{cv.draft_model}` | `{cv.critique_model}` | {cv.runner} | {cv.total_cases} | "
                f"{_fmt_pct(cv.converged_rate)} ({cv.converged_count}/{cv.total_cases}) | "
                f"{cv.divergence_caught_count} | {cv.avg_rounds:.2f} | {cv.avg_latency_seconds:.2f}s |"
            )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def save_report_json(report: BenchmarkReport, out_path: Path) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(asdict(report), indent=2) + "\n")
    return out_path


def make_timestamped_report(
    *,
    synthesis: list[SynthesisSummary] | None = None,
    critique: list[CritiqueSummary] | None = None,
    convergence: list[ConvergenceSummary] | None = None,
) -> BenchmarkReport:
    return BenchmarkReport(
        created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        synthesis=synthesis or [],
        critique=critique or [],
        convergence=convergence or [],
    )
