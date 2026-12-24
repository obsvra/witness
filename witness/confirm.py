"""Stage [3]: user confirmation of gate-passed adversarial findings.

Takes stage [2]'s output (findings that already passed mechanical
verification) and asks a human, one at a time, whether each matches
their actual intent -- never the formal spec text itself, per
DESIGN.md's "validation over trust in the spec" principle.

No separate rendering LLM call, unlike DESIGN.md's original Prompt 2
sketch: stage [2]'s `human_concern` field already comes out jargon-free
across every real finding captured so far (a property of how that
schema happened to be shaped, not planned in advance) -- this is
formatting, not translation.

MVP scope: reject halts the pipeline immediately and reports why,
rather than looping back to stage [1] for an automatic redraft -- a
more mature, UI-driven flow can do that later, not this one.

Confirmation decisions default to NOT logging (`WITNESS_LOG_CONFIRMATIONS`
defaults to `"false"`), so public runs never persist requirements or user
decisions unless explicitly opted in (e.g., `WITNESS_LOG_CONFIRMATIONS=true`
in dev or eval environments).
"""

from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from witness.critique import Finding
from witness.dafny_runner import resolve_dafny_bin, verify_dafny_text
from witness.draft import DraftSpec

DEFAULT_LOG_PATH = Path(__file__).resolve().parent.parent / ".witness-logs" / "confirmations.jsonl"
_ACCEPT_TOKENS = ("y", "yes")
_PIN_TOKENS = ("p", "pin")
_NOTICED_LOG_PATHS: set[Path] = set()


def _logging_enabled() -> bool:
    raw = os.environ.get("WITNESS_LOG_CONFIRMATIONS", "false").strip().lower()
    return raw in ("true", "1", "yes", "on")


def check_output_uniqueness(
    spec: DraftSpec,
    finding: Finding,
    *,
    dafny_bin: Path | str | None = None,
) -> bool | None:
    """Check whether `spec` uniquely determines `finding.output` for `finding.inputs`.

    Returns True if uniquely determined, False if multiple outputs satisfy
    `spec` for that input (relational spec), or None if unchecked.
    """
    if finding.category == "C" or not finding.output:
        return None
    if any(p["name"] not in finding.inputs for p in spec.parameters):
        return None

    binary = resolve_dafny_bin(dafny_bin)
    if not binary.exists():
        return None

    blocks: list[str] = []
    for dt in spec.datatypes:
        code = dt.get("dafny_code") if isinstance(dt, dict) else None
        if code:
            blocks.append(str(code).strip())
    for fn in spec.helper_functions:
        code = fn.get("dafny_code") if isinstance(fn, dict) else None
        if code:
            blocks.append(str(code).strip())

    params = ", ".join(f"{p['name']}: {p['type']}" for p in spec.parameters)
    ret_pat = re.compile(rf"\b{re.escape(spec.return_name)}\b")
    lemma_lines = [
        f"lemma WitnessOutputIsUnique({params}, witnessOut1: {spec.return_type}, witnessOut2: {spec.return_type})"
    ]
    for p in spec.parameters:
        lemma_lines.append(f"  requires {p['name']} == {finding.inputs[p['name']]}")
    for r in spec.requires:
        lemma_lines.append(f"  requires {r}")
    for e in spec.ensures:
        lemma_lines.append(f"  requires {ret_pat.sub('witnessOut1', e)}")
        lemma_lines.append(f"  requires {ret_pat.sub('witnessOut2', e)}")
    lemma_lines.append("  ensures witnessOut1 == witnessOut2")
    lemma_lines.append("{}")
    blocks.append("\n".join(lemma_lines))

    res = verify_dafny_text(
        "\n\n".join(blocks) + "\n",
        dafny_bin=binary,
        timeout=30.0,
        filename="uniqueness.dfy",
    )
    if res.returncode == 0 and not res.timed_out:
        return True
    if res.timed_out:
        return None
    combined = res.combined
    if "could not be proved" in combined or "might not hold" in combined:
        return False
    return None


def render_finding(
    spec: DraftSpec,
    finding: Finding,
    *,
    output_unique: bool | None = None,
) -> str:
    call_args = ", ".join(f"{k}={v}" for k, v in finding.inputs.items())
    # `if finding.output:` deliberately, not `is not None` -- confirmed
    # live (2026-08-24) that a model can send category C findings with
    # output="" instead of omitting the field or using null. Category C
    # correctly bypassed the gate either way (nothing unsafe happened),
    # but `is not None` alone rendered "Calling X() returns .", a real
    # UX bug, not a correctness one.
    if finding.output:
        uniq = finding.output_unique if output_unique is None else output_unique
        if uniq is False:
            return (
                f"Current draft behavior: Calling {spec.method_name}({call_args}) may return {finding.output} "
                f"(note: the spec also permits other outputs for this input).\n"
                f"Why flagged: {finding.human_concern}\n"
                f"Does allowing {finding.output} for {spec.method_name}({call_args}) match your intent?"
            )
        return (
            f"Current draft behavior: Calling {spec.method_name}({call_args}) returns {finding.output}.\n"
            f"Why flagged: {finding.human_concern}\n"
            f"Does returning {finding.output} for {spec.method_name}({call_args}) match your intent?"
        )
    return (
        f"Current draft scope for {spec.method_name}({call_args}):\n"
        f"Why flagged: {finding.human_concern}\n"
        f"Is that scope assumption correct (keep it in the spec)?"
    )


@dataclass(frozen=True)
class Decision:
    finding: Finding
    accepted: bool
    note: str | None = None
    decided_by: str | None = None
    decided_at: str | None = None
    finding_id: str | None = None
    surface: str | None = None
    pin: bool = False


@dataclass(frozen=True)
class ConfirmationResult:
    all_accepted: bool
    decisions: list[Decision] = field(default_factory=list)
    rejected_finding: Finding | None = None
    rejection_note: str | None = None


def _log_decision(spec: DraftSpec, decision: Decision, log_path: Path) -> None:
    if not _logging_enabled():
        return
    resolved = log_path.resolve()
    if resolved not in _NOTICED_LOG_PATHS:
        _NOTICED_LOG_PATHS.add(resolved)
        print(
            f"[witness] Confirmation logging enabled (WITNESS_LOG_CONFIRMATIONS=true) -> {log_path}",
            file=sys.stderr,
        )
    log_path.parent.mkdir(parents=True, exist_ok=True)
    record: dict[str, object] = {
        "timestamp": decision.decided_at or datetime.now(timezone.utc).isoformat(),
        "method_name": spec.method_name,
        "finding": asdict(decision.finding),
        "accepted": decision.accepted,
    }
    if decision.note:
        record["note"] = decision.note
    if decision.decided_by is not None:
        record["decided_by"] = decision.decided_by
    if decision.finding_id is not None:
        record["finding_id"] = decision.finding_id
    if decision.surface is not None:
        record["surface"] = decision.surface
    with open(log_path, "a") as f:
        f.write(json.dumps(record) + "\n")


def confirm_findings(
    spec: DraftSpec,
    findings: list[Finding],
    ask: Callable[[str], str] = input,
    log_path: Path = DEFAULT_LOG_PATH,
    *,
    collect_feedback: bool = False,
    decision_fn: Callable[[DraftSpec, Finding], tuple[bool, str | None]] | None = None,
) -> ConfirmationResult:
    """Walk through each finding, ask the human, log every decision.

    Halts at the first rejection -- doesn't ask about the rest. `ask` is
    injectable for testing (anything callable(prompt) -> str).
    Ambiguous input (anything but y/yes) is treated as reject -- an
    unclear answer shouldn't silently proceed.

    When `collect_feedback=True` (used by the closed-loop convergence driver
    in `witness.converge`), prompts once on rejection for an optional
    plain-language explanation of what should happen instead. Default is
    False to preserve single-prompt behavior for direct callers.

    When `decision_fn` is provided (used by automated oracle evaluations in
    `evals/runner.py`), delegates each decision to `decision_fn(spec, finding)`
    returning `(accepted, note)` without interactive prompting.
    """
    decisions: list[Decision] = []
    for finding in findings:
        pin = False
        if decision_fn is not None:
            accepted, note = decision_fn(spec, finding)
        else:
            print(render_finding(spec, finding))
            if finding.output:
                answer = ask(
                    "Keep this behavior? [y = matches intent / p = pin exact output / n = change spec]: "
                ).strip().lower()
                pin = answer in _PIN_TOKENS
                accepted = (answer in _ACCEPT_TOKENS) or pin
            else:
                answer = ask("Keep this behavior? [y = matches intent / n = change spec]: ").strip().lower()
                accepted = answer in _ACCEPT_TOKENS
            note = None
            if not accepted and collect_feedback:
                raw_note = ask("Why / what should happen instead? (optional, Enter to skip): ").strip()
                note = raw_note or None
        decision = Decision(finding=finding, accepted=accepted, note=note, pin=pin)
        decisions.append(decision)
        _log_decision(spec, decision, log_path)
        if not accepted:
            return ConfirmationResult(
                all_accepted=False,
                decisions=decisions,
                rejected_finding=finding,
                rejection_note=note,
            )

    return ConfirmationResult(all_accepted=True, decisions=decisions)
