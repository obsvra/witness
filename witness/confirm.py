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

Confirmation decisions are logged by default (WITNESS_LOG_CONFIRMATIONS,
default enabled) -- deliberately the opposite of what a real production
run should default to, since during development/training the whole
point is collecting this data (DESIGN.md's Model selection section:
confirm/reject decisions are what would eventually justify fine-tuning
stage [2]). Flip the default once there's an actual dev/production
distinction to switch on.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from witness.critique import Finding
from witness.draft import DraftSpec

DEFAULT_LOG_PATH = Path(__file__).resolve().parent.parent / ".witness-logs" / "confirmations.jsonl"
_ACCEPT_TOKENS = ("y", "yes")


def _logging_enabled() -> bool:
    raw = os.environ.get("WITNESS_LOG_CONFIRMATIONS", "true").strip().lower()
    return raw not in ("false", "0", "no", "off")


def render_finding(spec: DraftSpec, finding: Finding) -> str:
    call_args = ", ".join(f"{k}={v}" for k, v in finding.inputs.items())
    # `if finding.output:` deliberately, not `is not None` -- confirmed
    # live (2026-08-24) that a model can send category C findings with
    # output="" instead of omitting the field or using null. Category C
    # correctly bypassed the gate either way (nothing unsafe happened),
    # but `is not None` alone rendered "Calling X() returns .", a real
    # UX bug, not a correctness one.
    if finding.output:
        return (
            f"Calling {spec.method_name}({call_args}) returns {finding.output}.\n"
            f"{finding.human_concern}\n"
            f"Does this match your intent?"
        )
    return f"For {spec.method_name}({call_args}):\n{finding.human_concern}\nIs that assumption correct?"


@dataclass(frozen=True)
class Decision:
    finding: Finding
    accepted: bool
    note: str | None = None


@dataclass(frozen=True)
class ConfirmationResult:
    all_accepted: bool
    decisions: list[Decision] = field(default_factory=list)
    rejected_finding: Finding | None = None
    rejection_note: str | None = None


def _log_decision(spec: DraftSpec, decision: Decision, log_path: Path) -> None:
    if not _logging_enabled():
        return
    log_path.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "method_name": spec.method_name,
        "finding": asdict(decision.finding),
        "accepted": decision.accepted,
    }
    if decision.note:
        record["note"] = decision.note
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
        if decision_fn is not None:
            accepted, note = decision_fn(spec, finding)
        else:
            print(render_finding(spec, finding))
            answer = ask("Accept? [y/n]: ").strip().lower()
            accepted = answer in _ACCEPT_TOKENS
            note = None
            if not accepted and collect_feedback:
                raw_note = ask("Why / what should happen instead? (optional, Enter to skip): ").strip()
                note = raw_note or None
        decision = Decision(finding=finding, accepted=accepted, note=note)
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
