"""Stage [4]: lock a confirmed draft spec, content-hash it, and write it
as a plain, diffable, git-tracked artifact.

Includes an explicit placeholder for stage [5]'s backend lowering, even
though that lowering is an identity function today: `lower_to_dafny()`
exists as its own named, separately-callable function specifically so
a future meta-spec IR can slot in as the input to it without stage [4]'s
lock flow needing to change. DraftSpec already speaks Dafny natively
(field names like "type": "nat" are Dafny-specific) -- this is the same
underlying gap as DESIGN.md's "no real backend-agnostic spec IR" debt,
not a new one. Deliberately NOT building a backend dispatch/registry
here (no `backend` enum, no `lower(spec, backend=...)` selector) --
that would be the exact premature abstraction this project has
consistently avoided elsewhere (see the IR debt's own reasoning:
"speculative work against a backend swap that may never happen"). One
named function is the whole placeholder; generalize only once a second
backend is real.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from witness.confirm import ConfirmationResult, Decision
from witness.critique import Finding
from witness.draft import DraftSpec
from witness.spec_ir import (
    SpecIR,
    lower_spec_ir_to_dafny,
    lower_spec_ir_to_verus,
    lower_spec_ir_to_whyml,
    spec_ir_from_draft,
)

DEFAULT_SPECS_DIR = Path(__file__).resolve().parent.parent / "specs"


def lower_to_dafny(spec: DraftSpec | SpecIR) -> str:
    """Stage [5]: spec IR (or legacy DraftSpec) -> Dafny text."""
    if isinstance(spec, SpecIR):
        return lower_spec_ir_to_dafny(spec)
    return spec.to_dafny()


def lower_to_whyml(spec: DraftSpec | SpecIR) -> str:
    """Stage [5] for the WhyML track: spec IR (or legacy DraftSpec) -> WhyML text."""
    if isinstance(spec, SpecIR):
        return lower_spec_ir_to_whyml(spec)
    return spec.to_whyml()


def lower_to_verus(spec: DraftSpec | SpecIR) -> str:
    """Stage [5] for the experimental Verus track: spec IR (or DraftSpec) -> Verus text."""
    ir = spec if isinstance(spec, SpecIR) else spec_ir_from_draft(spec)
    return lower_spec_ir_to_verus(ir)


@dataclass(frozen=True)
class LockedSpec:
    method_name: str
    requirement: str
    backend: str
    spec_text: str
    content_hash: str
    confirmed_at: str
    finding_count: int
    depends_on: list[str] = field(default_factory=list)
    draft_spec: dict | None = None
    confirmed_by: str | None = None
    confirmations: list[dict[str, Any]] = field(default_factory=list)
    spec_version: int = 1
    previous_spec_hash: str | None = None
    history: list[dict[str, Any]] = field(default_factory=list)
    reviewer_signatures: list[dict[str, Any]] = field(default_factory=list)
    spec_ir: dict[str, Any] | None = None


def build_pinned_ensures_clause(spec: DraftSpec, finding: Finding) -> str | None:
    """Return a Dafny `ensures` clause pinning `finding.output` for `finding.inputs`."""
    if finding.category.upper() == "C" or not finding.output:
        return None
    if any(p["name"] not in finding.inputs for p in spec.parameters):
        return None
    cond = " && ".join(f"{p['name']} == {finding.inputs[p['name']]}" for p in spec.parameters)
    if not cond:
        return f"{spec.return_name} == {finding.output}"
    return f"({cond}) ==> {spec.return_name} == {finding.output}"


def apply_pinned_examples(
    spec: DraftSpec,
    decisions: list[Decision],
    *,
    pin_all: bool = False,
) -> tuple[DraftSpec, list[str]]:
    """Return `(updated_spec, added_clauses)` with accepted pinned examples added to `ensures`."""
    seen = {" ".join(e.split()) for e in spec.ensures}
    added: list[str] = []
    for d in decisions:
        if not d.accepted or not (d.pin or pin_all):
            continue
        clause = build_pinned_ensures_clause(spec, d.finding)
        if clause is None:
            continue
        norm = " ".join(clause.split())
        if norm in seen:
            continue
        seen.add(norm)
        added.append(clause)
    if not added:
        return spec, []
    return replace(spec, ensures=[*spec.ensures, *added]), added


def lock_spec(
    spec: DraftSpec,
    requirement: str,
    confirmation: ConfirmationResult,
    backend: str = "dafny",
    depends_on: list[str] | None = None,
    confirmed_by: str | None = None,
    pin_accepted: bool = False,
    spec_version: int = 1,
    previous_spec_hash: str | None = None,
    history: list[dict[str, Any]] | None = None,
    reviewer_signatures: list[dict[str, Any]] | None = None,
) -> LockedSpec:
    """Package a confirmed spec into a hashed, lockable artifact.

    Refuses to lock anything with an unconfirmed or rejected finding --
    "locked" should mean the human actually looked at every gate-passed
    finding and accepted it, not "the pipeline ran without crashing."

    `depends_on`: names of other locked functions this one's spec/impl
    relies on -- declared explicitly, not inferred (see witness/depgraph.py).
    Defaults to none, matching current single-function usage.
    """
    if not confirmation.all_accepted:
        raise ValueError("cannot lock a spec that has an unconfirmed or rejected finding")

    effective_spec, _ = apply_pinned_examples(spec, confirmation.decisions, pin_all=pin_accepted)
    spec_text = lower_to_whyml(effective_spec) if backend == "whyml" else lower_to_dafny(effective_spec)
    content_hash = hashlib.sha256(spec_text.encode()).hexdigest()
    confirmations: list[dict[str, Any]] = []
    for d in confirmation.decisions:
        entry: dict[str, Any] = {
            "inputs": dict(d.finding.inputs),
            "output": d.finding.output,
            "human_concern": d.finding.human_concern,
            "category": d.finding.category,
            "accepted": d.accepted,
            "note": d.note,
        }
        if d.accepted and (d.pin or pin_accepted):
            clause = build_pinned_ensures_clause(spec, d.finding)
            if clause is not None:
                entry["pinned"] = True
                entry["pinned_clause"] = clause
        if d.decided_by is not None:
            entry["decided_by"] = d.decided_by
        if d.decided_at is not None:
            entry["decided_at"] = d.decided_at
        if d.finding_id is not None:
            entry["finding_id"] = d.finding_id
        confirmations.append(entry)

    return LockedSpec(
        method_name=effective_spec.method_name,
        requirement=requirement,
        backend=backend,
        spec_text=spec_text,
        content_hash=content_hash,
        confirmed_at=datetime.now(timezone.utc).isoformat(),
        finding_count=len(confirmation.decisions),
        depends_on=depends_on or [],
        draft_spec=asdict(effective_spec),
        confirmed_by=confirmed_by,
        confirmations=confirmations,
        spec_version=max(1, int(spec_version)),
        previous_spec_hash=previous_spec_hash,
        history=list(history or []),
        reviewer_signatures=list(reviewer_signatures or []),
        spec_ir=spec_ir_from_draft(effective_spec, requirement=requirement).to_dict(),
    )


def load_locked_spec(path: Path) -> LockedSpec:
    """Load a previously locked spec from `specs/<Name>.locked.json`."""
    data = json.loads(Path(path).read_text())
    return LockedSpec(
        method_name=data["method_name"],
        requirement=data["requirement"],
        backend=data["backend"],
        spec_text=data["spec_text"],
        content_hash=data["content_hash"],
        confirmed_at=data["confirmed_at"],
        finding_count=data["finding_count"],
        depends_on=list(data.get("depends_on", [])),
        draft_spec=data.get("draft_spec"),
        confirmed_by=data.get("confirmed_by"),
        confirmations=list(data.get("confirmations", [])),
        spec_version=max(1, int(data.get("spec_version", 1))),
        previous_spec_hash=data.get("previous_spec_hash"),
        history=list(data.get("history", [])),
        reviewer_signatures=list(data.get("reviewer_signatures", [])),
        spec_ir=data.get("spec_ir"),
    )


def evolve_locked_spec(
    prior: LockedSpec,
    updated: LockedSpec,
    *,
    change_reason: str | None = None,
) -> LockedSpec:
    """Evolve `prior` to `updated`, bumping `spec_version` and retaining prior lineage."""
    if updated.content_hash == prior.content_hash and updated.requirement == prior.requirement:
        return replace(
            updated,
            spec_version=prior.spec_version,
            previous_spec_hash=prior.previous_spec_hash,
            history=list(prior.history),
        )
    prior_entry: dict[str, Any] = {
        "spec_version": prior.spec_version,
        "content_hash": prior.content_hash,
        "confirmed_at": prior.confirmed_at,
        "confirmed_by": prior.confirmed_by,
        "finding_count": prior.finding_count,
        "requirement": prior.requirement,
    }
    if change_reason and change_reason.strip():
        prior_entry["superseded_reason"] = change_reason.strip()
    return replace(
        updated,
        spec_version=prior.spec_version + 1,
        previous_spec_hash=prior.content_hash,
        history=[*prior.history, prior_entry],
    )


def list_dependent_re_review_obligations(
    specs_dir: Path,
    changed_method: str,
) -> list[dict[str, Any]]:
    """Return metadata for every downstream locked spec impacted by editing `changed_method`."""
    from witness.depgraph import load_graph, stale_dependents

    if not specs_dir.is_dir():
        return []
    graph = load_graph(specs_dir)
    impacted = sorted(stale_dependents(changed_method, graph))
    obligations: list[dict[str, Any]] = []
    for method_name in impacted:
        cand = specs_dir / f"{method_name}.locked.json"
        if not cand.exists():
            continue
        locked = load_locked_spec(cand)
        obligations.append(
            {
                "method_name": locked.method_name,
                "spec_version": locked.spec_version,
                "content_hash": locked.content_hash,
                "lock_path": str(cand),
                "depends_on": list(locked.depends_on),
            }
        )
    return obligations


def draft_spec_from_locked(locked: LockedSpec) -> DraftSpec | None:
    """Recover the structured `DraftSpec` from a `LockedSpec` when present."""
    if not locked.draft_spec:
        return None
    d = locked.draft_spec
    return DraftSpec(
        method_name=d["method_name"],
        parameters=list(d["parameters"]),
        return_name=d["return_name"],
        return_type=d["return_type"],
        requires=list(d["requires"]),
        ensures=list(d["ensures"]),
        helper_functions=list(d.get("helper_functions", [])),
        datatypes=list(d.get("datatypes", [])),
    )


def spec_ir_from_locked(locked: LockedSpec) -> SpecIR | None:
    """Recover the backend-neutral `SpecIR` from a `LockedSpec` (with legacy fallback)."""
    if locked.spec_ir:
        return SpecIR.from_dict(locked.spec_ir)
    draft = draft_spec_from_locked(locked)
    if draft is None:
        return None
    return spec_ir_from_draft(draft, requirement=locked.requirement)


def write_locked_spec(
    locked: LockedSpec,
    specs_dir: Path = DEFAULT_SPECS_DIR,
    *,
    change_reason: str | None = None,
    preserve_history: bool = True,
) -> Path:
    """Write the locked spec as plain, diffable JSON -- not hidden in a
    database, per DESIGN.md's 'where the confirmed spec actually lives'
    principle. Automatically bumps `spec_version` and preserves prior lineage
    when overwriting an existing lockfile."""
    specs_dir.mkdir(parents=True, exist_ok=True)
    out_path = specs_dir / f"{locked.method_name}.locked.json"
    to_write = locked
    if preserve_history and out_path.exists():
        try:
            prior = load_locked_spec(out_path)
        except (OSError, json.JSONDecodeError, KeyError):
            prior = None
        if prior is not None and locked.spec_version <= prior.spec_version and locked.previous_spec_hash != prior.content_hash:
            to_write = evolve_locked_spec(prior, locked, change_reason=change_reason)
    out_path.write_text(json.dumps(asdict(to_write), indent=2) + "\n")
    return out_path
