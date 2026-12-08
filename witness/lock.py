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
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from witness.confirm import ConfirmationResult
from witness.draft import DraftSpec

DEFAULT_SPECS_DIR = Path(__file__).resolve().parent.parent / "specs"


def lower_to_dafny(spec: DraftSpec) -> str:
    """Stage [5]: spec IR -> Dafny text.

    Identity-shaped today -- DraftSpec already IS Dafny-shaped -- but
    kept as its own function so a real meta-spec IR can eventually
    replace DraftSpec as this function's input type without touching
    lock_spec() or anything downstream of it.
    """
    return spec.to_dafny()


def lower_to_whyml(spec: DraftSpec) -> str:
    """Stage [5] for the WhyML track: spec IR -> WhyML text.

    Same identity-shaped placeholder as lower_to_dafny(), one named
    function per backend rather than a dispatch registry -- see this
    module's docstring for why a registry would be premature here.
    """
    return spec.to_whyml()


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


def lock_spec(
    spec: DraftSpec,
    requirement: str,
    confirmation: ConfirmationResult,
    backend: str = "dafny",
    depends_on: list[str] | None = None,
    confirmed_by: str | None = None,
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

    spec_text = lower_to_whyml(spec) if backend == "whyml" else lower_to_dafny(spec)
    content_hash = hashlib.sha256(spec_text.encode()).hexdigest()
    confirmations = [
        {
            "inputs": dict(d.finding.inputs),
            "output": d.finding.output,
            "human_concern": d.finding.human_concern,
            "category": d.finding.category,
            "accepted": d.accepted,
            "note": d.note,
        }
        for d in confirmation.decisions
    ]

    return LockedSpec(
        method_name=spec.method_name,
        requirement=requirement,
        backend=backend,
        spec_text=spec_text,
        content_hash=content_hash,
        confirmed_at=datetime.now(timezone.utc).isoformat(),
        finding_count=len(confirmation.decisions),
        depends_on=depends_on or [],
        draft_spec=asdict(spec),
        confirmed_by=confirmed_by,
        confirmations=confirmations,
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
    )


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


def write_locked_spec(locked: LockedSpec, specs_dir: Path = DEFAULT_SPECS_DIR) -> Path:
    """Write the locked spec as plain, diffable JSON -- not hidden in a
    database, per DESIGN.md's 'where the confirmed spec actually lives'
    principle. Separate from src/ on purpose: this is a spec-only
    artifact (no implementation body), distinct from the hand-verified
    complete .dfy files that live there today."""
    specs_dir.mkdir(parents=True, exist_ok=True)
    out_path = specs_dir / f"{locked.method_name}.locked.json"
    out_path.write_text(json.dumps(asdict(locked), indent=2) + "\n")
    return out_path
