"""Durable step-driven session state machine & atomic store (Phase 1/2).

Upgrades Witness interviews from parked in-memory threads to checkpointed
JSON sessions stored in `.witness-sessions/` (gitignored, machine-local):

  QUEUED -> DRAFTING -> CRITIQUING -> AWAITING_CONFIRMATION / AWAITING_RATIFICATION
     -> LOCKED -> PROVING -> COMPLETED

Designed up front for both single-user batching today and multi-interviewee
workflows later:
  - No parked OS threads waiting on human input.
  - Every human decision is recorded in an append-only `DecisionRecord` log
    bound to `(round, finding_id, spec_hash, respondent.id)`.
  - `evaluate_decision_gate()` enforces per-item verdicts (`accept`, `reject`,
    `defer`), quorum rules, and cross-respondent conflict detection.
  - Zero-finding rounds require explicit human ratification before locking.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from witness.build import BuildResult, build_verified, format_js_import_path
from witness.confirm import ConfirmationResult, Decision, _log_decision, render_finding
from witness.converge import (
    DEFAULT_MAX_ROUNDS,
    DraftCritiqueStepResult,
    filter_substantive_new_findings,
    finding_signature,
    format_prior_decisions_for_critic,
    run_draft_and_critique_round,
)
from witness.critique import Finding, critique_spec, verify_finding
from witness.draft import DraftSpec
from witness.envfile import load_env
from witness.implement import ImplementResult, implement_and_verify
from witness.lock import draft_spec_from_locked, lock_spec, write_locked_spec
from witness.ontology import AmbiguityQuestion, OntologyModel, extract_and_check_ontology
from witness.presenter import present_finding, reason_label
from witness.sanity_gate import DEFAULT_DAFNY_PATH
from witness.symbolic_critique import (
    AttackExecutionResult,
    SymbolicAttack,
    symbolic_critique_and_verify,
)
from witness.syntax_gate import DEFAULT_MAX_DRAFT_ATTEMPTS, SyntaxCheckResult
from witness.testgen import generate_boundary_tests

STATUS_QUEUED = "queued"
STATUS_DRAFTING = "drafting"
STATUS_READY_FOR_CRITIQUE = "ready_for_critique"
STATUS_CRITIQUING = "critiquing"
STATUS_BATCH_WAITING = "batch_waiting"
STATUS_AWAITING_AMBIGUITIES = "awaiting_ambiguities"
STATUS_AWAITING_CONFIRMATION = "awaiting_confirmation"
STATUS_AWAITING_RATIFICATION = "awaiting_ratification"
STATUS_CONFLICT_RESOLUTION = "conflict_resolution"
STATUS_LOCKED = "locked"
STATUS_PROVING = "proving"
STATUS_COMPLETED = "completed"
STATUS_FAILED = "failed"
STATUS_CANCELLED = "cancelled"

HUMAN_GATE_STATUSES = frozenset(
    {
        STATUS_AWAITING_AMBIGUITIES,
        STATUS_AWAITING_CONFIRMATION,
        STATUS_AWAITING_RATIFICATION,
        STATUS_CONFLICT_RESOLUTION,
    }
)
COMPUTE_ACTIVE_STATUSES = frozenset({STATUS_DRAFTING, STATUS_CRITIQUING, STATUS_PROVING})
TERMINAL_STATUSES = frozenset({STATUS_COMPLETED, STATUS_FAILED, STATUS_CANCELLED})

SUPPORTED_VERDICTS = ("accept", "reject", "defer")


def _now_ts() -> float:
    return time.time()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def to_snake_case(name: str) -> str:
    s = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s).lower()


def to_camel_case(name: str) -> str:
    return name[:1].lower() + name[1:] if name else name


def rel_display(path: Path | None, repo_root: Path) -> str | None:
    if path is None:
        return None
    try:
        return path.resolve().relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        return str(path)


def format_import_snippet(res: BuildResult, repo_root: Path) -> str:
    if res.wrapper_path is None:
        return ""
    rel = rel_display(res.wrapper_path, repo_root) or str(res.wrapper_path)
    art = rel_display(res.artifact_dir, repo_root) or str(res.artifact_dir)
    if res.target in ("js", "ts"):
        camel = to_camel_case(res.method_name)
        return f'import {{ {camel} }} from "{format_js_import_path(res.wrapper_path, repo_root)}";'
    if res.target == "rs":
        snake = to_snake_case(res.method_name)
        return f'witness_{snake} = {{ path = "{art}" }}\n// Rust: witness_{snake}::{snake}(...)'
    if res.target == "go":
        snake = to_snake_case(res.method_name)
        return f'// Go module: {art}\n// import {snake.replace("_", "")} "witness/verified/{snake}"'
    if res.target == "cs":
        return f"// .NET library: {art}\nusing Witness.Verified;\n{res.method_name}Verified.{res.method_name}(...);"
    if res.target == "java":
        camel = to_camel_case(res.method_name)
        return f"// Java 17+ project: {art}\nimport witness.verified.{res.method_name};\n{res.method_name}.{camel}(...);"
    mod_name = res.wrapper_path.stem
    parent_name = res.out_dir.name
    return f"from {parent_name}.{mod_name} import {mod_name}"


def compute_spec_hash(spec: DraftSpec, backend: str = "dafny") -> str:
    rendered = spec.to_whyml() if backend == "whyml" else spec.to_dafny()
    return hashlib.sha256(rendered.encode("utf-8")).hexdigest()


def compute_finding_id(round_number: int, finding: Finding) -> str:
    bucket, norm_inputs, norm_output = finding_signature(finding)
    payload = json.dumps(
        {
            "r": round_number,
            "b": bucket,
            "i": list(norm_inputs),
            "o": norm_output,
            "c": finding.human_concern,
        },
        sort_keys=True,
    )
    return f"f_{hashlib.sha256(payload.encode('utf-8')).hexdigest()[:12]}"


def serialize_spec_summary(spec: DraftSpec) -> dict[str, Any]:
    params_str = ", ".join(
        f"{p['name']}: {p['type']}" if isinstance(p, dict) else f"{p[0]}: {p[1]}"
        for p in spec.parameters
    )
    sig = f"{spec.method_name}({params_str}) -> {spec.return_name}: {spec.return_type}"
    return {
        "method_name": spec.method_name,
        "signature": sig,
        "parameters": [
            {"name": p["name"], "type": p["type"]} if isinstance(p, dict) else {"name": p[0], "type": p[1]}
            for p in spec.parameters
        ],
        "return_name": spec.return_name,
        "return_type": spec.return_type,
        "requires_count": len(spec.requires),
        "ensures_count": len(spec.ensures),
        "datatypes": [dt["name"] if isinstance(dt, dict) else dt[0] for dt in spec.datatypes],
        "raw_dfy": spec.to_dafny(),
    }


def serialize_finding(
    index: int,
    spec: DraftSpec,
    f: Finding,
    *,
    round_number: int = 1,
    finding_id: str | None = None,
    verdict: str | None = None,
    note: str | None = None,
) -> dict[str, Any]:
    call_args = ", ".join(f"{k}={v}" for k, v in f.inputs.items())
    if f.output:
        if f.output_unique is False:
            headline = f"Calling {spec.method_name}({call_args}) may return {f.output}"
            question = f"Does allowing {spec.method_name}({call_args}) to return {f.output} match your intent?"
        else:
            headline = f"Calling {spec.method_name}({call_args}) returns {f.output}"
            question = f"Does {spec.method_name}({call_args}) returning {f.output} match your intent?"
    else:
        headline = f"For {spec.method_name}({call_args})"
        if call_args:
            question = f"Does excluding {spec.method_name}({call_args}) from this rule match your intent?"
        else:
            question = "Does keeping this scope restriction in the current draft match your intent?"
    detail = f.gate_detail or ""
    source = (
        "symbolic"
        if ("symbolic" in detail.lower() or "symbolic" in (f.spec_justification or "").lower())
        else ("scope" if f.category.upper() == "C" else "concrete")
    )
    return {
        "index": index,
        "finding_id": finding_id or compute_finding_id(round_number, f),
        "category": f.category,
        "source": source,
        "headline": headline,
        "question": question,
        "human_concern": f.human_concern,
        "inputs": dict(f.inputs),
        "output": f.output,
        "output_unique": f.output_unique,
        "gate_detail": detail,
        "prompt_text": render_finding(spec, f),
        "presentation": present_finding(spec, f),
        "verdict": verdict,
        "note": note,
    }


def draft_spec_to_dict(spec: DraftSpec | None) -> dict[str, Any] | None:
    if spec is None:
        return None
    return asdict(spec)


def draft_spec_from_dict(data: dict[str, Any] | None) -> DraftSpec | None:
    if not data:
        return None
    return DraftSpec(
        method_name=data["method_name"],
        parameters=list(data["parameters"]),
        return_name=data["return_name"],
        return_type=data["return_type"],
        requires=list(data["requires"]),
        ensures=list(data["ensures"]),
        helper_functions=list(data.get("helper_functions", [])),
        datatypes=list(data.get("datatypes", [])),
    )


def finding_to_dict(f: Finding) -> dict[str, Any]:
    return asdict(f)


def finding_from_dict(data: dict[str, Any]) -> Finding:
    return Finding(
        category=data["category"],
        inputs=dict(data.get("inputs") or {}),
        output=data.get("output"),
        spec_justification=data.get("spec_justification") or "",
        human_concern=data.get("human_concern") or "",
        severity=data.get("severity") or "substantive",
        gate_passed=data.get("gate_passed"),
        gate_detail=data.get("gate_detail"),
        output_unique=data.get("output_unique"),
        card_title=data.get("card_title"),
        plain_summary=data.get("plain_summary"),
        accept_consequence=data.get("accept_consequence"),
    )


def decision_to_dict(d: Decision) -> dict[str, Any]:
    return {
        "finding": finding_to_dict(d.finding),
        "accepted": bool(d.accepted),
        "note": d.note,
        "decided_by": d.decided_by,
        "decided_at": d.decided_at,
        "finding_id": d.finding_id,
        "surface": d.surface,
    }


def decision_from_dict(data: dict[str, Any]) -> Decision:
    return Decision(
        finding=finding_from_dict(data["finding"]),
        accepted=bool(data["accepted"]),
        note=data.get("note"),
        decided_by=data.get("decided_by"),
        decided_at=data.get("decided_at"),
        finding_id=data.get("finding_id"),
        surface=data.get("surface"),
    )


def ontology_to_dict(ont: OntologyModel | None) -> dict[str, Any] | None:
    if ont is None:
        return None
    return {
        "method_name": ont.method_name,
        "parameters": list(ont.parameters),
        "return_name": ont.return_name,
        "return_type": ont.return_type,
        "datatypes": list(ont.datatypes),
        "ambiguity_questions": [asdict(q) for q in ont.ambiguity_questions],
    }


def ontology_from_dict(data: dict[str, Any] | None) -> OntologyModel | None:
    if not data:
        return None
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


@dataclass(frozen=True)
class Respondent:
    id: str
    role: str = "owner"
    display_name: str | None = None
    categories: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        norm_cats: list[str] = []
        seen: set[str] = set()
        for raw in self.categories:
            c = str(raw or "").strip().upper()
            if c and c not in seen:
                seen.add(c)
                norm_cats.append(c)
        object.__setattr__(self, "categories", norm_cats)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "id": self.id,
            "role": self.role,
            "display_name": self.display_name,
        }
        if self.categories:
            d["categories"] = list(self.categories)
        return d

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> Respondent:
        if not data:
            return cls(id="owner", role="owner")
        return cls(
            id=str(data.get("id") or "owner"),
            role=str(data.get("role") or "owner"),
            display_name=data.get("display_name"),
            categories=[str(c) for c in data.get("categories", [])],
        )


def parse_respondent_spec(raw: Any) -> Respondent:
    """Parse a Respondent from a `Respondent`, dict, or `'id[:role[:A,B]]'` string."""
    if isinstance(raw, Respondent):
        return raw
    if isinstance(raw, dict):
        return Respondent.from_dict(raw)
    text = str(raw or "").strip()
    if not text:
        raise ValueError("Respondent specification cannot be empty")
    parts = text.split(":", 2)
    rid = parts[0].strip()
    if not rid:
        raise ValueError(f"Invalid respondent specification {raw!r}: missing ID")
    role = parts[1].strip() if len(parts) >= 2 and parts[1].strip() else "reviewer"
    cats: list[str] = []
    if len(parts) == 3 and parts[2].strip():
        cats = [c.strip().upper() for c in parts[2].split(",") if c.strip()]
    return Respondent(id=rid, role=role, display_name=rid, categories=cats)


def default_respondent(
    actor: str | None = None,
    *,
    role: str = "owner",
    repo_root: Path | None = None,
) -> Respondent:
    """Resolve the human actor ID without failing when git/USER are absent."""
    if actor and actor.strip():
        clean = actor.strip()
        return Respondent(id=clean, role=role, display_name=clean)

    env_actor = os.environ.get("WITNESS_ACTOR", "").strip()
    if env_actor:
        return Respondent(id=env_actor, role=role, display_name=env_actor)

    if repo_root is not None and (repo_root / ".git").exists():
        try:
            proc = subprocess.run(
                ["git", "-C", str(repo_root), "config", "user.name"],
                capture_output=True,
                text=True,
                timeout=2,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                name = proc.stdout.strip()
                return Respondent(id=name, role=role, display_name=name)
        except Exception:
            pass

    user = os.environ.get("USER", "").strip()
    if user:
        return Respondent(id=user, role=role, display_name=user)

    return Respondent(id="owner", role=role, display_name="owner")


@dataclass(frozen=True)
class DecisionRecord:
    round: int
    finding_id: str
    spec_hash: str
    respondent: Respondent
    verdict: str  # "accept" | "reject" | "defer"
    note: str | None = None
    reason_code: str | None = None
    decided_at: str = field(default_factory=_now_iso)
    surface: str = "cli"
    is_resolution: bool = False
    pin: bool = False

    def __post_init__(self) -> None:
        if self.verdict not in SUPPORTED_VERDICTS:
            raise ValueError(f"Unsupported verdict {self.verdict!r}; expected one of {SUPPORTED_VERDICTS}")

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "round": self.round,
            "finding_id": self.finding_id,
            "spec_hash": self.spec_hash,
            "respondent": self.respondent.to_dict(),
            "verdict": self.verdict,
            "note": self.note,
            "decided_at": self.decided_at,
            "surface": self.surface,
        }
        if self.reason_code:
            d["reason_code"] = self.reason_code
        if self.is_resolution:
            d["is_resolution"] = True
        if self.pin:
            d["pin"] = True
        return d

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DecisionRecord:
        return cls(
            round=int(data["round"]),
            finding_id=str(data["finding_id"]),
            spec_hash=str(data["spec_hash"]),
            respondent=Respondent.from_dict(data.get("respondent")),
            verdict=str(data["verdict"]),
            note=data.get("note"),
            reason_code=(str(data["reason_code"]).strip() or None) if data.get("reason_code") else None,
            decided_at=str(data.get("decided_at") or _now_iso()),
            surface=str(data.get("surface") or "cli"),
            is_resolution=bool(data.get("is_resolution", False)),
            pin=bool(data.get("pin", False)),
        )


@dataclass(frozen=True)
class GatePolicy:
    quorum: int = 1
    require_ratification_on_zero_findings: bool = True
    allowed_respondents: list[str] = field(default_factory=list)
    respondents: list[Respondent] = field(default_factory=list)
    category_routing: dict[str, list[str]] = field(default_factory=dict)
    arbiter: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "quorum": self.quorum,
            "require_ratification_on_zero_findings": self.require_ratification_on_zero_findings,
            "allowed_respondents": list(self.allowed_respondents),
        }
        if self.respondents:
            d["respondents"] = [r.to_dict() for r in self.respondents]
        if self.category_routing:
            d["category_routing"] = {str(k).upper(): list(v) for k, v in self.category_routing.items()}
        if self.arbiter is not None:
            d["arbiter"] = self.arbiter
        return d

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> GatePolicy:
        if not data:
            return cls()
        raw_routing = data.get("category_routing") or {}
        norm_routing: dict[str, list[str]] = {}
        if isinstance(raw_routing, dict):
            for k, v in raw_routing.items():
                key = str(k or "").strip().upper()
                if key and isinstance(v, (list, tuple)):
                    vals = [str(x).strip() for x in v if str(x).strip()]
                    if vals:
                        norm_routing[key] = vals
        return cls(
            quorum=max(1, int(data.get("quorum", 1))),
            require_ratification_on_zero_findings=bool(data.get("require_ratification_on_zero_findings", True)),
            allowed_respondents=[str(r) for r in data.get("allowed_respondents", [])],
            respondents=[parse_respondent_spec(r) for r in data.get("respondents", [])],
            category_routing=norm_routing,
            arbiter=(str(data["arbiter"]).strip() or None) if data.get("arbiter") is not None else None,
        )


def assigned_respondents_for_finding(policy: GatePolicy, category: str) -> list[str]:
    """Return ordered respondent IDs eligible to review `category` (empty = unrestricted)."""
    cat = str(category or "").strip().upper()
    norm_routing = {str(k).strip().upper(): list(v) for k, v in (policy.category_routing or {}).items()}
    targets = norm_routing.get(cat) or []
    if targets:
        target_set = set(targets)
        role_names = {r.role for r in policy.respondents if r.role}
        out: list[str] = []
        seen: set[str] = set()
        for r in policy.respondents:
            if (r.id in target_set or r.role in target_set) and r.id not in seen:
                seen.add(r.id)
                out.append(r.id)
        for t in targets:
            if t not in role_names and t not in seen:
                seen.add(t)
                out.append(t)
        return out

    if policy.respondents:
        if any(r.categories for r in policy.respondents):
            matched = [r.id for r in policy.respondents if not r.categories or cat in r.categories]
            return matched
        return [r.id for r in policy.respondents]

    return list(policy.allowed_respondents)


def is_finding_assigned_to(policy: GatePolicy, category: str, respondent_id: str) -> bool:
    """Return True if `respondent_id` is permitted to decide a finding of `category`."""
    assigned = assigned_respondents_for_finding(policy, category)
    if not assigned:
        return True
    return respondent_id in assigned


def can_resolve_conflict(policy: GatePolicy, actor_id: str) -> bool:
    """Return True if `actor_id` has authority to arbitrate a respondent disagreement."""
    if policy.arbiter:
        return actor_id == policy.arbiter
    owners = [r.id for r in policy.respondents if r.role in ("owner", "arbiter")]
    if owners:
        return actor_id in owners
    return True


def resolve_respondent_profile(policy: GatePolicy, actor: Respondent) -> Respondent:
    """Enrich `actor` with configured role, display_name, and category scope if known."""
    for r in policy.respondents:
        if r.id == actor.id:
            return Respondent(
                id=actor.id,
                role=r.role or actor.role,
                display_name=r.display_name or actor.display_name or actor.id,
                categories=list(r.categories),
            )
    if policy.arbiter and actor.id == policy.arbiter and actor.role == "owner":
        return Respondent(
            id=actor.id,
            role="arbiter",
            display_name=actor.display_name or actor.id,
            categories=list(actor.categories),
        )
    return actor


@dataclass(frozen=True)
class GateEvaluation:
    outcome: str  # "pending" | "ready_to_lock" | "ready_to_redraft" | "conflict"
    accepted_finding_ids: list[str] = field(default_factory=list)
    rejected_finding_ids: list[str] = field(default_factory=list)
    pending_finding_ids: list[str] = field(default_factory=list)
    deferred_finding_ids: list[str] = field(default_factory=list)
    conflict_finding_ids: list[str] = field(default_factory=list)


def evaluate_decision_gate(
    round_number: int,
    spec_hash: str,
    finding_ids: list[str],
    responses: list[DecisionRecord],
    policy: GatePolicy | None = None,
    *,
    finding_categories: dict[str, str] | None = None,
) -> GateEvaluation:
    """Pure gate evaluator supporting partial/deferred single-user answers,
    category-routed multi-interviewee quorum, and arbiter conflict resolution."""
    pol = policy or GatePolicy()
    global_allowed = set(pol.allowed_respondents) | {r.id for r in pol.respondents}

    # Keep the latest non-resolution response per (finding_id, respondent.id) and
    # the latest resolution per finding_id for this exact round + spec_hash.
    latest: dict[tuple[str, str], DecisionRecord] = {}
    resolutions: dict[str, DecisionRecord] = {}
    for rec in responses:
        if rec.round != round_number or rec.spec_hash != spec_hash:
            continue
        if rec.is_resolution:
            if rec.verdict in ("accept", "reject"):
                resolutions[rec.finding_id] = rec
            continue
        latest[(rec.finding_id, rec.respondent.id)] = rec

    accepted_ids: list[str] = []
    rejected_ids: list[str] = []
    pending_ids: list[str] = []
    deferred_ids: list[str] = []
    conflict_ids: list[str] = []

    for fid in finding_ids:
        res_rec = resolutions.get(fid)
        if res_rec is not None:
            if res_rec.verdict == "accept":
                accepted_ids.append(fid)
            else:
                rejected_ids.append(fid)
            continue

        if finding_categories is not None:
            eligible = set(assigned_respondents_for_finding(pol, finding_categories.get(fid, "")))
        else:
            eligible = global_allowed

        resps = [
            rec
            for (f, rid), rec in latest.items()
            if f == fid and (not eligible or rid in eligible)
        ]
        accepts = [r for r in resps if r.verdict == "accept"]
        rejects = [r for r in resps if r.verdict == "reject"]
        defers = [r for r in resps if r.verdict == "defer"]

        if accepts and rejects:
            conflict_ids.append(fid)
            continue
        if defers and not rejects:
            deferred_ids.append(fid)
            pending_ids.append(fid)
            continue
        if rejects:
            rejected_ids.append(fid)
            continue

        req_quorum = min(max(1, pol.quorum), len(eligible)) if eligible else max(1, pol.quorum)
        if len(accepts) >= req_quorum:
            accepted_ids.append(fid)
        else:
            pending_ids.append(fid)

    if conflict_ids:
        outcome = "conflict"
    elif pending_ids:
        outcome = "pending"
    elif rejected_ids:
        outcome = "ready_to_redraft"
    else:
        outcome = "ready_to_lock"

    return GateEvaluation(
        outcome=outcome,
        accepted_finding_ids=accepted_ids,
        rejected_finding_ids=rejected_ids,
        pending_finding_ids=pending_ids,
        deferred_finding_ids=deferred_ids,
        conflict_finding_ids=conflict_ids,
    )


@dataclass
class SessionRecord:
    id: str
    requirement: str
    batch_id: str | None = None
    label: str | None = None
    depends_on: list[str] = field(default_factory=list)
    critique_mode: str = "hybrid"
    max_rounds: int = DEFAULT_MAX_ROUNDS
    two_step: bool = False
    export_tests: bool = True
    build_targets: list[str] = field(default_factory=lambda: ["py"])
    auto_prove: bool = True
    provider: str | None = None
    backend: str = "dafny"
    policy: GatePolicy = field(default_factory=GatePolicy)

    status: str = STATUS_QUEUED
    created_at: float = field(default_factory=_now_ts)
    updated_at: float = field(default_factory=_now_ts)
    current_round: int = 0
    stage_message: str = "Queued for adversarial contract synthesis."
    events: list[dict[str, Any]] = field(default_factory=list)

    locked_ontology: OntologyModel | None = None
    clarifications: dict[str, str] = field(default_factory=dict)
    pending_ambiguities: list[dict[str, Any]] = field(default_factory=list)

    current_spec: DraftSpec | None = None
    current_spec_hash: str | None = None
    contract_summary: dict[str, Any] | None = None

    current_findings: list[Finding] = field(default_factory=list)
    pending_findings: list[dict[str, Any]] = field(default_factory=list)
    responses: list[DecisionRecord] = field(default_factory=list)
    accepted_decisions: list[Decision] = field(default_factory=list)
    rejected_decisions: list[Decision] = field(default_factory=list)
    round_history: list[dict[str, Any]] = field(default_factory=list)

    lock_path: str | None = None
    lock_hash: str | None = None
    ratified_by: str | None = None
    ratified_at: str | None = None
    result: dict[str, Any] | None = None
    error: str | None = None
    failure_status: str | None = None

    # Phase 4 cloud Provider Batch API wave state
    active_wave_id: str | None = None
    wave_prev_status: str | None = None
    draft_attempt: int = 0
    last_draft_attempt_text: str | None = None
    last_draft_error: str | None = None
    prove_attempt: int = 0
    last_prove_attempt_text: str | None = None
    last_prove_error: str | None = None

    def add_event(self, message: str, kind: str = "info") -> None:
        now = _now_ts()
        self.stage_message = message
        self.updated_at = now
        self.events.append(
            {
                "elapsed": round(max(0.0, now - self.created_at), 1),
                "kind": kind,
                "message": message,
            }
        )

    def _finding_response_summary(
        self,
        item: dict[str, Any],
        actor_id: str | None = None,
    ) -> dict[str, Any]:
        copy_item = dict(item)
        fid = str(copy_item.get("finding_id") or "")
        cat = str(copy_item.get("category") or "")
        assigned = assigned_respondents_for_finding(self.policy, cat)
        req_quorum = (
            min(max(1, self.policy.quorum), len(assigned))
            if assigned
            else max(1, self.policy.quorum)
        )

        if self.current_spec is None or not self.current_spec_hash:
            copy_item["assigned_to"] = assigned
            copy_item["responses"] = []
            copy_item["resolution"] = None
            copy_item["has_conflict"] = False
            copy_item["quorum_progress"] = {
                "accepted": 0,
                "required": req_quorum,
                "rejected": 0,
                "deferred": 0,
            }
            return copy_item

        by_actor: dict[str, DecisionRecord] = {}
        latest_any: DecisionRecord | None = None
        resolution_rec: DecisionRecord | None = None
        eligible_set = set(assigned)
        for rec in self.responses:
            if (
                rec.round == self.current_round
                and rec.spec_hash == self.current_spec_hash
                and rec.finding_id == fid
            ):
                if rec.is_resolution:
                    resolution_rec = rec
                else:
                    if not eligible_set or rec.respondent.id in eligible_set:
                        by_actor[rec.respondent.id] = rec
                    latest_any = rec

        resp_list = [
            {
                "respondent_id": r.respondent.id,
                "role": r.respondent.role,
                "display_name": r.respondent.display_name or r.respondent.id,
                "verdict": r.verdict,
                "note": r.note,
                "reason_code": r.reason_code,
                "pin": r.pin,
                "decided_at": r.decided_at,
                "surface": r.surface,
            }
            for r in by_actor.values()
        ]
        res_payload = (
            {
                "respondent_id": resolution_rec.respondent.id,
                "role": resolution_rec.respondent.role,
                "display_name": resolution_rec.respondent.display_name or resolution_rec.respondent.id,
                "verdict": resolution_rec.verdict,
                "note": resolution_rec.note,
                "reason_code": resolution_rec.reason_code,
                "decided_at": resolution_rec.decided_at,
                "surface": resolution_rec.surface,
            }
            if resolution_rec is not None
            else None
        )
        accepts_n = sum(1 for r in by_actor.values() if r.verdict == "accept")
        rejects_n = sum(1 for r in by_actor.values() if r.verdict == "reject")
        defers_n = sum(1 for r in by_actor.values() if r.verdict == "defer")
        has_conflict = (resolution_rec is None) and (accepts_n > 0 and rejects_n > 0)

        if actor_id:
            actor_rec = by_actor.get(actor_id)
            copy_item["verdict"] = actor_rec.verdict if actor_rec is not None else None
            copy_item["note"] = actor_rec.note if actor_rec is not None else None
        elif latest_any is not None:
            copy_item["verdict"] = latest_any.verdict
            copy_item["note"] = latest_any.note

        copy_item["assigned_to"] = assigned
        copy_item["responses"] = resp_list
        copy_item["resolution"] = res_payload
        copy_item["has_conflict"] = has_conflict
        copy_item["quorum_progress"] = {
            "accepted": accepts_n,
            "required": req_quorum,
            "rejected": rejects_n,
            "deferred": defers_n,
        }
        copy_item["presentation"] = present_finding(
            self.current_spec or self.contract_summary,
            copy_item,
        )
        return copy_item

    def _refreshed_pending_findings(self, actor_id: str | None = None) -> list[dict[str, Any]]:
        if not self.pending_findings:
            return []
        return [self._finding_response_summary(item, actor_id=actor_id) for item in self.pending_findings]

    def snapshot(self, *, actor_id: str | None = None) -> dict[str, Any]:
        terminal = self.status in TERMINAL_STATUSES
        end_ts = self.updated_at if terminal else _now_ts()
        pending = self._refreshed_pending_findings(actor_id=actor_id)
        conflicts = [item for item in pending if item.get("has_conflict")]
        out: dict[str, Any] = {
            "id": self.id,
            "batch_id": self.batch_id,
            "label": self.label,
            "requirement": self.requirement,
            "depends_on": list(self.depends_on),
            "critique_mode": self.critique_mode,
            "max_rounds": self.max_rounds,
            "two_step": self.two_step,
            "export_tests": self.export_tests,
            "build_targets": list(self.build_targets),
            "auto_prove": self.auto_prove,
            "provider": self.provider,
            "backend": self.backend,
            "policy": self.policy.to_dict(),
            "status": self.status,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "elapsed_seconds": round(max(0.0, end_ts - self.created_at), 1),
            "current_round": self.current_round,
            "stage_message": self.stage_message,
            "events": list(self.events),
            "contract_summary": self.contract_summary,
            "pending_ambiguities": list(self.pending_ambiguities),
            "pending_findings": pending,
            "conflicts": conflicts,
            "round_history": list(self.round_history),
            "lock_path": self.lock_path,
            "lock_hash": self.lock_hash,
            "ratified_by": self.ratified_by,
            "ratified_at": self.ratified_at,
            "result": self.result,
            "error": self.error,
            "failure_status": self.failure_status,
            "active_wave_id": self.active_wave_id,
        }
        if actor_id:
            assigned_items = [
                item
                for item in pending
                if is_finding_assigned_to(self.policy, str(item.get("category") or ""), actor_id)
            ]
            out["assigned_pending_findings"] = assigned_items
            out["can_resolve_conflicts"] = can_resolve_conflict(self.policy, actor_id)
        return out

    def summary(self) -> dict[str, Any]:
        if self.status == STATUS_AWAITING_AMBIGUITIES:
            pending_count = len(self.pending_ambiguities)
        elif self.status == STATUS_CONFLICT_RESOLUTION:
            pending_count = sum(
                1 for item in self._refreshed_pending_findings() if item.get("has_conflict")
            )
        elif self.status == STATUS_AWAITING_CONFIRMATION:
            pending_count = len(self.pending_findings)
        else:
            pending_count = 0
        return {
            "id": self.id,
            "batch_id": self.batch_id,
            "label": self.label,
            "requirement": self.requirement,
            "status": self.status,
            "current_round": self.current_round,
            "max_rounds": self.max_rounds,
            "method_name": (self.contract_summary or {}).get("method_name") or self.label,
            "pending_count": pending_count,
            "quorum": self.policy.quorum,
            "respondent_count": len(self.policy.respondents),
            "auto_prove": self.auto_prove,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "stage_message": self.stage_message,
            "failure_status": self.failure_status,
            "lock_path": self.lock_path,
            "result": self.result,
            "active_wave_id": self.active_wave_id,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": 1,
            "id": self.id,
            "batch_id": self.batch_id,
            "label": self.label,
            "requirement": self.requirement,
            "depends_on": list(self.depends_on),
            "critique_mode": self.critique_mode,
            "max_rounds": self.max_rounds,
            "two_step": self.two_step,
            "export_tests": self.export_tests,
            "build_targets": list(self.build_targets),
            "auto_prove": self.auto_prove,
            "provider": self.provider,
            "backend": self.backend,
            "policy": self.policy.to_dict(),
            "status": self.status,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "current_round": self.current_round,
            "stage_message": self.stage_message,
            "events": list(self.events),
            "locked_ontology": ontology_to_dict(self.locked_ontology),
            "clarifications": dict(self.clarifications),
            "pending_ambiguities": list(self.pending_ambiguities),
            "current_spec": draft_spec_to_dict(self.current_spec),
            "current_spec_hash": self.current_spec_hash,
            "contract_summary": self.contract_summary,
            "current_findings": [finding_to_dict(f) for f in self.current_findings],
            "pending_findings": list(self.pending_findings),
            "responses": [r.to_dict() for r in self.responses],
            "accepted_decisions": [decision_to_dict(d) for d in self.accepted_decisions],
            "rejected_decisions": [decision_to_dict(d) for d in self.rejected_decisions],
            "round_history": list(self.round_history),
            "lock_path": self.lock_path,
            "lock_hash": self.lock_hash,
            "ratified_by": self.ratified_by,
            "ratified_at": self.ratified_at,
            "result": self.result,
            "error": self.error,
            "failure_status": self.failure_status,
            "active_wave_id": self.active_wave_id,
            "wave_prev_status": self.wave_prev_status,
            "draft_attempt": self.draft_attempt,
            "last_draft_attempt_text": self.last_draft_attempt_text,
            "last_draft_error": self.last_draft_error,
            "prove_attempt": self.prove_attempt,
            "last_prove_attempt_text": self.last_prove_attempt_text,
            "last_prove_error": self.last_prove_error,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SessionRecord:
        return cls(
            id=str(data["id"]),
            requirement=str(data["requirement"]),
            batch_id=data.get("batch_id"),
            label=data.get("label"),
            depends_on=list(data.get("depends_on", [])),
            critique_mode=str(data.get("critique_mode") or "hybrid"),
            max_rounds=int(data.get("max_rounds") or DEFAULT_MAX_ROUNDS),
            two_step=bool(data.get("two_step", False)),
            export_tests=bool(data.get("export_tests", True)),
            build_targets=list(data.get("build_targets", ["py"])),
            auto_prove=bool(data.get("auto_prove", True)),
            provider=data.get("provider"),
            backend=str(data.get("backend") or "dafny"),
            policy=GatePolicy.from_dict(data.get("policy")),
            status=str(data.get("status") or STATUS_QUEUED),
            created_at=float(data.get("created_at") or _now_ts()),
            updated_at=float(data.get("updated_at") or _now_ts()),
            current_round=int(data.get("current_round") or 0),
            stage_message=str(data.get("stage_message") or ""),
            events=list(data.get("events", [])),
            locked_ontology=ontology_from_dict(data.get("locked_ontology")),
            clarifications=dict(data.get("clarifications", {})),
            pending_ambiguities=list(data.get("pending_ambiguities", [])),
            current_spec=draft_spec_from_dict(data.get("current_spec")),
            current_spec_hash=data.get("current_spec_hash"),
            contract_summary=data.get("contract_summary"),
            current_findings=[finding_from_dict(f) for f in data.get("current_findings", [])],
            pending_findings=list(data.get("pending_findings", [])),
            responses=[DecisionRecord.from_dict(r) for r in data.get("responses", [])],
            accepted_decisions=[decision_from_dict(d) for d in data.get("accepted_decisions", [])],
            rejected_decisions=[decision_from_dict(d) for d in data.get("rejected_decisions", [])],
            round_history=list(data.get("round_history", [])),
            lock_path=data.get("lock_path"),
            lock_hash=data.get("lock_hash"),
            ratified_by=data.get("ratified_by"),
            ratified_at=data.get("ratified_at"),
            result=data.get("result"),
            error=data.get("error"),
            failure_status=data.get("failure_status"),
            active_wave_id=data.get("active_wave_id"),
            wave_prev_status=data.get("wave_prev_status"),
            draft_attempt=int(data.get("draft_attempt") or 0),
            last_draft_attempt_text=data.get("last_draft_attempt_text"),
            last_draft_error=data.get("last_draft_error"),
            prove_attempt=int(data.get("prove_attempt") or 0),
            last_prove_attempt_text=data.get("last_prove_attempt_text"),
            last_prove_error=data.get("last_prove_error"),
        )


@dataclass
class ProviderWaveRecord:
    """Durable checkpoint of a single async Provider Batch API wave (Phase 4)."""

    id: str
    provider: str  # "gemini" | "anthropic"
    model: str
    stage: str  # "stage1_draft" | "stage2_critique" | "stage6_prove"
    provider_job_id: str
    status: str = "submitted"  # "submitted" | "running" | "collected" | "failed" | "cancelled"
    batch_id: str | None = None
    items: list[dict[str, Any]] = field(default_factory=list)
    created_at: float = field(default_factory=_now_ts)
    updated_at: float = field(default_factory=_now_ts)
    provider_state: str | None = None
    summary: dict[str, Any] | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": 1,
            "id": self.id,
            "provider": self.provider,
            "model": self.model,
            "stage": self.stage,
            "provider_job_id": self.provider_job_id,
            "status": self.status,
            "batch_id": self.batch_id,
            "items": list(self.items),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "provider_state": self.provider_state,
            "summary": self.summary,
            "error": self.error,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProviderWaveRecord:
        return cls(
            id=str(data["id"]),
            provider=str(data["provider"]),
            model=str(data["model"]),
            stage=str(data["stage"]),
            provider_job_id=str(data["provider_job_id"]),
            status=str(data.get("status") or "submitted"),
            batch_id=data.get("batch_id"),
            items=[dict(it) for it in data.get("items", [])],
            created_at=float(data.get("created_at") or _now_ts()),
            updated_at=float(data.get("updated_at") or _now_ts()),
            provider_state=data.get("provider_state"),
            summary=data.get("summary"),
            error=data.get("error"),
        )


@dataclass
class BatchRecord:
    id: str
    name: str
    created_at: float = field(default_factory=_now_ts)
    updated_at: float = field(default_factory=_now_ts)
    source: str = "cli"
    triage_path: str | None = None
    defaults: dict[str, Any] = field(default_factory=dict)
    session_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": 1,
            "id": self.id,
            "name": self.name,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "source": self.source,
            "triage_path": self.triage_path,
            "defaults": dict(self.defaults),
            "session_ids": list(self.session_ids),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BatchRecord:
        return cls(
            id=str(data["id"]),
            name=str(data["name"]),
            created_at=float(data.get("created_at") or _now_ts()),
            updated_at=float(data.get("updated_at") or _now_ts()),
            source=str(data.get("source") or "cli"),
            triage_path=data.get("triage_path"),
            defaults=dict(data.get("defaults", {})),
            session_ids=[str(sid) for sid in data.get("session_ids", [])],
        )


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.stem}_", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
            fh.write("\n")
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


class SessionStore:
    """Thread-safe atomic JSON store under `<repo_root>/.witness-sessions/`."""

    def __init__(self, repo_root: Path) -> None:
        self.repo_root = Path(repo_root).resolve()
        self.root_dir = self.repo_root / ".witness-sessions"
        self.sessions_dir = self.root_dir / "sessions"
        self.batches_dir = self.root_dir / "batches"
        self.waves_dir = self.root_dir / "waves"
        self._lock = threading.RLock()

    def session_path(self, session_id: str) -> Path:
        return self.sessions_dir / f"{session_id}.json"

    def batch_path(self, batch_id: str) -> Path:
        return self.batches_dir / f"{batch_id}.json"

    def wave_path(self, wave_id: str) -> Path:
        return self.waves_dir / f"{wave_id}.json"

    def save_wave(self, wave: ProviderWaveRecord) -> Path:
        with self._lock:
            wave.updated_at = _now_ts()
            target = self.wave_path(wave.id)
            _atomic_write_json(target, wave.to_dict())
            return target

    def load_wave(self, wave_id: str) -> ProviderWaveRecord | None:
        with self._lock:
            target = self.wave_path(wave_id)
            if not target.exists():
                return None
            return ProviderWaveRecord.from_dict(json.loads(target.read_text(encoding="utf-8")))

    def list_waves(self, *, status: str | None = None) -> list[ProviderWaveRecord]:
        with self._lock:
            if not self.waves_dir.exists():
                return []
            out: list[ProviderWaveRecord] = []
            for path in self.waves_dir.glob("*.json"):
                try:
                    w = ProviderWaveRecord.from_dict(json.loads(path.read_text(encoding="utf-8")))
                except Exception:
                    continue
                if status is not None and w.status != status:
                    continue
                out.append(w)
            out.sort(key=lambda w: w.created_at, reverse=True)
            return out

    @property
    def tokens_path(self) -> Path:
        return self.root_dir / "review_tokens.json"

    def load_review_tokens(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            target = self.tokens_path
            if not target.exists():
                return {}
            data = json.loads(target.read_text(encoding="utf-8"))
            tokens = data.get("tokens") if isinstance(data, dict) else {}
            return dict(tokens) if isinstance(tokens, dict) else {}

    def save_review_tokens(self, tokens: dict[str, dict[str, Any]]) -> Path:
        with self._lock:
            target = self.tokens_path
            _atomic_write_json(target, {"version": 1, "tokens": dict(tokens)})
            try:
                os.chmod(target, 0o600)
            except OSError:
                pass
            return target

    def save_session(self, session: SessionRecord) -> Path:
        with self._lock:
            session.updated_at = _now_ts()
            target = self.session_path(session.id)
            _atomic_write_json(target, session.to_dict())
            return target

    def load_session(self, session_id: str) -> SessionRecord | None:
        with self._lock:
            target = self.session_path(session_id)
            if not target.exists():
                return None
            return SessionRecord.from_dict(json.loads(target.read_text(encoding="utf-8")))

    def list_sessions(self, *, batch_id: str | None = None) -> list[SessionRecord]:
        with self._lock:
            if not self.sessions_dir.exists():
                return []
            out: list[SessionRecord] = []
            for path in self.sessions_dir.glob("*.json"):
                try:
                    rec = SessionRecord.from_dict(json.loads(path.read_text(encoding="utf-8")))
                except Exception:
                    continue
                if batch_id is not None and rec.batch_id != batch_id:
                    continue
                out.append(rec)
            out.sort(key=lambda s: s.created_at, reverse=True)
            return out

    def inbox_sessions(self, *, batch_id: str | None = None) -> list[SessionRecord]:
        items = [
            s
            for s in self.list_sessions(batch_id=batch_id)
            if s.status in HUMAN_GATE_STATUSES
        ]
        items.sort(key=lambda s: s.updated_at)
        return items

    def save_batch(self, batch: BatchRecord) -> Path:
        with self._lock:
            batch.updated_at = _now_ts()
            target = self.batch_path(batch.id)
            _atomic_write_json(target, batch.to_dict())
            return target

    def load_batch(self, batch_id_or_name: str) -> BatchRecord | None:
        with self._lock:
            direct = self.batch_path(batch_id_or_name)
            if direct.exists():
                return BatchRecord.from_dict(json.loads(direct.read_text(encoding="utf-8")))
            for batch in self.list_batches():
                if batch.name == batch_id_or_name:
                    return batch
            return None

    def list_batches(self) -> list[BatchRecord]:
        with self._lock:
            if not self.batches_dir.exists():
                return []
            out: list[BatchRecord] = []
            for path in self.batches_dir.glob("*.json"):
                try:
                    out.append(BatchRecord.from_dict(json.loads(path.read_text(encoding="utf-8"))))
                except Exception:
                    continue
            out.sort(key=lambda b: b.created_at, reverse=True)
            return out

    def recover_interrupted_sessions(self) -> int:
        """Reset any in-flight compute states left behind by a killed process."""
        recovered = 0
        with self._lock:
            for session in self.list_sessions():
                if session.status in (STATUS_DRAFTING, STATUS_CRITIQUING):
                    session.status = STATUS_QUEUED
                    session.add_event(
                        "Recovered interrupted draft/critique session back to queued.",
                        kind="warn",
                    )
                    self.save_session(session)
                    recovered += 1
                elif session.status == STATUS_PROVING:
                    session.status = STATUS_LOCKED
                    session.add_event(
                        "Recovered interrupted proof session back to locked.",
                        kind="warn",
                    )
                    self.save_session(session)
                    recovered += 1
        return recovered


def create_session(
    store: SessionStore,
    requirement: str,
    *,
    batch_id: str | None = None,
    label: str | None = None,
    depends_on: list[str] | None = None,
    critique_mode: str = "hybrid",
    max_rounds: int = DEFAULT_MAX_ROUNDS,
    two_step: bool = False,
    export_tests: bool = True,
    build_targets: list[str] | None = None,
    auto_prove: bool = True,
    provider: str | None = None,
    backend: str = "dafny",
    policy: GatePolicy | None = None,
    session_id: str | None = None,
) -> SessionRecord:
    clean_req = str(requirement or "").strip()
    if not clean_req:
        raise ValueError("requirement must be a non-empty string")
    if critique_mode not in ("concrete", "symbolic", "hybrid"):
        raise ValueError(f"Unsupported critique_mode: {critique_mode!r}")
    if not (1 <= int(max_rounds) <= 10):
        raise ValueError("max_rounds must be between 1 and 10")

    sid = session_id or uuid.uuid4().hex[:12]
    session = SessionRecord(
        id=sid,
        requirement=clean_req,
        batch_id=batch_id,
        label=label.strip() if isinstance(label, str) and label.strip() else None,
        depends_on=list(depends_on or []),
        critique_mode=critique_mode,
        max_rounds=int(max_rounds),
        two_step=bool(two_step),
        export_tests=bool(export_tests),
        build_targets=list(["py"] if build_targets is None else build_targets),
        auto_prove=bool(auto_prove),
        provider=provider or None,
        backend=backend,
        policy=policy or GatePolicy(),
        status=STATUS_QUEUED,
    )
    session.add_event("Session queued for asynchronous verification.")
    store.save_session(session)
    return session


def _lock_and_persist_session(
    store: SessionStore,
    session: SessionRecord,
    actor: Respondent,
    confirmation: ConfirmationResult,
    *,
    round_decisions_summary: list[dict[str, Any]] | None = None,
    surface: str = "cli",
) -> SessionRecord:
    assert session.current_spec is not None
    spec = session.current_spec
    locked = lock_spec(
        spec,
        session.requirement,
        confirmation,
        backend=session.backend,
        depends_on=session.depends_on,
        confirmed_by=actor.id,
    )
    lock_path = write_locked_spec(locked, specs_dir=store.repo_root / "specs")
    updated_spec = draft_spec_from_locked(locked)
    if updated_spec is not None:
        session.current_spec = updated_spec
        session.current_spec_hash = compute_spec_hash(updated_spec, backend=session.backend)
    session.lock_path = rel_display(lock_path, store.repo_root)
    session.lock_hash = locked.content_hash
    session.ratified_by = actor.id
    session.ratified_at = locked.confirmed_at
    session.pending_findings = []
    session.current_findings = []

    if round_decisions_summary is not None:
        session.round_history.append(
            {
                "round": session.current_round,
                "method_name": spec.method_name,
                "accepted_count": len(round_decisions_summary),
                "rejected_count": 0,
                "items": round_decisions_summary,
            }
        )

    session.status = STATUS_LOCKED
    if session.auto_prove:
        session.add_event(
            f"Confirmed & locked spec ({session.lock_path}). Queued for Stage [6] proof synthesis...",
            kind="success",
        )
    else:
        session.result = {
            "method_name": spec.method_name,
            "attempts": 0,
            "rounds": session.current_round,
            "accepted_count": len(session.accepted_decisions),
            "lock_path": session.lock_path,
            "lock_hash": locked.content_hash,
            "dfy_path": None,
            "test_path": None,
            "exports": [],
        }
        session.add_event(
            f"Confirmed & locked spec ({session.lock_path}). Stage [6] proof deferred (--lock-only).",
            kind="success",
        )

    store.save_session(session)
    return session


def record_ambiguities(
    store: SessionStore,
    session_id: str,
    answers: dict[str, str],
    *,
    respondent: Respondent | None = None,
    surface: str = "cli",
) -> SessionRecord:
    session = store.load_session(session_id)
    if session is None:
        raise KeyError(f"Unknown session: {session_id}")
    if session.status != STATUS_AWAITING_AMBIGUITIES:
        raise ValueError(f"Session is not awaiting ambiguity answers (status={session.status})")

    actor = respondent or default_respondent(repo_root=store.repo_root)
    cleaned = {str(k): str(v) for k, v in answers.items()}
    session.clarifications.update(cleaned)
    session.pending_ambiguities = []
    session.status = STATUS_QUEUED
    session.add_event(
        f"Clarifications recorded by {actor.id} via {surface} ({len(cleaned)} answer(s)) — queued for contract synthesis.",
        kind="success",
    )
    store.save_session(session)
    return session


def _normalize_decision_payloads(
    session: SessionRecord,
    decisions_payload: list[dict[str, Any]],
) -> dict[str, tuple[str, str | None, str | None, bool]]:
    """Accept both legacy `{index, accepted, note}` and v2 `{finding_id, verdict, note, reason_code, pin}`."""
    by_idx = {int(item["index"]): str(item["finding_id"]) for item in session.pending_findings}
    valid_ids = {str(item["finding_id"]) for item in session.pending_findings}
    parsed: dict[str, tuple[str, str | None, str | None, bool]] = {}

    for raw in decisions_payload:
        if "finding_id" in raw and raw["finding_id"]:
            fid = str(raw["finding_id"])
        elif "index" in raw:
            idx = int(raw["index"])
            if idx not in by_idx:
                raise ValueError(f"Unknown finding index: {idx}")
            fid = by_idx[idx]
        else:
            raise ValueError("Decision entry must include `finding_id` or `index`")

        if fid not in valid_ids:
            raise ValueError(f"Unknown finding_id {fid!r} for active round")

        if "verdict" in raw and raw["verdict"] is not None:
            verdict = str(raw["verdict"]).strip().lower()
        elif "accepted" in raw:
            verdict = "accept" if bool(raw["accepted"]) else "reject"
        else:
            raise ValueError(f"Decision for {fid} must specify `verdict` or `accepted`")

        if verdict not in SUPPORTED_VERDICTS:
            raise ValueError(f"Unsupported verdict {verdict!r} for {fid}")

        note = str(raw.get("note") or "").strip() or None
        raw_rc = raw.get("reason_code")
        rc = str(raw_rc).strip() or None if raw_rc is not None else None
        pin = bool(raw.get("pin", False)) if verdict == "accept" else False
        parsed[fid] = (verdict, note, rc, pin)

    return parsed


def _finalize_round(
    store: SessionStore,
    session: SessionRecord,
    gate: GateEvaluation,
    actor: Respondent,
    *,
    surface: str = "cli",
) -> SessionRecord:
    """Materialize round decisions after quorum / conflict resolution, then lock or redraft."""
    assert session.current_spec is not None
    assert session.current_spec_hash is not None

    by_finding_actor: dict[tuple[str, str], DecisionRecord] = {}
    resolutions: dict[str, DecisionRecord] = {}
    for rec in session.responses:
        if rec.round != session.current_round or rec.spec_hash != session.current_spec_hash:
            continue
        if rec.is_resolution:
            if rec.verdict in ("accept", "reject"):
                resolutions[rec.finding_id] = rec
        else:
            by_finding_actor[(rec.finding_id, rec.respondent.id)] = rec

    accepted_set = set(gate.accepted_finding_ids)
    round_decisions: list[Decision] = []
    history_items: list[dict[str, Any]] = []

    for meta, finding_obj in zip(session.pending_findings, session.current_findings):
        fid = str(meta["finding_id"])
        cat = str(meta.get("category") or "")
        eligible = set(assigned_respondents_for_finding(session.policy, cat))
        resps = [
            rec
            for (f, rid), rec in by_finding_actor.items()
            if f == fid and (not eligible or rid in eligible)
        ]
        res_rec = resolutions.get(fid)
        accepted = fid in accepted_set

        if res_rec is not None:
            decided_by = res_rec.respondent.id
            dec_note = res_rec.note
            decided_at = res_rec.decided_at
            dec_surface = res_rec.surface
        elif accepted:
            accepts = [r for r in resps if r.verdict == "accept"]
            unique_actors: list[str] = []
            for r in accepts:
                if r.respondent.id not in unique_actors:
                    unique_actors.append(r.respondent.id)
            decided_by = ", ".join(unique_actors) if unique_actors else actor.id
            notes = [r.note for r in accepts if r.note]
            dec_note = notes[-1] if notes else None
            decided_at = accepts[-1].decided_at if accepts else _now_iso()
            dec_surface = accepts[-1].surface if accepts else surface
        else:
            rejects = [r for r in resps if r.verdict == "reject"]
            chooser = rejects[-1] if rejects else (resps[-1] if resps else None)
            decided_by = chooser.respondent.id if chooser is not None else actor.id
            raw_note = chooser.note if chooser is not None else None
            rlabel = reason_label(chooser.reason_code) if (chooser is not None and chooser.reason_code) else None
            if rlabel and raw_note and rlabel.lower() not in raw_note.lower():
                dec_note = f"[{rlabel}] {raw_note}"
            else:
                dec_note = raw_note or rlabel
            decided_at = chooser.decided_at if chooser is not None else _now_iso()
            dec_surface = chooser.surface if chooser is not None else surface

        dec_pin = bool(
            accepted
            and (
                (res_rec is not None and res_rec.pin)
                or any(r.pin for r in resps if r.verdict == "accept")
            )
        )
        dec = Decision(
            finding=finding_obj,
            accepted=accepted,
            note=dec_note,
            decided_by=decided_by,
            decided_at=decided_at,
            finding_id=fid,
            surface=dec_surface,
            pin=dec_pin,
        )
        round_decisions.append(dec)
        if accepted:
            session.accepted_decisions.append(dec)
        else:
            session.rejected_decisions.append(dec)

        history_entry: dict[str, Any] = {
            "headline": meta["headline"],
            "human_concern": finding_obj.human_concern,
            "accepted": accepted,
            "note": dec_note,
            "decided_by": decided_by,
            "finding_id": fid,
            "responses": [
                {
                    "respondent_id": r.respondent.id,
                    "verdict": r.verdict,
                    "note": r.note,
                    "decided_at": r.decided_at,
                }
                for r in resps
            ],
        }
        if res_rec is not None:
            history_entry["resolution"] = {
                "respondent_id": res_rec.respondent.id,
                "verdict": res_rec.verdict,
                "note": res_rec.note,
                "decided_at": res_rec.decided_at,
            }
        history_items.append(history_entry)

    accepted_count = sum(1 for d in round_decisions if d.accepted)
    rejected_count = len(round_decisions) - accepted_count

    if gate.outcome == "ready_to_lock":
        session.add_event(
            f"Round {session.current_round}: accepted all {accepted_count} edge case(s)!",
            kind="success",
        )
        agg_confirmation = ConfirmationResult(all_accepted=True, decisions=list(session.accepted_decisions))
        return _lock_and_persist_session(
            store,
            session,
            actor,
            agg_confirmation,
            round_decisions_summary=history_items,
            surface=surface,
        )

    # gate.outcome == "ready_to_redraft"
    session.round_history.append(
        {
            "round": session.current_round,
            "method_name": session.current_spec.method_name,
            "accepted_count": accepted_count,
            "rejected_count": rejected_count,
            "items": history_items,
        }
    )
    session.pending_findings = []
    session.current_findings = []

    if session.current_round >= session.max_rounds:
        msg = f"Did not converge within {session.max_rounds} confirmation round(s)."
        session.status = STATUS_FAILED
        session.failure_status = "max_rounds_exceeded"
        session.error = msg
        session.add_event(msg, kind="error")
        store.save_session(session)
        return session

    session.status = STATUS_QUEUED
    session.add_event(
        f"Round {session.current_round}: {accepted_count} accepted, {rejected_count} rejected — queued for redraft.",
        kind="warn",
    )
    store.save_session(session)
    return session


def record_decisions(
    store: SessionStore,
    session_id: str,
    decisions_payload: list[dict[str, Any]],
    *,
    respondent: Respondent | None = None,
    surface: str = "cli",
    allow_partial: bool = False,
    log_path: Path | None = None,
) -> SessionRecord:
    session = store.load_session(session_id)
    if session is None:
        raise KeyError(f"Unknown session: {session_id}")
    if session.status not in (STATUS_AWAITING_CONFIRMATION, STATUS_CONFLICT_RESOLUTION):
        raise ValueError(f"Session is not awaiting confirmation (status={session.status})")
    if session.current_spec is None or not session.current_spec_hash:
        raise ValueError("Session has no active draft spec to bind decisions to")

    actor = resolve_respondent_profile(
        session.policy,
        respondent or default_respondent(repo_root=store.repo_root),
    )
    parsed = _normalize_decision_payloads(session, decisions_payload)
    finding_categories = {
        str(m["finding_id"]): str(m.get("category") or "")
        for m in session.pending_findings
    }

    for fid in parsed:
        if not is_finding_assigned_to(session.policy, finding_categories[fid], actor.id):
            raise ValueError(f"Finding {fid} is not assigned to respondent {actor.id!r}")

    assigned_fids = [
        str(m["finding_id"])
        for m in session.pending_findings
        if is_finding_assigned_to(session.policy, str(m.get("category") or ""), actor.id)
    ]
    if not allow_partial and set(parsed.keys()) != set(assigned_fids):
        raise ValueError(
            f"Expected {len(assigned_fids)} assigned decision(s) for {actor.id}, got {len(parsed)}"
        )

    now_iso = _now_iso()
    finding_by_id = {
        str(meta["finding_id"]): (meta, f)
        for meta, f in zip(session.pending_findings, session.current_findings)
    }
    target_log = log_path or (store.repo_root / ".witness-logs" / "confirmations.jsonl")

    for fid, (verdict, note, rcode, pin_flag) in parsed.items():
        rec = DecisionRecord(
            round=session.current_round,
            finding_id=fid,
            spec_hash=session.current_spec_hash,
            respondent=actor,
            verdict=verdict,
            note=note,
            reason_code=rcode,
            decided_at=now_iso,
            surface=surface,
            pin=pin_flag,
        )
        session.responses.append(rec)
        if verdict != "defer" and fid in finding_by_id:
            _, finding_obj = finding_by_id[fid]
            rlabel = reason_label(rcode) if rcode else None
            log_note = (
                f"[{rlabel}] {note}" if (rlabel and note and rlabel.lower() not in note.lower()) else (note or rlabel)
            )
            _log_decision(
                session.current_spec,
                Decision(
                    finding=finding_obj,
                    accepted=(verdict == "accept"),
                    note=log_note,
                    decided_by=actor.id,
                    decided_at=now_iso,
                    finding_id=fid,
                    surface=surface,
                ),
                target_log,
            )

    finding_ids = [str(m["finding_id"]) for m in session.pending_findings]
    gate = evaluate_decision_gate(
        session.current_round,
        session.current_spec_hash,
        finding_ids,
        session.responses,
        session.policy,
        finding_categories=finding_categories,
    )

    if gate.outcome == "conflict":
        session.status = STATUS_CONFLICT_RESOLUTION
        session.stage_message = (
            f"Round {session.current_round}: respondent disagreement on {len(gate.conflict_finding_ids)} finding(s)."
        )
        session.add_event(session.stage_message, kind="warn")
        store.save_session(session)
        return session

    if gate.outcome == "pending":
        session.status = STATUS_AWAITING_CONFIRMATION
        deferred_n = len(gate.deferred_finding_ids)
        remaining_n = len(gate.pending_finding_ids)
        msg = (
            f"Round {session.current_round}: saved progress "
            f"({len(finding_ids) - remaining_n}/{len(finding_ids)} finalized"
            + (f", {deferred_n} deferred" if deferred_n else "")
            + ")."
        )
        session.add_event(msg)
        store.save_session(session)
        return session

    return _finalize_round(store, session, gate, actor, surface=surface)


def resolve_conflicts(
    store: SessionStore,
    session_id: str,
    resolutions: list[dict[str, Any]],
    *,
    arbiter: Respondent | None = None,
    surface: str = "cli",
    log_path: Path | None = None,
) -> SessionRecord:
    """Resolve one or more respondent disagreements as the configured arbiter/owner."""
    session = store.load_session(session_id)
    if session is None:
        raise KeyError(f"Unknown session: {session_id}")
    if session.status != STATUS_CONFLICT_RESOLUTION:
        raise ValueError(f"Session is not in conflict resolution (status={session.status})")
    if session.current_spec is None or not session.current_spec_hash:
        raise ValueError("Session has no active draft spec")

    actor = resolve_respondent_profile(
        session.policy,
        arbiter or default_respondent(repo_root=store.repo_root),
    )
    if not can_resolve_conflict(session.policy, actor.id):
        raise PermissionError(
            f"Actor {actor.id!r} is not authorized to resolve conflicts (arbiter={session.policy.arbiter!r})"
        )

    parsed = _normalize_decision_payloads(session, resolutions)
    if not parsed:
        raise ValueError("Provide at least one conflict resolution decision")
    for fid, (verdict, _, _rc, _pin) in parsed.items():
        if verdict not in ("accept", "reject"):
            raise ValueError(f"Conflict resolution for {fid} must be 'accept' or 'reject', got {verdict!r}")

    now_iso = _now_iso()
    finding_by_id = {
        str(meta["finding_id"]): (meta, f)
        for meta, f in zip(session.pending_findings, session.current_findings)
    }
    target_log = log_path or (store.repo_root / ".witness-logs" / "confirmations.jsonl")

    for fid, (verdict, note, rcode, pin_flag) in parsed.items():
        rec = DecisionRecord(
            round=session.current_round,
            finding_id=fid,
            spec_hash=session.current_spec_hash,
            respondent=actor,
            verdict=verdict,
            note=note,
            reason_code=rcode,
            decided_at=now_iso,
            surface=surface,
            is_resolution=True,
            pin=pin_flag,
        )
        session.responses.append(rec)
        if fid in finding_by_id:
            _, finding_obj = finding_by_id[fid]
            _log_decision(
                session.current_spec,
                Decision(
                    finding=finding_obj,
                    accepted=(verdict == "accept"),
                    note=note,
                    decided_by=actor.id,
                    decided_at=now_iso,
                    finding_id=fid,
                    surface=surface,
                ),
                target_log,
            )

    finding_categories = {
        str(m["finding_id"]): str(m.get("category") or "")
        for m in session.pending_findings
    }
    finding_ids = [str(m["finding_id"]) for m in session.pending_findings]
    gate = evaluate_decision_gate(
        session.current_round,
        session.current_spec_hash,
        finding_ids,
        session.responses,
        session.policy,
        finding_categories=finding_categories,
    )

    session.add_event(
        f"Conflict resolution recorded by {actor.id} on {len(parsed)} finding(s).",
        kind="info",
    )

    if gate.outcome == "conflict":
        session.status = STATUS_CONFLICT_RESOLUTION
        session.stage_message = (
            f"Round {session.current_round}: {len(gate.conflict_finding_ids)} conflict(s) still remaining."
        )
        store.save_session(session)
        return session

    if gate.outcome == "pending":
        session.status = STATUS_AWAITING_CONFIRMATION
        session.stage_message = (
            f"Round {session.current_round}: conflicts resolved; {len(gate.pending_finding_ids)} finding(s) still awaiting votes."
        )
        store.save_session(session)
        return session

    return _finalize_round(store, session, gate, actor, surface=surface)


def ratify_session(
    store: SessionStore,
    session_id: str,
    *,
    approve: bool,
    note: str | None = None,
    respondent: Respondent | None = None,
    surface: str = "cli",
) -> SessionRecord:
    session = store.load_session(session_id)
    if session is None:
        raise KeyError(f"Unknown session: {session_id}")
    if session.status != STATUS_AWAITING_RATIFICATION:
        raise ValueError(f"Session is not awaiting ratification (status={session.status})")
    if session.current_spec is None:
        raise ValueError("Session has no active spec to ratify")

    actor = respondent or default_respondent(repo_root=store.repo_root)
    clean_note = (note or "").strip() or None

    if approve:
        session.add_event(f"Contract explicitly ratified by {actor.id} via {surface}.", kind="success")
        agg_confirmation = ConfirmationResult(all_accepted=True, decisions=list(session.accepted_decisions))
        return _lock_and_persist_session(store, session, actor, agg_confirmation, surface=surface)

    if clean_note:
        synthetic = Finding(
            category="C",
            inputs={},
            output=None,
            spec_justification="User requested revision during explicit zero-finding ratification.",
            human_concern=clean_note,
            gate_passed=True,
        )
        session.rejected_decisions.append(
            Decision(
                finding=synthetic,
                accepted=False,
                note=clean_note,
                decided_by=actor.id,
                decided_at=_now_iso(),
                surface=surface,
            )
        )
        if session.current_round >= session.max_rounds:
            session.status = STATUS_FAILED
            session.failure_status = "max_rounds_exceeded"
            session.error = f"Did not converge within {session.max_rounds} round(s) after ratification feedback."
            session.add_event(session.error, kind="error")
        else:
            session.status = STATUS_QUEUED
            session.add_event(f"Redraft requested by {actor.id}: {clean_note}", kind="warn")
        store.save_session(session)
        return session

    session.status = STATUS_CANCELLED
    session.add_event(f"Ratification declined without redraft note by {actor.id}; session cancelled.", kind="warn")
    store.save_session(session)
    return session


def cancel_session(store: SessionStore, session_id: str) -> SessionRecord:
    session = store.load_session(session_id)
    if session is None:
        raise KeyError(f"Unknown session: {session_id}")
    if session.status == STATUS_COMPLETED:
        return session
    session.status = STATUS_CANCELLED
    session.active_wave_id = None
    session.wave_prev_status = None
    session.pending_ambiguities = []
    session.pending_findings = []
    session.current_findings = []
    session.add_event("Session cancelled by user.")
    store.save_session(session)
    return session


def retry_session(store: SessionStore, session_id: str) -> SessionRecord:
    session = store.load_session(session_id)
    if session is None:
        raise KeyError(f"Unknown session: {session_id}")
    if session.status != STATUS_FAILED:
        raise ValueError(f"Only failed sessions can be retried (status={session.status})")

    session.error = None
    session.active_wave_id = None
    session.wave_prev_status = None
    if session.lock_path:
        session.status = STATUS_LOCKED
        session.failure_status = None
        session.prove_attempt = 0
        session.last_prove_attempt_text = None
        session.last_prove_error = None
        session.add_event("Re-queued locked spec for Stage [6] proof synthesis.")
    else:
        if session.failure_status == "max_rounds_exceeded":
            session.max_rounds += 1
        elif session.failure_status in ("syntax_failed", "constraint_failed"):
            session.current_round = max(0, session.current_round - 1)
        session.failure_status = None
        session.draft_attempt = 0
        session.last_draft_attempt_text = None
        session.last_draft_error = None
        session.status = STATUS_QUEUED
        session.add_event("Re-queued session for another draft & critique pass.")
    store.save_session(session)
    return session


def advance_session_step(
    store: SessionStore,
    session_id: str,
    *,
    ontology_fn: Callable[..., tuple[OntologyModel, SyntaxCheckResult]] | None = None,
    round_fn: Callable[..., DraftCritiqueStepResult] | None = None,
    implement_fn: Callable[..., ImplementResult] | None = None,
    testgen_fn: Callable[..., Any] | None = None,
    build_fn: Callable[..., BuildResult] | None = None,
    dafny_bin: Path | str | None = None,
) -> SessionRecord:
    """Execute exactly ONE compute step (Stage 1a / Stage 1+2 / Stage 6) on a
    session that is currently `queued` or `locked`, checkpointing atomically."""
    repo_env = store.repo_root / ".env"
    if repo_env.exists():
        load_env(repo_env)
    elif ontology_fn is None and round_fn is None and implement_fn is None:
        load_env()
    session = store.load_session(session_id)
    if session is None:
        raise KeyError(f"Unknown session: {session_id}")

    if session.status == STATUS_QUEUED:
        return _step_queued_session(
            store,
            session,
            ontology_fn=ontology_fn,
            round_fn=round_fn,
            dafny_bin=dafny_bin,
        )

    if session.status == STATUS_READY_FOR_CRITIQUE:
        return _step_ready_for_critique_session(
            store,
            session,
            dafny_bin=dafny_bin,
        )

    if session.status == STATUS_LOCKED:
        return _step_locked_session(
            store,
            session,
            implement_fn=implement_fn,
            testgen_fn=testgen_fn,
            build_fn=build_fn,
            dafny_bin=dafny_bin,
        )

    return session


def finalize_critique_findings(
    store: SessionStore,
    session: SessionRecord,
    spec: DraftSpec,
    gate_passed_findings: list[Finding],
) -> SessionRecord:
    """Filter gate-passed findings and transition session to confirmation or ratification."""
    substantive, _ = filter_substantive_new_findings(gate_passed_findings, session.accepted_decisions)
    if not substantive:
        if session.policy.require_ratification_on_zero_findings:
            session.current_findings = []
            session.pending_findings = []
            session.status = STATUS_AWAITING_RATIFICATION
            session.add_event(
                "Zero adversarial edge cases raised for this contract — awaiting explicit human ratification before locking.",
                kind="warn",
            )
            store.save_session(session)
            return session

        actor = default_respondent(repo_root=store.repo_root)
        agg = ConfirmationResult(all_accepted=True, decisions=list(session.accepted_decisions))
        return _lock_and_persist_session(store, session, actor, agg, surface="auto")

    findings = list(substantive)
    serialized: list[dict[str, Any]] = []
    for i, f in enumerate(findings):
        fid = compute_finding_id(session.current_round, f)
        serialized.append(serialize_finding(i, spec, f, round_number=session.current_round, finding_id=fid))

    session.current_findings = findings
    session.pending_findings = serialized
    session.status = STATUS_AWAITING_CONFIRMATION
    session.add_event(
        f"Round {session.current_round}: {len(serialized)} concrete edge case(s) ready for review.",
        kind="warn",
    )
    store.save_session(session)
    return session


def finalize_verified_implementation(
    store: SessionStore,
    session: SessionRecord,
    spec: DraftSpec,
    dfy_text: str,
    *,
    attempts: int,
    testgen_fn: Callable[..., Any] | None = None,
    build_fn: Callable[..., BuildResult] | None = None,
) -> SessionRecord:
    """Write verified `.dfy`, export optional tests/artifacts, and complete session."""
    run_testgen = testgen_fn or generate_boundary_tests
    run_build = build_fn or build_verified

    snake = to_snake_case(spec.method_name)
    src_dir = store.repo_root / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    dfy_path = src_dir / f"{snake}.dfy"
    dfy_path.write_text(dfy_text, encoding="utf-8")
    session.add_event(
        f"Implementation verified in {attempts} attempt(s) -> {rel_display(dfy_path, store.repo_root)}",
        kind="success",
    )

    test_path: Path | None = None
    if session.export_tests:
        session.add_event("Generating Dafny boundary tests...")
        tg_out = dfy_path.with_name(f"{dfy_path.stem}_tests.dfy")
        tg = run_testgen(dfy_path, method_name=spec.method_name, out_path=tg_out)
        if getattr(tg, "success", False):
            test_path = tg.out_path
            session.add_event(
                f"Exported boundary tests -> {rel_display(test_path, store.repo_root)}",
                kind="success",
            )

    exports_payload: list[dict[str, Any]] = []
    for target in session.build_targets:
        session.add_event(f"Compiling verified {target.upper()} library artifact...")
        b_res = run_build(
            dfy_path,
            target=target,
            out_dir=store.repo_root / "dist" / "verified",
            method_name=spec.method_name,
        )
        if b_res.success:
            exports_payload.append(
                {
                    "target": target,
                    "wrapper_path": rel_display(b_res.wrapper_path, store.repo_root),
                    "types_path": rel_display(b_res.types_path, store.repo_root),
                    "artifact_dir": rel_display(b_res.artifact_dir, store.repo_root),
                    "import_snippet": format_import_snippet(b_res, store.repo_root),
                }
            )
            session.add_event(
                f"Exported verified {target.upper()} artifact -> {rel_display(b_res.wrapper_path or b_res.artifact_dir, store.repo_root)}",
                kind="success",
            )
        else:
            session.add_event(f"Warning: {target} build failed: {b_res.error}", kind="warn")

    session.status = STATUS_COMPLETED
    session.failure_status = None
    session.prove_attempt = 0
    session.last_prove_attempt_text = None
    session.last_prove_error = None
    session.result = {
        "method_name": spec.method_name,
        "attempts": attempts,
        "rounds": max(session.current_round, len(session.round_history)),
        "accepted_count": len(session.accepted_decisions),
        "lock_path": session.lock_path,
        "lock_hash": session.lock_hash,
        "dfy_path": rel_display(dfy_path, store.repo_root),
        "test_path": rel_display(test_path, store.repo_root),
        "exports": exports_payload,
    }
    session.add_event("All stages verified and exported!", kind="success")
    store.save_session(session)
    return session


def _step_ready_for_critique_session(
    store: SessionStore,
    session: SessionRecord,
    *,
    dafny_bin: Path | str | None,
    finding_verifier: Callable[[DraftSpec, Finding], Finding] | None = None,
    symbolic_attack_executor: Callable[[DraftSpec, SymbolicAttack], AttackExecutionResult] | None = None,
) -> SessionRecord:
    """Execute Stage [2] critique on a `ready_for_critique` session locally."""
    if session.current_spec is None:
        session.status = STATUS_QUEUED
        store.save_session(session)
        return session

    spec = session.current_spec
    session.status = STATUS_CRITIQUING
    session.add_event(
        f"Running Stage [2] adversarial critique on {spec.method_name}..."
    )
    store.save_session(session)

    prior_summary = (
        format_prior_decisions_for_critic(session.accepted_decisions, session.rejected_decisions)
        if (session.accepted_decisions or session.rejected_decisions)
        else None
    )
    gate_passed: list[Finding] = []
    if session.critique_mode in ("symbolic", "hybrid") and session.backend == "dafny":
        sym_findings, _ = symbolic_critique_and_verify(
            spec,
            session.requirement,
            provider=session.provider,
            prior_decisions_summary=prior_summary,
            dafny_bin=dafny_bin,
            attack_executor=symbolic_attack_executor,
        )
        gate_passed.extend(sym_findings)

    if session.critique_mode in ("concrete", "hybrid") or session.backend != "dafny":
        raw_findings = critique_spec(
            spec,
            session.requirement,
            backend=session.backend,
            provider=session.provider,
            prior_decisions_summary=prior_summary,
        )
        verifier = finding_verifier or (
            lambda s, f: verify_finding(s, f, dafny_bin=dafny_bin, backend=session.backend)
        )
        gate_passed.extend(f for f in (verifier(spec, r) for r in raw_findings) if f.gate_passed)

    if _is_cancelled(store, session.id):
        return store.load_session(session.id) or session

    return finalize_critique_findings(store, session, spec, gate_passed)


def _is_cancelled(store: SessionStore, session_id: str) -> bool:
    latest = store.load_session(session_id)
    return latest is not None and latest.status == STATUS_CANCELLED


def _step_queued_session(
    store: SessionStore,
    session: SessionRecord,
    *,
    ontology_fn: Callable[..., tuple[OntologyModel, SyntaxCheckResult]] | None,
    round_fn: Callable[..., DraftCritiqueStepResult] | None,
    dafny_bin: Path | str | None,
) -> SessionRecord:
    run_ontology = ontology_fn or extract_and_check_ontology
    run_round = round_fn or run_draft_and_critique_round

    if session.two_step and session.locked_ontology is None:
        session.status = STATUS_DRAFTING
        session.add_event("Extracting domain ontology and upfront ambiguity questions (Step 1a)...")
        store.save_session(session)

        ont_kwargs: dict[str, Any] = {
            "max_attempts": DEFAULT_MAX_DRAFT_ATTEMPTS,
            "provider": session.provider,
        }
        if dafny_bin is not None:
            ont_kwargs["dafny_bin"] = dafny_bin
        ontology, ont_result = run_ontology(session.requirement, **ont_kwargs)

        if _is_cancelled(store, session.id):
            return store.load_session(session.id) or session

        if not ont_result.passed:
            session.status = STATUS_FAILED
            session.failure_status = "syntax_failed"
            session.current_spec = ontology.to_draft_skeleton()
            session.contract_summary = serialize_spec_summary(session.current_spec)
            session.error = "\n".join(ont_result.unexpected_errors) or "Ontology extraction failed syntax gate."
            session.add_event(f"Ontology check failed: {session.error}", kind="error")
            store.save_session(session)
            return session

        session.locked_ontology = ontology
        session.current_spec = ontology.to_draft_skeleton()
        session.contract_summary = serialize_spec_summary(session.current_spec)
        if ontology.ambiguity_questions:
            items = [
                {
                    "question_id": q.question_id,
                    "question": q.question,
                    "options": list(q.options),
                    "default_assumption": q.default_assumption,
                }
                for q in ontology.ambiguity_questions
            ]
            session.pending_ambiguities = items
            session.status = STATUS_AWAITING_AMBIGUITIES
            session.add_event(f"Please clarify {len(items)} upfront requirement question(s).", kind="warn")
            store.save_session(session)
            return session

    next_round = session.current_round + 1
    if next_round > session.max_rounds:
        msg = f"Did not converge within {session.max_rounds} confirmation round(s)."
        session.status = STATUS_FAILED
        session.failure_status = "max_rounds_exceeded"
        session.error = msg
        session.add_event(msg, kind="error")
        store.save_session(session)
        return session

    session.current_round = next_round
    session.status = STATUS_DRAFTING
    if next_round == 1:
        session.add_event(f"[Round {next_round}/{session.max_rounds}] Drafting formal contract and running soundness gates...")
    else:
        session.add_event(f"[Round {next_round}/{session.max_rounds}] Redrafting contract against feedback and checking regressions...")
    store.save_session(session)

    def _on_spec_ready(r_num: int, spec: DraftSpec, _syntax: SyntaxCheckResult) -> None:
        if _is_cancelled(store, session.id):
            return
        session.current_spec = spec
        session.current_spec_hash = compute_spec_hash(spec, backend=session.backend)
        session.contract_summary = serialize_spec_summary(spec)
        session.status = STATUS_CRITIQUING
        session.add_event(
            f"Contract ready: {spec.method_name} ({len(spec.requires)} precondition(s), {len(spec.ensures)} guarantee(s)). Running adversarial critique...",
            kind="success",
        )
        store.save_session(session)

    round_kwargs: dict[str, Any] = {
        "round_number": next_round,
        "prior_spec": session.current_spec if (session.accepted_decisions or session.rejected_decisions) else None,
        "accepted": session.accepted_decisions,
        "rejected": session.rejected_decisions,
        "locked_ontology": session.locked_ontology,
        "clarifications": session.clarifications,
        "backend": session.backend,
        "critique_mode": session.critique_mode,
        "provider": session.provider,
        "on_spec_ready": _on_spec_ready,
    }
    if dafny_bin is not None:
        round_kwargs["dafny_bin"] = dafny_bin

    step = run_round(session.requirement, **round_kwargs)

    if _is_cancelled(store, session.id):
        return store.load_session(session.id) or session

    session.current_spec = step.spec
    session.current_spec_hash = compute_spec_hash(step.spec, backend=session.backend)
    session.contract_summary = serialize_spec_summary(step.spec)

    if step.status in ("syntax_failed", "constraint_failed"):
        session.status = STATUS_FAILED
        session.failure_status = step.status
        session.error = "\n".join(step.last_errors) or f"Step failed with status={step.status}"
        session.add_event(f"Stopped before lock ({step.status}): {session.error}", kind="error")
        store.save_session(session)
        return session

    if step.status == "zero_findings":
        if session.policy.require_ratification_on_zero_findings:
            session.current_findings = []
            session.pending_findings = []
            session.status = STATUS_AWAITING_RATIFICATION
            session.add_event(
                "Zero adversarial edge cases raised for this contract — awaiting explicit human ratification before locking.",
                kind="warn",
            )
            store.save_session(session)
            return session

        actor = default_respondent(repo_root=store.repo_root)
        agg = ConfirmationResult(all_accepted=True, decisions=list(session.accepted_decisions))
        return _lock_and_persist_session(store, session, actor, agg, surface="auto")

    findings = list(step.substantive_findings)
    serialized: list[dict[str, Any]] = []
    for i, f in enumerate(findings):
        fid = compute_finding_id(next_round, f)
        serialized.append(serialize_finding(i, step.spec, f, round_number=next_round, finding_id=fid))

    session.current_findings = findings
    session.pending_findings = serialized
    session.status = STATUS_AWAITING_CONFIRMATION
    session.add_event(f"Round {next_round}: {len(serialized)} concrete edge case(s) ready for review.", kind="warn")
    store.save_session(session)
    return session


def _step_locked_session(
    store: SessionStore,
    session: SessionRecord,
    *,
    implement_fn: Callable[..., ImplementResult] | None,
    testgen_fn: Callable[..., Any] | None,
    build_fn: Callable[..., BuildResult] | None,
    dafny_bin: Path | str | None,
) -> SessionRecord:
    if session.current_spec is None:
        session.status = STATUS_FAILED
        session.failure_status = "missing_spec"
        session.error = "Cannot prove session without a locked DraftSpec."
        store.save_session(session)
        return session

    run_implement = implement_fn or implement_and_verify
    run_testgen = testgen_fn or generate_boundary_tests
    run_build = build_fn or build_verified
    spec = session.current_spec

    session.status = STATUS_PROVING
    session.add_event("Synthesizing and mathematically proving implementation in Dafny...")
    store.save_session(session)

    impl_kwargs: dict[str, Any] = {"provider": session.provider}
    if dafny_bin is not None:
        impl_kwargs["dafny_bin"] = dafny_bin
    impl_res = run_implement(spec, **impl_kwargs)

    if _is_cancelled(store, session.id):
        return store.load_session(session.id) or session

    if not impl_res.success:
        err = impl_res.last_error or f"Could not prove implementation after {impl_res.attempts} attempt(s)."
        session.status = STATUS_FAILED
        session.failure_status = "proof_failed"
        session.error = err
        session.add_event(f"Proof synthesis failed: {err}", kind="error")
        store.save_session(session)
        return session

    return finalize_verified_implementation(
        store,
        session,
        spec,
        impl_res.dfy_text,
        attempts=impl_res.attempts,
        testgen_fn=run_testgen,
        build_fn=run_build,
    )


def dafny_available() -> bool:
    dafny_bin = Path(os.environ.get("WITNESS_DAFNY_PATH") or DEFAULT_DAFNY_PATH)
    return dafny_bin.exists()
