"""Batch orchestration, loaders (`batch.toml` / `triage.json`), and
human-gate-first priority scheduler for Witness async interviews.
"""

from __future__ import annotations

import json
import tomllib
import uuid
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from pathlib import Path
from typing import Any, Callable

from witness.session import (
    COMPUTE_ACTIVE_STATUSES,
    HUMAN_GATE_STATUSES,
    STATUS_BATCH_WAITING,
    STATUS_CANCELLED,
    STATUS_COMPLETED,
    STATUS_CONFLICT_RESOLUTION,
    STATUS_FAILED,
    STATUS_LOCKED,
    STATUS_PROVING,
    STATUS_QUEUED,
    STATUS_READY_FOR_CRITIQUE,
    BatchRecord,
    GatePolicy,
    SessionRecord,
    SessionStore,
    advance_session_step,
    create_session,
    parse_respondent_spec,
)


def load_batch_toml(path: Path) -> tuple[str, dict[str, Any], list[dict[str, Any]]]:
    """Parse a `batch.toml` file into `(name, defaults, items)`."""
    raw = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    meta = dict(raw.get("batch") or {})
    name = str(meta.get("name") or Path(path).stem).strip() or "batch"

    defaults: dict[str, Any] = {}
    for key in (
        "critique_mode",
        "max_rounds",
        "two_step",
        "export_tests",
        "build_targets",
        "auto_prove",
        "provider",
        "backend",
        "quorum",
        "arbiter",
        "require_ratification_on_zero_findings",
    ):
        if key in meta:
            defaults[key] = meta[key]
    if "lock_only" in meta and "auto_prove" not in defaults:
        defaults["auto_prove"] = not bool(meta["lock_only"])
    if isinstance(meta.get("routing"), dict):
        defaults["category_routing"] = dict(meta["routing"])
    if isinstance(meta.get("category_routing"), dict):
        defaults["category_routing"] = dict(meta["category_routing"])
    if isinstance(raw.get("respondents"), list) and raw.get("respondents"):
        defaults["respondents"] = list(raw["respondents"])
    elif isinstance(meta.get("respondents"), list) and meta.get("respondents"):
        defaults["respondents"] = list(meta["respondents"])

    raw_items = raw.get("items")
    if not isinstance(raw_items, list) or not raw_items:
        raise ValueError(f"Batch TOML {path} must define at least one [[items]] entry.")

    items: list[dict[str, Any]] = []
    for idx, entry in enumerate(raw_items, 1):
        if not isinstance(entry, dict):
            raise ValueError(f"Item #{idx} in {path} must be a TOML table.")
        req = str(entry.get("requirement") or "").strip()
        if not req:
            raise ValueError(f"Item #{idx} in {path} is missing a non-empty `requirement`.")
        item_dict = dict(entry)
        item_dict["requirement"] = req
        if "label" not in item_dict and "id" in item_dict:
            item_dict["label"] = str(item_dict["id"])
        items.append(item_dict)

    return name, defaults, items


def load_triage_items(path: Path) -> tuple[str, list[dict[str, Any]]]:
    """Load Stage [0] `verifiable_core[]` items from a `triage.json` artifact."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    core = data.get("verifiable_core")
    if not isinstance(core, list) or not core:
        raise ValueError(f"No verifiable_core items found in {path}.")

    items: list[dict[str, Any]] = []
    for idx, comp in enumerate(core, 1):
        req = str(comp.get("requirement") or "").strip()
        if not req:
            raise ValueError(f"verifiable_core[{idx - 1}] in {path} has an empty requirement.")
        items.append(
            {
                "label": str(comp.get("name") or f"core_{idx}").strip(),
                "requirement": req,
            }
        )
    suggested_name = Path(path).stem.replace(".triage", "") or "triage-batch"
    return suggested_name, items


def _normalize_item(item: dict[str, Any] | str, defaults: dict[str, Any]) -> dict[str, Any]:
    if isinstance(item, str):
        merged = dict(defaults)
        merged["requirement"] = item.strip()
        return merged
    merged = dict(defaults)
    merged.update(item)
    merged["requirement"] = str(merged.get("requirement") or "").strip()
    if not merged.get("label") and merged.get("id"):
        merged["label"] = str(merged["id"])
    return merged


def _build_policy(opts: dict[str, Any]) -> GatePolicy:
    raw_respondents = opts.get("respondents") or []
    respondents = [parse_respondent_spec(r) for r in raw_respondents]

    raw_routing = opts.get("category_routing") or opts.get("routing") or {}
    category_routing: dict[str, list[str]] = {}
    if isinstance(raw_routing, dict):
        for cat, targets in raw_routing.items():
            key = str(cat or "").strip().upper()
            if not key:
                continue
            if isinstance(targets, str):
                vals = [t.strip() for t in targets.split(",") if t.strip()]
            elif isinstance(targets, (list, tuple)):
                vals = [str(t).strip() for t in targets if str(t).strip()]
            else:
                vals = []
            if vals:
                category_routing[key] = vals

    raw_arbiter = opts.get("arbiter")
    arbiter = str(raw_arbiter).strip() or None if raw_arbiter is not None else None

    return GatePolicy(
        quorum=int(opts.get("quorum") or 1),
        require_ratification_on_zero_findings=bool(
            opts.get("require_ratification_on_zero_findings", True)
        ),
        allowed_respondents=list(opts.get("allowed_respondents") or []),
        respondents=respondents,
        category_routing=category_routing,
        arbiter=arbiter,
    )


def create_batch(
    store: SessionStore,
    name: str,
    items: list[dict[str, Any] | str],
    *,
    defaults: dict[str, Any] | None = None,
    source: str = "cli",
    triage_path: str | None = None,
    batch_id: str | None = None,
) -> tuple[BatchRecord, list[SessionRecord]]:
    """Create a durable BatchRecord and enqueue one SessionRecord per item."""
    clean_name = str(name or "").strip() or f"batch-{uuid.uuid4().hex[:6]}"
    if not items:
        raise ValueError("Cannot create an empty batch — supply at least one requirement.")

    norm_defaults = dict(defaults or {})
    bid = batch_id or f"b_{uuid.uuid4().hex[:10]}"
    sessions: list[SessionRecord] = []

    for raw in items:
        opts = _normalize_item(raw, norm_defaults)
        auto_prove = bool(opts.get("auto_prove", not bool(opts.get("lock_only", False))))
        sess = create_session(
            store,
            opts["requirement"],
            batch_id=bid,
            label=opts.get("label"),
            depends_on=list(opts.get("depends_on") or []),
            critique_mode=str(opts.get("critique_mode") or "hybrid"),
            max_rounds=int(opts.get("max_rounds") or 3),
            two_step=bool(opts.get("two_step", False)),
            export_tests=bool(opts.get("export_tests", True)),
            build_targets=(
                list(opts["build_targets"])
                if opts.get("build_targets") is not None
                else ["py"]
            ),
            auto_prove=auto_prove,
            provider=opts.get("provider"),
            backend=str(opts.get("backend") or "dafny"),
            policy=_build_policy(opts),
        )
        sessions.append(sess)

    batch = BatchRecord(
        id=bid,
        name=clean_name,
        source=source,
        triage_path=triage_path,
        defaults=norm_defaults,
        session_ids=[s.id for s in sessions],
    )
    store.save_batch(batch)
    return batch, sessions


def add_items_to_batch(
    store: SessionStore,
    batch_id_or_name: str,
    items: list[dict[str, Any] | str],
) -> tuple[BatchRecord, list[SessionRecord]]:
    batch = store.load_batch(batch_id_or_name)
    if batch is None:
        raise KeyError(f"Unknown batch: {batch_id_or_name}")
    if not items:
        raise ValueError("Must provide at least one item to add.")

    added: list[SessionRecord] = []
    for raw in items:
        opts = _normalize_item(raw, batch.defaults)
        auto_prove = bool(opts.get("auto_prove", not bool(opts.get("lock_only", False))))
        sess = create_session(
            store,
            opts["requirement"],
            batch_id=batch.id,
            label=opts.get("label"),
            depends_on=list(opts.get("depends_on") or []),
            critique_mode=str(opts.get("critique_mode") or "hybrid"),
            max_rounds=int(opts.get("max_rounds") or 3),
            two_step=bool(opts.get("two_step", False)),
            export_tests=bool(opts.get("export_tests", True)),
            build_targets=(
                list(opts["build_targets"])
                if opts.get("build_targets") is not None
                else ["py"]
            ),
            auto_prove=auto_prove,
            provider=opts.get("provider"),
            backend=str(opts.get("backend") or "dafny"),
            policy=_build_policy(opts),
        )
        batch.session_ids.append(sess.id)
        added.append(sess)

    store.save_batch(batch)
    return batch, added


def summarize_sessions(sessions: list[SessionRecord]) -> dict[str, int]:
    counts = {
        "total": len(sessions),
        "queued": 0,
        "ready_for_critique": 0,
        "batch_waiting": 0,
        "computing": 0,
        "awaiting_human": 0,
        "conflicts": 0,
        "locked": 0,
        "proving": 0,
        "completed": 0,
        "failed": 0,
        "cancelled": 0,
    }
    for s in sessions:
        if s.status == STATUS_QUEUED:
            counts["queued"] += 1
        elif s.status == STATUS_READY_FOR_CRITIQUE:
            counts["ready_for_critique"] += 1
        elif s.status == STATUS_BATCH_WAITING:
            counts["batch_waiting"] += 1
        elif s.status in HUMAN_GATE_STATUSES:
            counts["awaiting_human"] += 1
            if s.status == STATUS_CONFLICT_RESOLUTION:
                counts["conflicts"] += 1
        elif s.status == STATUS_LOCKED:
            counts["locked"] += 1
        elif s.status == STATUS_PROVING:
            counts["proving"] += 1
            counts["computing"] += 1
        elif s.status in COMPUTE_ACTIVE_STATUSES:
            counts["computing"] += 1
        elif s.status == STATUS_COMPLETED:
            counts["completed"] += 1
        elif s.status == STATUS_FAILED:
            counts["failed"] += 1
        elif s.status == STATUS_CANCELLED:
            counts["cancelled"] += 1
    return counts


def summarize_batch(store: SessionStore, batch: BatchRecord) -> dict[str, Any]:
    sessions: list[SessionRecord] = []
    for sid in batch.session_ids:
        rec = store.load_session(sid)
        if rec is not None:
            sessions.append(rec)
    return {
        **batch.to_dict(),
        "counts": summarize_sessions(sessions),
        "items": [s.summary() for s in sessions],
    }


def pick_next_work_items(
    store: SessionStore,
    *,
    batch_id: str | None = None,
    prove_only: bool = False,
    exclude_ids: set[str] | None = None,
) -> list[SessionRecord]:
    """Return runnable sessions ordered with human-gate compute first.

    When `prove_only=False`:
      1. `queued` sessions sorted by `(current_round, created_at)` — bring every
         function to a human decision gate before burning GPU/tokens on Stage [6].
      2. `locked` sessions with `auto_prove=True` sorted by `created_at`.

    When `prove_only=True`:
      Returns all `locked` sessions (even if `auto_prove=False`), so users who
      locked specs with `--lock-only` can prove them in one pass later.
    """
    excluded = exclude_ids or set()
    sessions = [s for s in store.list_sessions(batch_id=batch_id) if s.id not in excluded]

    if prove_only:
        locked = [s for s in sessions if s.status == STATUS_LOCKED]
        locked.sort(key=lambda s: s.created_at)
        return locked

    ready_crit = [s for s in sessions if s.status == STATUS_READY_FOR_CRITIQUE]
    ready_crit.sort(key=lambda s: (s.current_round, s.created_at))

    queued = [s for s in sessions if s.status == STATUS_QUEUED]
    queued.sort(key=lambda s: (s.current_round, s.created_at))

    locked_auto = [s for s in sessions if s.status == STATUS_LOCKED and s.auto_prove]
    locked_auto.sort(key=lambda s: s.created_at)

    return ready_crit + queued + locked_auto


def _mark_step_exception(store: SessionStore, session_id: str, exc: Exception) -> SessionRecord | None:
    rec = store.load_session(session_id)
    if rec is None:
        return None
    rec.status = STATUS_FAILED
    rec.failure_status = "worker_error"
    rec.error = str(exc)
    rec.add_event(f"Worker error: {exc}", kind="error")
    store.save_session(rec)
    return rec


def run_batch_worker(
    store: SessionStore,
    *,
    batch_id: str | None = None,
    concurrency: int = 1,
    prove_only: bool = False,
    max_steps: int | None = None,
    on_step_start: Callable[[SessionRecord], None] | None = None,
    on_step_done: Callable[[SessionRecord], None] | None = None,
    **step_kwargs: Any,
) -> dict[str, Any]:
    """Drain all runnable work until every session is awaiting a human gate or
    in a terminal/deferred state. Isolates per-session exceptions."""
    store.recover_interrupted_sessions()
    steps = 0
    interrupted = False

    def _run_one(sid: str) -> SessionRecord:
        try:
            return advance_session_step(store, sid, **step_kwargs)
        except Exception as exc:
            marked = _mark_step_exception(store, sid, exc)
            if marked is not None:
                return marked
            raise

    try:
        if concurrency <= 1:
            while max_steps is None or steps < max_steps:
                candidates = pick_next_work_items(store, batch_id=batch_id, prove_only=prove_only)
                if not candidates:
                    break
                target = candidates[0]
                if on_step_start is not None:
                    on_step_start(target)
                done_rec = _run_one(target.id)
                steps += 1
                if on_step_done is not None:
                    on_step_done(done_rec)
        else:
            in_flight: dict[Future[SessionRecord], str] = {}
            with ThreadPoolExecutor(max_workers=max(1, int(concurrency))) as pool:
                while True:
                    active_ids = set(in_flight.values())
                    remaining_budget = None if max_steps is None else max(0, max_steps - steps - len(in_flight))
                    if remaining_budget is None or remaining_budget > 0:
                        candidates = pick_next_work_items(
                            store,
                            batch_id=batch_id,
                            prove_only=prove_only,
                            exclude_ids=active_ids,
                        )
                        slots = max(1, int(concurrency)) - len(in_flight)
                        if remaining_budget is not None:
                            slots = min(slots, remaining_budget)
                        for cand in candidates[:slots]:
                            if on_step_start is not None:
                                on_step_start(cand)
                            fut = pool.submit(_run_one, cand.id)
                            in_flight[fut] = cand.id

                    if not in_flight:
                        break

                    done_futs, _ = wait(in_flight.keys(), return_when=FIRST_COMPLETED)
                    for fut in done_futs:
                        sid = in_flight.pop(fut)
                        try:
                            done_rec = fut.result()
                        except Exception as exc:
                            done_rec = _mark_step_exception(store, sid, exc)  # type: ignore[assignment]
                        steps += 1
                        if on_step_done is not None and done_rec is not None:
                            on_step_done(done_rec)
    except KeyboardInterrupt:
        interrupted = True
        store.recover_interrupted_sessions()

    all_sessions = store.list_sessions(batch_id=batch_id)
    counts = summarize_sessions(all_sessions)
    return {
        "steps_executed": steps,
        "interrupted": interrupted,
        "counts": counts,
    }
