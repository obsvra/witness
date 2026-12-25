"""Lightweight local web UI server for Witness (`witness ui`, Track 3).

Zero external dependencies — runs strictly on localhost using Python's stdlib
`ThreadingHTTPServer` and serves a clean developer dashboard + interactive
adversarial confirmation interview UI from `witness/ui_static/`.

Two workspaces:
  1. Adversarial Interview (`Draft & Prove`):
     Plain-English requirement -> live round progress -> visual edge-case
     Accept/Reject cards with inline feedback notes -> automatic redraft &
     regression verification -> locked spec -> verified proof + Python/TS
     exports + boundary tests.
  2. Repo Verification Dashboard (`Verify & Build`):
     Incremental `witness.toml` manifest viewer, dependency graph, one-click
     incremental `Verify All` with cache-hit attribution, PR Markdown export,
     one-click Python / TypeScript builds, and read-only artifact inspector.
"""

from __future__ import annotations

import hmac
import json
import os
import secrets
import threading
import time
import urllib.parse
import uuid
import webbrowser
from dataclasses import asdict, dataclass, field
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from witness.batch import (
    create_batch,
    pick_next_work_items,
    summarize_batch,
)
from witness.build import SUPPORTED_TARGETS, BuildResult, build_verified
from witness.confirm import ConfirmationResult, Decision, _log_decision
from witness.converge import DEFAULT_MAX_ROUNDS, ConvergenceResult
from witness.critique import Finding
from witness.draft import DraftSpec
from witness.envfile import load_env
from witness.implement import ImplementResult, implement_and_verify
from witness.lock import lock_spec, write_locked_spec
from witness.manifest import RepoManifest, discover_manifest
from witness.ontology import OntologyModel
from witness.presenter import DEFER_REASONS, REJECT_REASONS
from witness.provider_batch import (
    cancel_batch_wave,
    collect_all_active_waves,
    collect_batch_wave,
    submit_batch_wave,
)
from witness.repo_verify import (
    RepoVerifyReport,
    render_markdown_summary,
    topological_order,
    verify_repo,
)
from witness.review import (
    ReviewToken,
    build_orchestrator_overview,
    create_review_token,
    export_review_html,
    export_review_packet,
    format_review_url,
    import_review_packet,
    is_token_expired,
    list_review_tokens,
    resolve_review_token,
    revoke_review_token,
    scope_session_snapshot_for_token,
    token_allows_session,
)
from witness.sanity_gate import DEFAULT_DAFNY_PATH
from witness.webhooks import emit_webhook_event
from witness.session import (
    STATUS_AWAITING_CONFIRMATION,
    STATUS_CONFLICT_RESOLUTION,
    STATUS_LOCKED,
    STATUS_QUEUED,
    Respondent,
    SessionRecord,
    SessionStore,
    advance_session_step,
    can_resolve_conflict,
    cancel_session as cancel_durable_session,
    create_session as create_durable_session,
    default_respondent,
    format_import_snippet,
    is_finding_assigned_to,
    parse_respondent_spec,
    ratify_session as ratify_durable_session,
    record_ambiguities as record_durable_ambiguities,
    record_decisions as record_durable_decisions,
    rel_display,
    resolve_conflicts as resolve_durable_conflicts,
    retry_session as retry_durable_session,
    serialize_finding,
    serialize_spec_summary,
    to_snake_case,
)
from witness.syntax_gate import SyntaxCheckResult
from witness.testgen import generate_boundary_tests
from witness.triage import triage_requirement, triage_result_to_dict

STATIC_DIR = Path(__file__).resolve().parent / "ui_static"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 7860

_ALLOWED_STATIC = {
    "index.html": "text/html; charset=utf-8",
    "app.css": "text/css; charset=utf-8",
    "app.js": "application/javascript; charset=utf-8",
    "review.html": "text/html; charset=utf-8",
    "review.css": "text/css; charset=utf-8",
    "review.js": "application/javascript; charset=utf-8",
    "favicon.svg": "image/svg+xml",
}

_ALLOWED_INSPECT_EXTS = {
    ".dfy", ".json", ".py", ".mjs", ".js", ".cjs", ".ts", ".toml", ".md",
    ".go", ".mod", ".rs", ".h", ".cs", ".csproj",
}


_serialize_spec_summary = serialize_spec_summary
_serialize_finding = serialize_finding
_rel_display = rel_display
_to_snake_case = to_snake_case
_format_import_snippet = format_import_snippet


class _SessionCancelled(Exception):
    pass


@dataclass
class InterviewSession:
    id: str
    requirement: str
    critique_mode: str = "hybrid"
    max_rounds: int = DEFAULT_MAX_ROUNDS
    two_step: bool = False
    export_tests: bool = True
    build_targets: list[str] = field(default_factory=lambda: ["py"])
    provider: str | None = None

    status: str = "running"  # running | awaiting_ambiguities | awaiting_confirmation | proving | completed | failed | cancelled
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    current_round: int = 0
    stage_message: str = "Starting adversarial interview..."
    events: list[dict[str, Any]] = field(default_factory=list)
    contract_summary: dict[str, Any] | None = None
    pending_ambiguities: list[dict[str, Any]] = field(default_factory=list)
    pending_findings: list[dict[str, Any]] = field(default_factory=list)
    round_history: list[dict[str, Any]] = field(default_factory=list)
    result: dict[str, Any] | None = None
    error: str | None = None

    # Synchronization primitives (excluded from JSON serialization)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _ambiguity_event: threading.Event = field(default_factory=threading.Event, repr=False)
    _decision_event: threading.Event = field(default_factory=threading.Event, repr=False)
    _submitted_ambiguities: dict[str, str] | None = field(default=None, repr=False)
    _submitted_decisions: list[dict[str, Any]] | None = field(default=None, repr=False)
    _cancelled: bool = field(default=False, repr=False)

    def add_event(self, message: str, kind: str = "info") -> None:
        with self._lock:
            now = time.time()
            self.stage_message = message
            self.updated_at = now
            self.events.append(
                {
                    "elapsed": round(now - self.created_at, 1),
                    "kind": kind,
                    "message": message,
                }
            )

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            terminal = self.status in ("completed", "failed", "cancelled")
            end_ts = self.updated_at if terminal else time.time()
            return {
                "id": self.id,
                "requirement": self.requirement,
                "critique_mode": self.critique_mode,
                "max_rounds": self.max_rounds,
                "two_step": self.two_step,
                "export_tests": self.export_tests,
                "build_targets": list(self.build_targets),
                "status": self.status,
                "created_at": self.created_at,
                "updated_at": self.updated_at,
                "elapsed_seconds": round(max(0.0, end_ts - self.created_at), 1),
                "current_round": self.current_round,
                "stage_message": self.stage_message,
                "events": list(self.events),
                "contract_summary": self.contract_summary,
                "pending_ambiguities": list(self.pending_ambiguities),
                "pending_findings": list(self.pending_findings),
                "round_history": list(self.round_history),
                "result": self.result,
                "error": self.error,
            }

    def summary(self) -> dict[str, Any]:
        with self._lock:
            return {
                "id": self.id,
                "requirement": self.requirement,
                "status": self.status,
                "current_round": self.current_round,
                "max_rounds": self.max_rounds,
                "method_name": (self.contract_summary or {}).get("method_name"),
                "stage_message": self.stage_message,
                "created_at": self.created_at,
                "updated_at": self.updated_at,
            }


class _WorkerPool:
    """Lazy, bounded background worker pool draining durable SessionStore compute steps."""

    def __init__(
        self,
        store: SessionStore,
        max_workers: int,
        step_executor: Callable[[str], None],
    ) -> None:
        self._store = store
        self._max_workers = max(1, int(max_workers))
        self._step_executor = step_executor
        self._cond = threading.Condition()
        self._stop = False
        self._threads: list[threading.Thread] = []
        self._in_flight: set[str] = set()
        self._prove_all = False
        self._prove_batches: set[str] = set()

    def _ensure_started(self) -> None:
        if self._threads or self._stop:
            return
        for idx in range(self._max_workers):
            t = threading.Thread(
                target=self._worker_loop,
                name=f"witness-ui-worker-{idx}",
                daemon=True,
            )
            t.start()
            self._threads.append(t)

    def wake(self, *, prove_only: bool = False, batch_id: str | None = None) -> None:
        with self._cond:
            if self._stop:
                return
            self._ensure_started()
            if prove_only:
                if batch_id:
                    self._prove_batches.add(batch_id)
                else:
                    self._prove_all = True
            self._cond.notify_all()

    def _pick_next(self) -> SessionRecord | None:
        with self._cond:
            excluded = set(self._in_flight)
            prove_all = self._prove_all
            prove_batches = set(self._prove_batches)

        # Standard human-gate-first work first (`queued`, then `locked` with auto_prove=True)
        items = pick_next_work_items(self._store, prove_only=False, exclude_ids=excluded)
        if items:
            return items[0]

        # Explicit prove-only triggers (after --lock-only)
        if prove_all:
            locked = pick_next_work_items(self._store, prove_only=True, exclude_ids=excluded)
            if locked:
                return locked[0]
        for bid in prove_batches:
            locked = pick_next_work_items(
                self._store, batch_id=bid, prove_only=True, exclude_ids=excluded
            )
            if locked:
                return locked[0]
        return None

    def _worker_loop(self) -> None:
        while True:
            with self._cond:
                if self._stop:
                    return
            cand = self._pick_next()
            if cand is None:
                with self._cond:
                    if self._stop:
                        return
                    if not self._in_flight:
                        self._prove_all = False
                        self._prove_batches.clear()
                    self._cond.wait(timeout=2.0)
                continue

            with self._cond:
                if self._stop or cand.id in self._in_flight:
                    continue
                self._in_flight.add(cand.id)

            try:
                self._step_executor(cand.id)
            finally:
                with self._cond:
                    self._in_flight.discard(cand.id)
                    self._cond.notify_all()

    def is_idle(self) -> bool:
        with self._cond:
            if self._in_flight:
                return False
        if pick_next_work_items(self._store, prove_only=False):
            return False
        return True

    def shutdown(self, timeout: float = 2.0) -> None:
        with self._cond:
            self._stop = True
            self._cond.notify_all()
            threads = list(self._threads)
        for t in threads:
            t.join(timeout=timeout)


class WitnessUIState:
    """Persistent + legacy controller backing the local Witness HTTP UI."""

    def __init__(
        self,
        repo_root: Path,
        *,
        manifest_path: Path | None = None,
        converge_fn: Callable[..., ConvergenceResult] | None = None,
        ontology_fn: Callable[..., Any] | None = None,
        round_fn: Callable[..., Any] | None = None,
        implement_fn: Callable[..., ImplementResult] | None = None,
        verify_repo_fn: Callable[[RepoManifest], RepoVerifyReport] = verify_repo,
        build_fn: Callable[..., BuildResult] | None = None,
        testgen_fn: Callable[..., Any] | None = None,
        triage_fn: Callable[..., Any] = triage_requirement,
        worker_concurrency: int | None = None,
        auto_resume: bool = True,
        batch_backend: Any = None,
    ) -> None:
        self.repo_root = Path(repo_root).resolve()
        self.manifest_path = manifest_path
        self._converge_fn = converge_fn
        self._ontology_fn = ontology_fn
        self._round_fn = round_fn
        self._implement_fn = implement_fn
        self._verify_repo_fn = verify_repo_fn
        self._build_fn = build_fn
        self._testgen_fn = testgen_fn
        self._triage_fn = triage_fn
        self._batch_backend = batch_backend

        self.store = SessionStore(self.repo_root)
        self.store.recover_interrupted_sessions()

        default_conc = 1 if os.environ.get("WITNESS_LOCAL_BASE_URL", "").strip() else 2
        self._worker_pool = _WorkerPool(
            self.store,
            max_workers=worker_concurrency if worker_concurrency is not None else default_conc,
            step_executor=self._execute_durable_step,
        )

        self._lock = threading.Lock()
        self._sessions: dict[str, InterviewSession] = {}
        self._last_repo_report: RepoVerifyReport | None = None
        self._last_repo_markdown: str | None = None

        if self._converge_fn is None and auto_resume and pick_next_work_items(self.store):
            self._worker_pool.wake()

    def shutdown(self) -> None:
        self._worker_pool.shutdown()

    def _execute_durable_step(self, session_id: str) -> None:
        try:
            advance_session_step(
                self.store,
                session_id,
                ontology_fn=self._ontology_fn,
                round_fn=self._round_fn,
                implement_fn=self._implement_fn,
                testgen_fn=self._testgen_fn,
                build_fn=self._build_fn,
            )
        except Exception as exc:
            rec = self.store.load_session(session_id)
            if rec is not None and rec.status != "cancelled":
                rec.status = "failed"
                rec.failure_status = "worker_error"
                rec.error = str(exc)
                rec.add_event(f"Unexpected worker error: {exc}", kind="error")
                self.store.save_session(rec)

    def _load_manifest(self) -> RepoManifest:
        if self.manifest_path is not None:
            from witness.manifest import load_manifest

            return load_manifest(self.manifest_path)
        return discover_manifest(self.repo_root)

    def get_repo_snapshot(self) -> dict[str, Any]:
        manifest = self._load_manifest()
        ordered = topological_order(manifest.functions)
        by_report = {}
        with self._lock:
            last_report = self._last_repo_report
            last_md = self._last_repo_markdown
        if last_report is not None:
            by_report = {fn.name: fn for fn in last_report.functions}

        functions_payload: list[dict[str, Any]] = []
        edges: list[dict[str, str]] = []
        for fn in ordered:
            rep = by_report.get(fn.name)
            for dep in fn.depends_on:
                edges.append({"from": dep, "to": fn.name})
            functions_payload.append(
                {
                    "name": fn.name,
                    "impl_path": _rel_display(fn.impl_path, self.repo_root),
                    "spec_path": _rel_display(fn.spec_path, self.repo_root),
                    "depends_on": list(fn.depends_on),
                    "verdict": rep.verdict if rep else "UNCHECKED",
                    "from_cache": rep.from_cache if rep else False,
                    "change_reasons": list(rep.change_reasons) if rep else [],
                    "elapsed_seconds": rep.elapsed_seconds if rep else 0.0,
                    "detail": rep.detail if rep else None,
                }
            )

        summary = (
            {
                "total": last_report.total,
                "verified_count": last_report.verified_count,
                "refuted_count": last_report.refuted_count,
                "unknown_count": last_report.unknown_count,
                "cached_count": last_report.cached_count,
                "fresh_count": last_report.fresh_count,
                "elapsed_seconds": round(last_report.elapsed_seconds, 2),
                "exit_code": last_report.exit_code,
            }
            if last_report is not None
            else {
                "total": len(ordered),
                "verified_count": 0,
                "refuted_count": 0,
                "unknown_count": 0,
                "cached_count": 0,
                "fresh_count": 0,
                "elapsed_seconds": 0.0,
                "exit_code": None,
            }
        )
        default_manifest = self.repo_root / "witness.toml"
        active_manifest = self.manifest_path or (default_manifest if default_manifest.exists() else None)
        return {
            "repo_root": str(self.repo_root),
            "manifest_path": _rel_display(active_manifest, self.repo_root),
            "functions": functions_payload,
            "edges": edges,
            "summary": summary,
            "markdown_summary": last_md,
        }

    def run_repo_verify(self) -> dict[str, Any]:
        manifest = self._load_manifest()
        report = self._verify_repo_fn(manifest)
        md = render_markdown_summary(report)
        with self._lock:
            self._last_repo_report = report
            self._last_repo_markdown = md
        return self.get_repo_snapshot()

    def build_function(self, rel_dfy_path: str, target: str) -> dict[str, Any]:
        resolved = self.resolve_safe_path(rel_dfy_path)
        if not resolved.exists() or resolved.suffix != ".dfy":
            raise FileNotFoundError(f"Dafny source not found: {rel_dfy_path}")
        out_dir = self.repo_root / "dist" / "verified"
        runner = self._build_fn or build_verified
        res = runner(resolved, target=target, out_dir=out_dir)
        if not res.success:
            return {"success": False, "target": target, "error": res.error}
        return {
            "success": True,
            "target": target,
            "method_name": res.method_name,
            "wrapper_path": _rel_display(res.wrapper_path, self.repo_root),
            "types_path": _rel_display(res.types_path, self.repo_root),
            "artifact_dir": _rel_display(res.artifact_dir, self.repo_root),
            "import_snippet": _format_import_snippet(res, self.repo_root),
        }

    def resolve_safe_path(self, rel_path: str) -> Path:
        candidate = (self.repo_root / rel_path).resolve()
        try:
            candidate.relative_to(self.repo_root)
        except ValueError as exc:
            raise PermissionError(f"Path outside repository root is not allowed: {rel_path}") from exc
        return candidate

    def read_repo_file(self, rel_path: str) -> dict[str, Any]:
        target = self.resolve_safe_path(rel_path)
        if not target.exists() or not target.is_file():
            raise FileNotFoundError(f"File not found: {rel_path}")
        if target.suffix not in _ALLOWED_INSPECT_EXTS:
            raise PermissionError(f"Inspecting file type {target.suffix!r} is not supported")
        return {
            "path": _rel_display(target, self.repo_root),
            "content": target.read_text(errors="replace"),
        }

    def list_sessions(self) -> list[dict[str, Any]]:
        with self._lock:
            legacy = [s.summary() for s in self._sessions.values()]
            legacy_ids = set(self._sessions.keys())
        durable = [s.summary() for s in self.store.list_sessions() if s.id not in legacy_ids]
        combined = legacy + durable
        combined.sort(key=lambda s: float(s.get("created_at") or 0), reverse=True)
        return combined

    def get_session(self, session_id: str) -> InterviewSession | SessionRecord | None:
        with self._lock:
            if session_id in self._sessions:
                return self._sessions[session_id]
        return self.store.load_session(session_id)

    def start_session(self, payload: dict[str, Any]) -> InterviewSession | SessionRecord:
        requirement = str(payload.get("requirement") or "").strip()
        if not requirement:
            raise ValueError("requirement must be a non-empty string")
        critique_mode = str(payload.get("critique_mode") or "hybrid")
        if critique_mode not in ("concrete", "symbolic", "hybrid"):
            raise ValueError(f"Unsupported critique_mode: {critique_mode!r}")
        max_rounds = int(payload.get("max_rounds") or DEFAULT_MAX_ROUNDS)
        if not (1 <= max_rounds <= 10):
            raise ValueError("max_rounds must be between 1 and 10")
        two_step = bool(payload.get("two_step", False))
        export_tests = bool(payload.get("export_tests", True))
        raw_targets = payload.get("build_targets")
        if raw_targets is None:
            build_targets = ["py"]
        else:
            build_targets = [str(t) for t in raw_targets if str(t) in SUPPORTED_TARGETS]
        provider = payload.get("provider") or None
        label = str(payload.get("label") or "").strip() or None
        auto_prove = bool(payload.get("auto_prove", not bool(payload.get("lock_only", False))))
        batch_id = payload.get("batch_id") or None

        if self._converge_fn is not None:
            session = InterviewSession(
                id=uuid.uuid4().hex[:12],
                requirement=requirement,
                critique_mode=critique_mode,
                max_rounds=max_rounds,
                two_step=two_step,
                export_tests=export_tests,
                build_targets=build_targets,
                provider=provider,
            )
            with self._lock:
                self._sessions[session.id] = session

            worker = threading.Thread(target=self._run_interview_worker, args=(session,), daemon=True)
            worker.start()
            return session

        session_rec = create_durable_session(
            self.store,
            requirement,
            batch_id=batch_id,
            label=label,
            critique_mode=critique_mode,
            max_rounds=max_rounds,
            two_step=two_step,
            export_tests=export_tests,
            build_targets=build_targets,
            auto_prove=auto_prove,
            provider=provider,
        )
        self._worker_pool.wake()
        return session_rec

    def submit_ambiguities(
        self,
        session_id: str,
        answers: dict[str, str],
        *,
        actor: str | None = None,
    ) -> InterviewSession | SessionRecord:
        with self._lock:
            legacy = self._sessions.get(session_id)
        if legacy is not None:
            with legacy._lock:
                if legacy.status != "awaiting_ambiguities":
                    raise ValueError(f"Session is not awaiting ambiguity answers (status={legacy.status})")
                legacy._submitted_ambiguities = {str(k): str(v) for k, v in answers.items()}
                legacy.pending_ambiguities = []
                legacy.status = "running"
                legacy.stage_message = "Clarifications received — synthesizing formal contract..."
                legacy._ambiguity_event.set()
            return legacy

        respondent = default_respondent(actor, repo_root=self.repo_root)
        updated = record_durable_ambiguities(
            self.store,
            session_id,
            answers,
            respondent=respondent,
            surface="ui",
        )
        self._worker_pool.wake()
        return updated

    def submit_decisions(
        self,
        session_id: str,
        decisions_payload: list[dict[str, Any]],
        *,
        allow_partial: bool = False,
        actor: str | None = None,
    ) -> InterviewSession | SessionRecord:
        with self._lock:
            legacy = self._sessions.get(session_id)
        if legacy is not None:
            with legacy._lock:
                if legacy.status != "awaiting_confirmation":
                    raise ValueError(f"Session is not awaiting confirmation (status={legacy.status})")
                expected = len(legacy.pending_findings)
                if len(decisions_payload) != expected:
                    raise ValueError(f"Expected {expected} decision(s), got {len(decisions_payload)}")
                legacy._submitted_decisions = decisions_payload
                legacy.pending_findings = []
                legacy.status = "running"
                legacy.stage_message = "Decisions received — processing round..."
                legacy._decision_event.set()
            return legacy

        respondent = default_respondent(actor, repo_root=self.repo_root)
        updated = record_durable_decisions(
            self.store,
            session_id,
            decisions_payload,
            respondent=respondent,
            surface="ui",
            allow_partial=allow_partial,
        )
        if any(str(d.get("verdict") or "").strip().lower() == "defer" for d in decisions_payload):
            emit_webhook_event(
                "review.deferred",
                {"session_id": session_id, "respondent_id": respondent.id, "status": updated.status},
            )
        if updated.status == STATUS_CONFLICT_RESOLUTION:
            emit_webhook_event(
                "session.conflict_resolution",
                {"session_id": session_id, "arbiter": updated.policy.arbiter},
            )
        elif updated.status == STATUS_LOCKED:
            emit_webhook_event(
                "session.locked",
                {"session_id": session_id, "lock_path": updated.lock_path},
            )
        if updated.status == STATUS_QUEUED or (updated.status == STATUS_LOCKED and updated.auto_prove):
            self._worker_pool.wake()
        return updated

    def ratify_session(
        self,
        session_id: str,
        *,
        approve: bool,
        note: str | None = None,
        actor: str | None = None,
    ) -> SessionRecord:
        respondent = default_respondent(actor, repo_root=self.repo_root)
        updated = ratify_durable_session(
            self.store,
            session_id,
            approve=approve,
            note=note,
            respondent=respondent,
            surface="ui",
        )
        if updated.status == STATUS_QUEUED or (updated.status == STATUS_LOCKED and updated.auto_prove):
            self._worker_pool.wake()
        return updated

    def resolve_session_conflicts(
        self,
        session_id: str,
        resolutions: list[dict[str, Any]],
        *,
        actor: str | None = None,
    ) -> SessionRecord:
        respondent = default_respondent(actor, repo_root=self.repo_root)
        updated = resolve_durable_conflicts(
            self.store,
            session_id,
            resolutions,
            arbiter=respondent,
            surface="ui",
        )
        if updated.status == STATUS_LOCKED:
            emit_webhook_event(
                "session.locked",
                {"session_id": session_id, "lock_path": updated.lock_path},
            )
        if updated.status == STATUS_QUEUED or (updated.status == STATUS_LOCKED and updated.auto_prove):
            self._worker_pool.wake()
        return updated

    def cancel_session(self, session_id: str) -> InterviewSession | SessionRecord:
        with self._lock:
            legacy = self._sessions.get(session_id)
        if legacy is not None:
            with legacy._lock:
                legacy._cancelled = True
                legacy.status = "cancelled"
                legacy.pending_ambiguities = []
                legacy.pending_findings = []
                legacy.stage_message = "Session cancelled by user."
                legacy._ambiguity_event.set()
                legacy._decision_event.set()
            return legacy
        return cancel_durable_session(self.store, session_id)

    def retry_session(self, session_id: str) -> SessionRecord:
        updated = retry_durable_session(self.store, session_id)
        self._worker_pool.wake()
        return updated

    def _session_pending_count_for_actor(self, sess: SessionRecord, actor_id: str | None) -> int | None:
        """Return actionable item count for `actor_id`, or None if actor has no actionable role."""
        if not actor_id:
            return sess.summary()["pending_count"]
        if sess.status == STATUS_CONFLICT_RESOLUTION:
            if not can_resolve_conflict(sess.policy, actor_id):
                return None
            return sum(1 for c in sess.snapshot(actor_id=actor_id).get("conflicts") or [])
        if sess.status == STATUS_AWAITING_CONFIRMATION:
            assigned = [
                f
                for f in sess.pending_findings
                if is_finding_assigned_to(sess.policy, str(f.get("category") or ""), actor_id)
            ]
            return len(assigned) if assigned else None
        return sess.summary()["pending_count"]

    def get_inbox_snapshot(
        self,
        *,
        batch_id: str | None = None,
        actor: str | None = None,
    ) -> dict[str, Any]:
        items = []
        clean_actor = actor.strip() if actor and actor.strip() else None
        for s in self.store.inbox_sessions(batch_id=batch_id):
            count_for_actor = self._session_pending_count_for_actor(s, clean_actor)
            if count_for_actor is None:
                continue
            d = s.summary()
            d["pending_count"] = count_for_actor
            d["contract_summary"] = s.contract_summary
            items.append(d)
        return {"items": items, "count": len(items)}

    def get_scoped_inbox_snapshot(self, rtok: ReviewToken) -> dict[str, Any]:
        items = []
        actor_id = rtok.respondent.id
        for s in self.store.inbox_sessions(batch_id=rtok.batch_id):
            if not token_allows_session(rtok, s):
                continue
            if s.status == STATUS_CONFLICT_RESOLUTION and not rtok.can_resolve_conflicts:
                continue
            count_for_actor = self._session_pending_count_for_actor(s, actor_id)
            if count_for_actor is None or (s.status == STATUS_AWAITING_CONFIRMATION and count_for_actor == 0):
                continue
            d = s.summary()
            d["pending_count"] = count_for_actor
            d["contract_summary"] = s.contract_summary
            items.append(d)
        return {"items": items, "count": len(items)}

    def import_packet_action(
        self,
        packet: dict[str, Any],
        *,
        actor: str | None = None,
    ) -> dict[str, Any]:
        report = import_review_packet(self.store, packet, actor_override=actor)
        for sid in report.conflicts_triggered:
            emit_webhook_event("session.conflict_resolution", {"session_id": sid, "source": "packet_import"})
        if pick_next_work_items(self.store):
            self._worker_pool.wake()
        return report.to_dict()

    def list_batches_snapshot(self) -> dict[str, Any]:
        batches = [summarize_batch(self.store, b) for b in self.store.list_batches()]
        inbox = self.get_inbox_snapshot()
        return {
            "batches": batches,
            "inbox_count": inbox["count"],
        }

    def get_batch_snapshot(self, batch_id_or_name: str) -> dict[str, Any]:
        batch = self.store.load_batch(batch_id_or_name)
        if batch is None:
            raise KeyError(f"Unknown batch: {batch_id_or_name}")
        return summarize_batch(self.store, batch)

    def create_batch_action(self, payload: dict[str, Any]) -> dict[str, Any]:
        name = str(payload.get("name") or "ui-batch").strip()
        raw_items = payload.get("items")
        raw_reqs = payload.get("requirements")
        items: list[Any] = []
        if isinstance(raw_items, list) and raw_items:
            items = list(raw_items)
        elif isinstance(raw_reqs, list) and raw_reqs:
            items = [str(r).strip() for r in raw_reqs if str(r).strip()]
        if not items:
            raise ValueError("Provide non-empty `items` or `requirements` to create a batch.")

        defaults = dict(payload.get("defaults") or {})
        for key in (
            "critique_mode",
            "max_rounds",
            "two_step",
            "export_tests",
            "build_targets",
            "auto_prove",
            "lock_only",
            "provider",
            "quorum",
            "arbiter",
            "respondents",
            "category_routing",
        ):
            if key in payload and key not in defaults:
                defaults[key] = payload[key]
        if "build_targets" in defaults and isinstance(defaults["build_targets"], list):
            defaults["build_targets"] = [
                str(t) for t in defaults["build_targets"] if str(t) in SUPPORTED_TARGETS
            ]

        batch, _ = create_batch(
            self.store,
            name,
            items,
            defaults=defaults,
            source=str(payload.get("source") or "ui"),
            triage_path=payload.get("triage_path"),
        )
        if payload.get("start_immediately", True):
            self._worker_pool.wake()
        return summarize_batch(self.store, batch)

    def run_batch_action(
        self,
        batch_id_or_name: str | None = None,
        *,
        prove_only: bool = False,
    ) -> dict[str, Any]:
        bid: str | None = None
        if batch_id_or_name is not None:
            batch = self.store.load_batch(batch_id_or_name)
            if batch is None:
                raise KeyError(f"Unknown batch: {batch_id_or_name}")
            bid = batch.id
        self._worker_pool.wake(prove_only=prove_only, batch_id=bid)
        return self.get_batch_snapshot(bid) if bid else self.list_batches_snapshot()

    def run_triage_action(self, requirement: str, *, provider: str | None = None) -> dict[str, Any]:
        clean = str(requirement or "").strip()
        if not clean:
            raise ValueError("requirement must be a non-empty string")
        res = self._triage_fn(clean, provider=provider)
        return triage_result_to_dict(res)

    def list_waves_snapshot(self) -> dict[str, Any]:
        waves = [w.to_dict() for w in self.store.list_waves()]
        return {"waves": waves, "count": len(waves)}

    def submit_wave_action(self, payload: dict[str, Any]) -> dict[str, Any]:
        wave = submit_batch_wave(
            self.store,
            stage=str(payload.get("stage") or "auto"),
            batch_id=payload.get("batch_id") or None,
            provider=payload.get("provider") or None,
            model=payload.get("model") or None,
            backend_impl=self._batch_backend,
        )
        return wave.to_dict()

    def collect_wave_action(self, wave_id: str | None = None) -> dict[str, Any]:
        if wave_id:
            return collect_batch_wave(
                self.store,
                wave_id,
                backend_impl=self._batch_backend,
                build_fn=self._build_fn,
                testgen_fn=self._testgen_fn,
            )
        reports = collect_all_active_waves(
            self.store,
            backend_impl=self._batch_backend,
            build_fn=self._build_fn,
            testgen_fn=self._testgen_fn,
        )
        return {"collected": reports, "count": len(reports)}

    def cancel_wave_action(self, wave_id: str) -> dict[str, Any]:
        wave = cancel_batch_wave(self.store, wave_id, backend_impl=self._batch_backend)
        return wave.to_dict()

    def _run_interview_worker(self, session: InterviewSession) -> None:
        try:
            load_env()
            session.add_event("Initialized verification interview session.")

            def _on_round_start(round_num: int, max_rounds: int) -> None:
                with session._lock:
                    if session._cancelled:
                        raise _SessionCancelled()
                    session.current_round = round_num
                if round_num == 1:
                    session.add_event(f"[Round {round_num}/{max_rounds}] Drafting formal contract and running soundness gates...")
                else:
                    session.add_event(
                        f"[Round {round_num}/{max_rounds}] Redrafting contract against your feedback and checking regressions..."
                    )

            def _on_spec_ready(round_num: int, spec: DraftSpec, _syntax: SyntaxCheckResult) -> None:
                summary = _serialize_spec_summary(spec)
                with session._lock:
                    session.contract_summary = summary
                session.add_event(
                    f"Contract ready: {spec.method_name} ({len(spec.requires)} precondition(s), {len(spec.ensures)} guarantee(s)). Checking edge cases...",
                    kind="success",
                )

            def _ambiguity_batch(ontology: OntologyModel) -> dict[str, str]:
                if not ontology.ambiguity_questions:
                    return {}
                items = [
                    {
                        "question_id": q.question_id,
                        "question": q.question,
                        "options": list(q.options),
                        "default_assumption": q.default_assumption,
                    }
                    for q in ontology.ambiguity_questions
                ]
                with session._lock:
                    if session._cancelled:
                        raise _SessionCancelled()
                    session.pending_ambiguities = items
                    session.status = "awaiting_ambiguities"
                    session.stage_message = f"Please clarify {len(items)} upfront requirement question(s)."
                    session._ambiguity_event.clear()
                session._ambiguity_event.wait()
                with session._lock:
                    if session._cancelled:
                        raise _SessionCancelled()
                    answers = dict(session._submitted_ambiguities or {})
                session.add_event(f"Applied {len(answers)} upfront clarification(s).", kind="success")
                return answers

            def _confirm_round(spec: DraftSpec, findings: list[Finding]) -> ConfirmationResult:
                serialized = [_serialize_finding(i, spec, f) for i, f in enumerate(findings)]
                with session._lock:
                    if session._cancelled:
                        raise _SessionCancelled()
                    session.contract_summary = _serialize_spec_summary(spec)
                    session.pending_findings = serialized
                    session.status = "awaiting_confirmation"
                    session.stage_message = (
                        f"Round {session.current_round}: review {len(serialized)} concrete edge case(s)."
                    )
                    session._decision_event.clear()

                session._decision_event.wait()

                with session._lock:
                    if session._cancelled:
                        raise _SessionCancelled()
                    raw_decisions = list(session._submitted_decisions or [])

                by_idx = {int(d["index"]): d for d in raw_decisions}
                decisions: list[Decision] = []
                first_rejected: Finding | None = None
                first_note: str | None = None
                history_items: list[dict[str, Any]] = []

                for i, f in enumerate(findings):
                    item = by_idx.get(i, {"accepted": False, "note": None})
                    accepted = bool(item.get("accepted", False))
                    note = str(item.get("note") or "").strip() or None
                    dec = Decision(finding=f, accepted=accepted, note=note)
                    decisions.append(dec)
                    _log_decision(spec, dec, self.repo_root / ".witness-logs" / "confirmations.jsonl")
                    history_items.append(
                        {
                            "headline": serialized[i]["headline"],
                            "human_concern": f.human_concern,
                            "accepted": accepted,
                            "note": note,
                        }
                    )
                    if not accepted and first_rejected is None:
                        first_rejected = f
                        first_note = note

                accepted_count = sum(1 for d in decisions if d.accepted)
                rejected_count = len(decisions) - accepted_count
                with session._lock:
                    session.round_history.append(
                        {
                            "round": session.current_round,
                            "method_name": spec.method_name,
                            "accepted_count": accepted_count,
                            "rejected_count": rejected_count,
                            "items": history_items,
                        }
                    )

                if rejected_count == 0:
                    session.add_event(
                        f"Round {session.current_round}: accepted all {accepted_count} edge case(s)!",
                        kind="success",
                    )
                else:
                    session.add_event(
                        f"Round {session.current_round}: {accepted_count} accepted, {rejected_count} rejected — redrafting...",
                        kind="warn",
                    )

                return ConfirmationResult(
                    all_accepted=(first_rejected is None),
                    decisions=decisions,
                    rejected_finding=first_rejected,
                    rejection_note=first_note,
                )

            assert self._converge_fn is not None
            conv = self._converge_fn(
                session.requirement,
                max_rounds=session.max_rounds,
                critique_mode=session.critique_mode,
                two_step=session.two_step,
                provider=session.provider,
                confirm_round_fn=_confirm_round,
                ambiguity_batch_fn=_ambiguity_batch,
                on_round_start=_on_round_start,
                on_spec_ready=_on_spec_ready,
            )

            if not conv.converged or conv.spec is None or conv.confirmation is None:
                err_msg = "\n".join(conv.last_errors) or f"Did not converge (status={conv.status})."
                with session._lock:
                    session.status = "failed"
                    session.error = err_msg
                session.add_event(f"Stopped before lock: {err_msg}", kind="error")
                return

            spec = conv.spec
            with session._lock:
                session.status = "proving"
                session.contract_summary = _serialize_spec_summary(spec)

            session.add_event(
                f"Confirmed in {len(conv.rounds)} round(s) ({len(conv.accepted_decisions)} example(s) accepted). Locking spec..."
            )
            locked = lock_spec(spec, session.requirement, conv.confirmation)
            lock_path = write_locked_spec(locked, specs_dir=self.repo_root / "specs")

            session.add_event("Synthesizing and mathematically proving implementation in Dafny...")
            run_implement = self._implement_fn or implement_and_verify
            impl_res = run_implement(spec, provider=session.provider)
            if not impl_res.success:
                err = impl_res.last_error or f"Could not prove implementation after {impl_res.attempts} attempt(s)."
                with session._lock:
                    session.status = "failed"
                    session.error = err
                session.add_event(f"Proof synthesis failed: {err}", kind="error")
                return

            snake = _to_snake_case(spec.method_name)
            src_dir = self.repo_root / "src"
            src_dir.mkdir(parents=True, exist_ok=True)
            dfy_path = src_dir / f"{snake}.dfy"
            dfy_path.write_text(impl_res.dfy_text)
            session.add_event(
                f"Implementation verified in {impl_res.attempts} attempt(s) -> {_rel_display(dfy_path, self.repo_root)}",
                kind="success",
            )

            test_path: Path | None = None
            if session.export_tests:
                session.add_event("Generating Dafny boundary tests...")
                tg_out = dfy_path.with_name(f"{dfy_path.stem}_tests.dfy")
                run_testgen = self._testgen_fn or generate_boundary_tests
                tg = run_testgen(dfy_path, method_name=spec.method_name, out_path=tg_out)
                if getattr(tg, "success", False):
                    test_path = tg.out_path
                    session.add_event(f"Exported boundary tests -> {_rel_display(test_path, self.repo_root)}", kind="success")

            exports_payload: list[dict[str, Any]] = []
            run_build = self._build_fn or build_verified
            for target in session.build_targets:
                session.add_event(f"Compiling verified {target.upper()} library artifact...")
                b_res = run_build(
                    dfy_path,
                    target=target,
                    out_dir=self.repo_root / "dist" / "verified",
                    method_name=spec.method_name,
                )
                if b_res.success:
                    exports_payload.append(
                        {
                            "target": target,
                            "wrapper_path": _rel_display(b_res.wrapper_path, self.repo_root),
                            "types_path": _rel_display(b_res.types_path, self.repo_root),
                            "artifact_dir": _rel_display(b_res.artifact_dir, self.repo_root),
                            "import_snippet": _format_import_snippet(b_res, self.repo_root),
                        }
                    )
                    session.add_event(
                        f"Exported verified {target.upper()} artifact -> {_rel_display(b_res.wrapper_path or b_res.artifact_dir, self.repo_root)}",
                        kind="success",
                    )
                else:
                    session.add_event(f"Warning: {target} build failed: {b_res.error}", kind="warn")

            with session._lock:
                session.status = "completed"
                session.result = {
                    "method_name": spec.method_name,
                    "attempts": impl_res.attempts,
                    "rounds": len(conv.rounds),
                    "accepted_count": len(conv.accepted_decisions),
                    "lock_path": _rel_display(lock_path, self.repo_root),
                    "lock_hash": locked.content_hash,
                    "dfy_path": _rel_display(dfy_path, self.repo_root),
                    "test_path": _rel_display(test_path, self.repo_root),
                    "exports": exports_payload,
                }
            session.add_event("All stages verified and exported!", kind="success")

        except _SessionCancelled:
            with session._lock:
                session.status = "cancelled"
        except Exception as exc:
            with session._lock:
                session.status = "failed"
                session.error = str(exc)
            session.add_event(f"Unexpected error: {exc}", kind="error")


def make_handler(state: WitnessUIState, *, owner_token: str | None = None) -> type[BaseHTTPRequestHandler]:
    class WitnessUIHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Keep terminal quiet unless explicitly debugging.
            if os.environ.get("WITNESS_UI_DEBUG"):
                super().log_message(format, *args)

        def _send_json(
            self,
            status: int,
            payload: Any,
            *,
            cookies: list[str] | None = None,
        ) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for cval in cookies or []:
                self.send_header("Set-Cookie", cval)
            self.end_headers()
            self.wfile.write(body)

        def _send_static(
            self,
            filename: str,
            *,
            extra_headers: list[tuple[str, str]] | None = None,
        ) -> None:
            content_type = _ALLOWED_STATIC.get(filename)
            if content_type is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
                return
            path = STATIC_DIR / filename
            if not path.exists():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Static asset missing: {filename}"})
                return
            body = path.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for hdr_name, hdr_val in extra_headers or ():
                self.send_header(hdr_name, hdr_val)
            self.end_headers()
            self.wfile.write(body)

        def _check_owner_token(self) -> bool:
            if not owner_token:
                return True
            cand = (self.headers.get("X-Witness-Owner-Token") or "").strip()
            if not cand:
                raw_cookie = self.headers.get("Cookie") or ""
                if raw_cookie:
                    jar = SimpleCookie()
                    jar.load(raw_cookie)
                    morsel = jar.get("witness_owner_token")
                    if morsel is not None:
                        cand = morsel.value.strip()
            if cand and hmac.compare_digest(cand, owner_token):
                return True
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Missing or invalid owner UI token"})
            return False

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            if length == 0:
                return {}
            raw = self.rfile.read(length)
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("JSON request body must be an object")
            return data

        def _check_request_origin_and_host(self, *, require_json_ct: bool = False) -> bool:
            host_hdr = (self.headers.get("Host") or "").strip().lower()
            if not host_hdr:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Missing Host header"})
                return False

            bind_host, actual_port = self.server.server_address[:2]
            bind_lower = str(bind_host).lower()
            allowed_hosts = {
                f"127.0.0.1:{actual_port}",
                f"localhost:{actual_port}",
                f"[::1]:{actual_port}",
            }
            if actual_port in (80, 443):
                allowed_hosts.update({"127.0.0.1", "localhost", "[::1]"})
            if bind_lower not in ("", "0.0.0.0", "::", "127.0.0.1", "localhost"):
                allowed_hosts.add(f"{bind_lower}:{actual_port}")
                if actual_port in (80, 443):
                    allowed_hosts.add(bind_lower)

            extra_hosts = os.environ.get("WITNESS_ALLOWED_HOSTS", "").strip()
            if extra_hosts:
                for raw_h in extra_hosts.split(","):
                    h = raw_h.strip().lower()
                    if not h:
                        continue
                    allowed_hosts.add(h)
                    if ":" not in h:
                        allowed_hosts.add(f"{h}:{actual_port}")

            is_wildcard_bind = bind_lower in ("0.0.0.0", "::") and not extra_hosts
            if not is_wildcard_bind and host_hdr not in allowed_hosts:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": f"Forbidden Host header: {host_hdr}"})
                return False

            origin_hdr = (self.headers.get("Origin") or "").strip()
            if origin_hdr:
                parsed_orig = urllib.parse.urlparse(origin_hdr)
                orig_netloc = parsed_orig.netloc.lower()
                if parsed_orig.scheme not in ("http", "https") or orig_netloc != host_hdr:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": f"Cross-origin request rejected: {origin_hdr}"})
                    return False
                if not is_wildcard_bind and orig_netloc not in allowed_hosts:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": f"Forbidden Origin header: {origin_hdr}"})
                    return False

            if require_json_ct:
                raw_ct = (self.headers.get("Content-Type") or "").strip()
                media_type = raw_ct.split(";", 1)[0].strip().lower()
                if media_type != "application/json":
                    self._send_json(
                        HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                        {"error": "POST requests must use Content-Type: application/json"},
                    )
                    return False
            return True

        def _extract_review_token(self, parsed: urllib.parse.ParseResult) -> str | None:
            hdr = self.headers.get("X-Witness-Review-Token")
            if hdr and hdr.strip():
                return hdr.strip()
            qs = urllib.parse.parse_qs(parsed.query)
            qrev = (qs.get("review_token") or [""])[0].strip()
            if qrev:
                return qrev
            qtok = (qs.get("token") or [""])[0].strip()
            if qtok and (parsed.path.startswith("/review") or qtok.startswith("wt_")):
                return qtok
            cookie_hdr = self.headers.get("Cookie")
            if cookie_hdr:
                jar = SimpleCookie()
                try:
                    jar.load(cookie_hdr)
                except Exception:
                    return None
                if "witness_review_token" in jar:
                    ctok = (jar["witness_review_token"].value or "").strip()
                    if ctok:
                        return ctok
            return None

        def _review_context_payload(self, rtok: ReviewToken) -> dict[str, Any]:
            return {
                "scoped": True,
                "respondent": rtok.respondent.to_dict(),
                "can_resolve_conflicts": rtok.can_resolve_conflicts,
                "batch_id": rtok.batch_id,
                "session_ids": list(rtok.session_ids),
                "expires_at": rtok.expires_at,
                "last_seen_at": rtok.last_seen_at,
                "usage_count": rtok.usage_count,
                "blind_votes": rtok.blind_votes,
                "label": rtok.label,
                "reject_reasons": REJECT_REASONS,
                "defer_reasons": DEFER_REASONS,
                "inbox": state.get_scoped_inbox_snapshot(rtok),
            }

        def _require_scoped_token(self, parsed: urllib.parse.ParseResult) -> tuple[bool, ReviewToken | None]:
            raw_tok = self._extract_review_token(parsed)
            if raw_tok is None:
                return False, None
            rtok = resolve_review_token(state.store, raw_tok)
            if rtok is None:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid, expired, or revoked review token"})
                return True, None
            return True, rtok

        def do_GET(self) -> None:  # noqa: N802
            if not self._check_request_origin_and_host(require_json_ct=False):
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            if path in ("/", "/index.html"):
                qs = urllib.parse.parse_qs(parsed.query)
                legacy_rev = (qs.get("review_token") or [""])[0].strip()
                qtok = (qs.get("token") or [""])[0].strip()
                if legacy_rev or (qtok and qtok.startswith("wt_")):
                    redir_tok = legacy_rev or qtok
                    self.send_response(HTTPStatus.FOUND)
                    self.send_header("Location", f"/review?token={urllib.parse.quote(redir_tok, safe='')}")
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    return
                extra: list[tuple[str, str]] | None = None
                if owner_token and qtok and hmac.compare_digest(qtok, owner_token):
                    extra = [
                        ("Set-Cookie", f"witness_owner_token={owner_token}; HttpOnly; SameSite=Strict; Path=/"),
                    ]
                self._send_static("index.html", extra_headers=extra)
                return
            if path in ("/review", "/review/", "/review.html"):
                self._send_static("review.html")
                return
            if path.startswith("/static/"):
                self._send_static(path[len("/static/") :])
                return
            if path == "/api/health":
                dafny_bin = Path(os.environ.get("WITNESS_DAFNY_PATH") or DEFAULT_DAFNY_PATH)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "repo_root": str(state.repo_root),
                        "dafny_available": dafny_bin.exists(),
                    },
                )
                return

            has_tok, rtok = self._require_scoped_token(parsed)
            if has_tok:
                if rtok is None:
                    return
                if path == "/api/review/context":
                    self._send_json(HTTPStatus.OK, self._review_context_payload(rtok))
                    return
                if path == "/api/inbox":
                    self._send_json(HTTPStatus.OK, state.get_scoped_inbox_snapshot(rtok))
                    return
                if path.startswith("/api/sessions/"):
                    sid = path[len("/api/sessions/") :].strip("/")
                    sess = state.get_session(sid)
                    if not isinstance(sess, SessionRecord):
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown session: {sid}"})
                        return
                    if not token_allows_session(rtok, sess):
                        self._send_json(HTTPStatus.FORBIDDEN, {"error": "Session outside scoped review link"})
                        return
                    self._send_json(HTTPStatus.OK, scope_session_snapshot_for_token(sess, rtok))
                    return
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "Admin endpoint not accessible with a scoped review link"},
                )
                return

            if path.startswith("/api/") and not self._check_owner_token():
                return

            if path == "/api/review/context":
                actor = default_respondent(repo_root=state.repo_root)
                self._send_json(
                    HTTPStatus.OK,
                    {"scoped": False, "actor": actor.id},
                )
                return
            if path == "/api/review/tokens":
                tokens = [{**t.to_dict(), "expired": is_token_expired(t)} for t in list_review_tokens(state.store)]
                self._send_json(HTTPStatus.OK, {"tokens": tokens})
                return
            if path == "/api/review/overview":
                qs = urllib.parse.parse_qs(parsed.query)
                batch_id = (qs.get("batch_id") or [None])[0]
                overview = build_orchestrator_overview(state.store, batch_id=batch_id)
                self._send_json(HTTPStatus.OK, overview)
                return
            if path == "/api/review/export":
                qs = urllib.parse.parse_qs(parsed.query)
                target = (qs.get("target") or [None])[0]
                for_actor = (qs.get("for") or [None])[0]
                fmt = (qs.get("format") or ["json"])[0].strip().lower()
                try:
                    if fmt == "html":
                        _pkt, html_text = export_review_html(state.store, target=target, respondent_id=for_actor)
                        body_bytes = html_text.encode("utf-8")
                        actor_suffix = f"-{re.sub(r'[^a-zA-Z0-9_-]', '_', for_actor)}" if for_actor else ""
                        self.send_response(HTTPStatus.OK)
                        self.send_header("Content-Type", "text/html; charset=utf-8")
                        self.send_header(
                            "Content-Disposition",
                            f'attachment; filename="witness-review-deck{actor_suffix}.html"',
                        )
                        self.send_header("Content-Length", str(len(body_bytes)))
                        self.end_headers()
                        self.wfile.write(body_bytes)
                        return
                    pkt = export_review_packet(state.store, target=target, respondent_id=for_actor)
                except KeyError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, pkt)
                return
            if path == "/api/repo":
                self._send_json(HTTPStatus.OK, state.get_repo_snapshot())
                return
            if path == "/api/file":
                qs = urllib.parse.parse_qs(parsed.query)
                rel = (qs.get("path") or [""])[0]
                if not rel:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing ?path= query parameter"})
                    return
                try:
                    self._send_json(HTTPStatus.OK, state.read_repo_file(rel))
                except PermissionError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
                except FileNotFoundError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return
            if path == "/api/sessions":
                self._send_json(HTTPStatus.OK, {"sessions": state.list_sessions()})
                return
            if path.startswith("/api/sessions/"):
                sid = path[len("/api/sessions/") :].strip("/")
                qs = urllib.parse.parse_qs(parsed.query)
                actor_id = (qs.get("actor") or [None])[0]
                sess = state.get_session(sid)
                if sess is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown session: {sid}"})
                    return
                if isinstance(sess, SessionRecord):
                    self._send_json(HTTPStatus.OK, sess.snapshot(actor_id=actor_id))
                else:
                    self._send_json(HTTPStatus.OK, sess.snapshot())
                return
            if path == "/api/inbox":
                qs = urllib.parse.parse_qs(parsed.query)
                batch_id = (qs.get("batch_id") or [None])[0]
                actor = (qs.get("actor") or [None])[0]
                self._send_json(HTTPStatus.OK, state.get_inbox_snapshot(batch_id=batch_id, actor=actor))
                return
            if path == "/api/batches":
                self._send_json(HTTPStatus.OK, state.list_batches_snapshot())
                return
            if path == "/api/waves":
                self._send_json(HTTPStatus.OK, state.list_waves_snapshot())
                return
            if path.startswith("/api/batches/"):
                bid = path[len("/api/batches/") :].strip("/")
                try:
                    self._send_json(HTTPStatus.OK, state.get_batch_snapshot(bid))
                except KeyError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown route: {path}"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._check_request_origin_and_host(require_json_ct=True):
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            if path == "/api/review/session":
                try:
                    body = self._read_json_body()
                except (json.JSONDecodeError, ValueError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                raw_tok = (
                    str(body.get("token") or "").strip()
                    or str(self.headers.get("X-Witness-Review-Token") or "").strip()
                )
                rtok = resolve_review_token(state.store, raw_tok, touch=True)
                if rtok is None:
                    self._send_json(
                        HTTPStatus.UNAUTHORIZED,
                        {"error": "Invalid, expired, or revoked review token"},
                    )
                    return
                cookie_val = f"witness_review_token={rtok.token}; HttpOnly; SameSite=Lax; Path=/"
                self._send_json(
                    HTTPStatus.OK,
                    self._review_context_payload(rtok),
                    cookies=[cookie_val],
                )
                return

            if path == "/api/review/logout":
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True},
                    cookies=["witness_review_token=; Max-Age=0; HttpOnly; SameSite=Lax; Path=/"],
                )
                return

            has_tok, rtok = self._require_scoped_token(parsed)
            if has_tok and rtok is None:
                return
            if not has_tok and not self._check_owner_token():
                return

            try:
                body = self._read_json_body()
            except (json.JSONDecodeError, ValueError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            if path == "/api/review/probe":
                sid = str(body.get("session_id") or "").strip()
                if not sid:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing session_id"})
                    return
                raw_sess = state.get_session(sid)
                if not isinstance(raw_sess, SessionRecord):
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown session: {sid}"})
                    return
                if has_tok and rtok is not None and not token_allows_session(rtok, raw_sess):
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "Session outside scoped review link"})
                    return
                if raw_sess.current_spec is None:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Session has no active draft specification to probe"})
                    return
                inputs = body.get("inputs")
                if not isinstance(inputs, dict):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "inputs must be a JSON object"})
                    return
                expected_out = body.get("expected_output")
                if isinstance(expected_out, str) and not expected_out.strip():
                    expected_out = None
                try:
                    from witness.probe import probe_draft_spec

                    probe_res = probe_draft_spec(
                        raw_sess.current_spec,
                        inputs,
                        expected_output=expected_out,
                    )
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, probe_res.to_dict())
                return

            if has_tok and rtok is not None:
                if path.startswith("/api/sessions/"):
                    parts = [p for p in path[len("/api/sessions/") :].split("/") if p]
                    if len(parts) == 2:
                        sid, action = parts
                        raw_sess = state.get_session(sid)
                        if not isinstance(raw_sess, SessionRecord):
                            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown session: {sid}"})
                            return
                        if not token_allows_session(rtok, raw_sess):
                            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Session outside scoped review link"})
                            return
                        forced_actor = rtok.respondent.id
                        try:
                            if action == "decisions":
                                decisions = body.get("decisions")
                                if not isinstance(decisions, list):
                                    raise ValueError("decisions must be a list")
                                updated = state.submit_decisions(
                                    sid,
                                    decisions,
                                    allow_partial=bool(body.get("allow_partial", False)),
                                    actor=forced_actor,
                                )
                                assert isinstance(updated, SessionRecord)
                                self._send_json(HTTPStatus.OK, scope_session_snapshot_for_token(updated, rtok))
                                return
                            if action == "ambiguities":
                                answers = body.get("answers")
                                if not isinstance(answers, dict):
                                    raise ValueError("answers must be an object")
                                updated = state.submit_ambiguities(sid, answers, actor=forced_actor)
                                assert isinstance(updated, SessionRecord)
                                self._send_json(HTTPStatus.OK, scope_session_snapshot_for_token(updated, rtok))
                                return
                            if action == "ratify":
                                updated = state.ratify_session(
                                    sid,
                                    approve=bool(body.get("approve", False)),
                                    note=str(body["note"]) if body.get("note") is not None else None,
                                    actor=forced_actor,
                                )
                                self._send_json(HTTPStatus.OK, scope_session_snapshot_for_token(updated, rtok))
                                return
                            if action == "resolve":
                                if not rtok.can_resolve_conflicts:
                                    self._send_json(
                                        HTTPStatus.FORBIDDEN,
                                        {"error": "Scoped review link cannot resolve conflicts"},
                                    )
                                    return
                                resolutions = body.get("resolutions")
                                if not isinstance(resolutions, list):
                                    raise ValueError("resolutions must be a list")
                                updated = state.resolve_session_conflicts(sid, resolutions, actor=forced_actor)
                                self._send_json(HTTPStatus.OK, scope_session_snapshot_for_token(updated, rtok))
                                return
                        except PermissionError as exc:
                            self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
                            return
                        except KeyError as exc:
                            self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                            return
                        except ValueError as exc:
                            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                            return

                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "Admin endpoint not accessible with a scoped review link"},
                )
                return

            if path == "/api/review/tokens":
                raw_resp = body.get("respondent") or body.get("actor")
                if not raw_resp:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing respondent or actor"})
                    return
                try:
                    resp = parse_respondent_spec(raw_resp)
                    if body.get("role"):
                        resp = Respondent(
                            id=resp.id,
                            role=str(body["role"]).strip(),
                            display_name=resp.display_name or resp.id,
                            categories=list(resp.categories),
                        )
                    if body.get("categories"):
                        cats = body["categories"]
                        cat_list = (
                            [c.strip() for c in cats.split(",") if c.strip()]
                            if isinstance(cats, str)
                            else [str(c) for c in cats]
                        )
                        resp = Respondent(
                            id=resp.id,
                            role=resp.role,
                            display_name=resp.display_name or resp.id,
                            categories=cat_list,
                        )
                    sids = body.get("session_ids") or ([body["session_id"]] if body.get("session_id") else [])
                    raw_exp = body.get("expires_days", 7.0)
                    expires_days = float(raw_exp) if raw_exp not in (None, "", 0, "0") else None
                    blind_votes = bool(body.get("blind_votes", True))
                    tok_label = str(body["label"]).strip() if body.get("label") else None
                    created = create_review_token(
                        state.store,
                        resp,
                        batch_id=body.get("batch_id") or None,
                        session_ids=[str(s) for s in sids if s],
                        can_resolve_conflicts=bool(body.get("can_resolve_conflicts", False)),
                        expires_days=expires_days,
                        blind_votes=blind_votes,
                        label=tok_label,
                    )
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                host_hdr = self.headers.get("Host")
                if host_hdr and ":" in host_hdr:
                    h_name, h_port = host_hdr.rsplit(":", 1)
                    try:
                        url = format_review_url(created.token, host=h_name, port=int(h_port))
                    except ValueError:
                        url = format_review_url(created.token)
                elif host_hdr:
                    url = f"http://{host_hdr}/review?token={created.token}"
                else:
                    url = format_review_url(created.token)
                self._send_json(HTTPStatus.CREATED, {**created.to_dict(), "url": url})
                return

            if path.startswith("/api/review/tokens/"):
                parts = [p for p in path[len("/api/review/tokens/") :].split("/") if p]
                if len(parts) == 2 and parts[1] == "revoke":
                    ok = revoke_review_token(state.store, parts[0])
                    if not ok:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown review token: {parts[0]}"})
                        return
                    self._send_json(HTTPStatus.OK, {"revoked": True, "token": parts[0]})
                    return

            if path == "/api/review/import":
                pkt = body.get("packet") if isinstance(body.get("packet"), dict) else body
                actor = body.get("actor")
                try:
                    res = state.import_packet_action(pkt, actor=str(actor) if actor else None)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, res)
                return

            if path == "/api/waves/submit":
                try:
                    w = state.submit_wave_action(body)
                except KeyError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                    return
                except (ValueError, RuntimeError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.CREATED, w)
                return

            if path == "/api/waves/collect":
                try:
                    res = state.collect_wave_action(None)
                except (ValueError, RuntimeError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, res)
                return

            if path.startswith("/api/waves/"):
                parts = [p for p in path[len("/api/waves/") :].split("/") if p]
                if len(parts) == 2:
                    wid, action = parts
                    try:
                        if action == "collect":
                            self._send_json(HTTPStatus.OK, state.collect_wave_action(wid))
                            return
                        if action == "cancel":
                            self._send_json(HTTPStatus.OK, state.cancel_wave_action(wid))
                            return
                    except KeyError as exc:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                        return
                    except (ValueError, RuntimeError) as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                        return

            if path == "/api/repo/verify":
                self._send_json(HTTPStatus.OK, state.run_repo_verify())
                return

            if path == "/api/repo/build":
                dfy_path = str(body.get("dfy_path") or "").strip()
                target = str(body.get("target") or "py").strip()
                if not dfy_path:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing dfy_path"})
                    return
                try:
                    res = state.build_function(dfy_path, target)
                except PermissionError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
                    return
                except FileNotFoundError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                    return
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                status = HTTPStatus.OK if res.get("success") else HTTPStatus.UNPROCESSABLE_ENTITY
                self._send_json(status, res)
                return

            if path == "/api/triage":
                req = str(body.get("requirement") or "").strip()
                if not req:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing requirement"})
                    return
                try:
                    triage_res = state.run_triage_action(req, provider=body.get("provider"))
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, triage_res)
                return

            if path == "/api/batches":
                try:
                    batch_snap = state.create_batch_action(body)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.CREATED, batch_snap)
                return

            if path == "/api/batches/run":
                prove_only = bool(body.get("prove_only", False))
                self._send_json(HTTPStatus.OK, state.run_batch_action(prove_only=prove_only))
                return

            if path.startswith("/api/batches/"):
                parts = [p for p in path[len("/api/batches/") :].split("/") if p]
                if len(parts) == 2 and parts[1] == "run":
                    try:
                        snap = state.run_batch_action(
                            parts[0], prove_only=bool(body.get("prove_only", False))
                        )
                    except KeyError as exc:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                        return
                    self._send_json(HTTPStatus.OK, snap)
                    return

            if path == "/api/sessions":
                try:
                    sess = state.start_session(body)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.CREATED, sess.snapshot())
                return

            if path.startswith("/api/sessions/"):
                parts = [p for p in path[len("/api/sessions/") :].split("/") if p]
                if len(parts) == 2:
                    sid, action = parts
                    actor = body.get("actor")
                    try:
                        if action == "decisions":
                            decisions = body.get("decisions")
                            if not isinstance(decisions, list):
                                raise ValueError("decisions must be a list")
                            allow_partial = bool(body.get("allow_partial", False))
                            sess = state.submit_decisions(
                                sid,
                                decisions,
                                allow_partial=allow_partial,
                                actor=str(actor) if actor else None,
                            )
                            self._send_json(
                                HTTPStatus.OK,
                                sess.snapshot(actor_id=str(actor)) if isinstance(sess, SessionRecord) and actor else sess.snapshot(),
                            )
                            return
                        if action == "ambiguities":
                            answers = body.get("answers")
                            if not isinstance(answers, dict):
                                raise ValueError("answers must be an object")
                            sess = state.submit_ambiguities(
                                sid,
                                answers,
                                actor=str(actor) if actor else None,
                            )
                            self._send_json(HTTPStatus.OK, sess.snapshot())
                            return
                        if action == "ratify":
                            approve = bool(body.get("approve", False))
                            note = body.get("note")
                            sess = state.ratify_session(
                                sid,
                                approve=approve,
                                note=str(note) if note is not None else None,
                                actor=str(actor) if actor else None,
                            )
                            self._send_json(HTTPStatus.OK, sess.snapshot())
                            return
                        if action == "resolve":
                            resolutions = body.get("resolutions")
                            if not isinstance(resolutions, list):
                                raise ValueError("resolutions must be a list")
                            sess = state.resolve_session_conflicts(
                                sid,
                                resolutions,
                                actor=str(actor) if actor else None,
                            )
                            self._send_json(
                                HTTPStatus.OK,
                                sess.snapshot(actor_id=str(actor)) if actor else sess.snapshot(),
                            )
                            return
                        if action == "retry":
                            sess = state.retry_session(sid)
                            self._send_json(HTTPStatus.OK, sess.snapshot())
                            return
                        if action == "cancel":
                            sess = state.cancel_session(sid)
                            self._send_json(HTTPStatus.OK, sess.snapshot())
                            return
                    except PermissionError as exc:
                        self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
                        return
                    except KeyError as exc:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                        return
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                        return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown route: {path}"})

    return WitnessUIHandler


def create_server(
    repo_root: Path,
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    manifest_path: Path | None = None,
    state: WitnessUIState | None = None,
    owner_token: str | None = None,
) -> tuple[ThreadingHTTPServer, WitnessUIState]:
    ui_state = state or WitnessUIState(repo_root, manifest_path=manifest_path)
    handler = make_handler(ui_state, owner_token=owner_token)
    server = ThreadingHTTPServer((host, port), handler)
    return server, ui_state


def serve_ui(
    repo_root: Path,
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    open_browser: bool = True,
    manifest_path: Path | None = None,
) -> int:
    load_env()
    owner_token = None if os.environ.get("WITNESS_UI_NO_AUTH") == "1" else secrets.token_urlsafe(24)
    server, ui_state = create_server(
        repo_root,
        host=host,
        port=port,
        manifest_path=manifest_path,
        owner_token=owner_token,
    )
    actual_host, actual_port = server.server_address[:2]
    url = f"http://{actual_host}:{actual_port}"
    if owner_token:
        url = f"{url}/?token={owner_token}"
    print(f"Witness UI listening at {url}  (repo: {Path(repo_root).resolve()})")
    print("Press Ctrl+C to stop.")
    if open_browser:
        threading.Timer(0.35, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping Witness UI...")
    finally:
        ui_state.shutdown()
        server.server_close()
    return 0
