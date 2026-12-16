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

from witness.build import SUPPORTED_TARGETS, BuildResult, build_verified, format_js_import_path
from witness.confirm import ConfirmationResult, Decision, _log_decision, render_finding
from witness.converge import DEFAULT_MAX_ROUNDS, ConvergenceResult, converge_spec
from witness.critique import Finding
from witness.draft import DraftSpec
from witness.envfile import load_env
from witness.implement import ImplementResult, implement_and_verify
from witness.lock import lock_spec, write_locked_spec
from witness.manifest import RepoManifest, discover_manifest
from witness.ontology import OntologyModel
from witness.repo_verify import (
    RepoVerifyReport,
    render_markdown_summary,
    topological_order,
    verify_repo,
)
from witness.sanity_gate import DEFAULT_DAFNY_PATH
from witness.syntax_gate import SyntaxCheckResult
from witness.testgen import generate_boundary_tests

STATIC_DIR = Path(__file__).resolve().parent / "ui_static"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 7860

_ALLOWED_STATIC = {
    "index.html": "text/html; charset=utf-8",
    "app.css": "text/css; charset=utf-8",
    "app.js": "application/javascript; charset=utf-8",
    "favicon.svg": "image/svg+xml",
}

_ALLOWED_INSPECT_EXTS = {
    ".dfy", ".json", ".py", ".mjs", ".js", ".cjs", ".ts", ".toml", ".md",
    ".go", ".mod", ".rs", ".h", ".cs", ".csproj",
}


def _to_snake_case(name: str) -> str:
    import re

    s = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s).lower()


def _to_camel_case(name: str) -> str:
    return name[:1].lower() + name[1:] if name else name


def _rel_display(path: Path | None, repo_root: Path) -> str | None:
    if path is None:
        return None
    try:
        return path.resolve().relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        return str(path)


def _format_import_snippet(res: BuildResult, repo_root: Path) -> str:
    if res.wrapper_path is None:
        return ""
    rel = _rel_display(res.wrapper_path, repo_root) or str(res.wrapper_path)
    art = _rel_display(res.artifact_dir, repo_root) or str(res.artifact_dir)
    if res.target in ("js", "ts"):
        camel = _to_camel_case(res.method_name)
        return f'import {{ {camel} }} from "{format_js_import_path(res.wrapper_path, repo_root)}";'
    if res.target == "rs":
        snake = _to_snake_case(res.method_name)
        return f'witness_{snake} = {{ path = "{art}" }}\n// Rust: witness_{snake}::{snake}(...)'
    if res.target == "go":
        snake = _to_snake_case(res.method_name)
        return f'// Go module: {art}\n// import {snake.replace("_", "")} "witness/verified/{snake}"'
    if res.target == "cs":
        return f"// .NET library: {art}\nusing Witness.Verified;\n{res.method_name}Verified.{res.method_name}(...);"
    if res.target == "java":
        camel = _to_camel_case(res.method_name)
        return f"// Java 17+ project: {art}\nimport witness.verified.{res.method_name};\n{res.method_name}.{camel}(...);"
    mod_name = res.wrapper_path.stem
    parent_name = res.out_dir.name
    return f"from {parent_name}.{mod_name} import {mod_name}"


def _serialize_spec_summary(spec: DraftSpec) -> dict[str, Any]:
    params_str = ", ".join(
        f"{p['name']}: {p['type']}" if isinstance(p, dict) else f"{p[0]}: {p[1]}"
        for p in spec.parameters
    )
    sig = f"{spec.method_name}({params_str}) -> {spec.return_name}: {spec.return_type}"
    return {
        "method_name": spec.method_name,
        "signature": sig,
        "requires_count": len(spec.requires),
        "ensures_count": len(spec.ensures),
        "datatypes": [dt["name"] if isinstance(dt, dict) else dt[0] for dt in spec.datatypes],
        "raw_dfy": spec.to_dafny(),
    }


def _serialize_finding(index: int, spec: DraftSpec, f: Finding) -> dict[str, Any]:
    call_args = ", ".join(f"{k}={v}" for k, v in f.inputs.items())
    if f.output:
        headline = f"Calling {spec.method_name}({call_args}) returns {f.output}"
        question = "Does this match your intent?"
    else:
        headline = f"For {spec.method_name}({call_args})"
        question = "Is this assumption correct?"
    detail = f.gate_detail or ""
    source = (
        "symbolic"
        if ("symbolic" in detail.lower() or "symbolic" in (f.spec_justification or "").lower())
        else ("scope" if f.category.upper() == "C" else "concrete")
    )
    return {
        "index": index,
        "category": f.category,
        "source": source,
        "headline": headline,
        "question": question,
        "human_concern": f.human_concern,
        "inputs": dict(f.inputs),
        "output": f.output,
        "gate_detail": detail,
        "prompt_text": render_finding(spec, f),
    }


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


class WitnessUIState:
    """In-memory controller backing the local Witness HTTP UI."""

    def __init__(
        self,
        repo_root: Path,
        *,
        manifest_path: Path | None = None,
        converge_fn: Callable[..., ConvergenceResult] = converge_spec,
        implement_fn: Callable[..., ImplementResult] = implement_and_verify,
        verify_repo_fn: Callable[[RepoManifest], RepoVerifyReport] = verify_repo,
        build_fn: Callable[..., BuildResult] = build_verified,
        testgen_fn: Callable[..., Any] = generate_boundary_tests,
    ) -> None:
        self.repo_root = Path(repo_root).resolve()
        self.manifest_path = manifest_path
        self._converge_fn = converge_fn
        self._implement_fn = implement_fn
        self._verify_repo_fn = verify_repo_fn
        self._build_fn = build_fn
        self._testgen_fn = testgen_fn

        self._lock = threading.Lock()
        self._sessions: dict[str, InterviewSession] = {}
        self._last_repo_report: RepoVerifyReport | None = None
        self._last_repo_markdown: str | None = None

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
        res = self._build_fn(resolved, target=target, out_dir=out_dir)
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
            sessions = sorted(self._sessions.values(), key=lambda s: s.created_at, reverse=True)
        return [s.summary() for s in sessions]

    def get_session(self, session_id: str) -> InterviewSession | None:
        with self._lock:
            return self._sessions.get(session_id)

    def start_session(self, payload: dict[str, Any]) -> InterviewSession:
        requirement = str(payload.get("requirement") or "").strip()
        if not requirement:
            raise ValueError("requirement must be a non-empty string")
        critique_mode = str(payload.get("critique_mode") or "hybrid")
        if critique_mode not in ("concrete", "symbolic", "hybrid"):
            raise ValueError(f"Unsupported critique_mode: {critique_mode!r}")
        max_rounds = int(payload.get("max_rounds") or DEFAULT_MAX_ROUNDS)
        if not (1 <= max_rounds <= 6):
            raise ValueError("max_rounds must be between 1 and 6")
        two_step = bool(payload.get("two_step", False))
        export_tests = bool(payload.get("export_tests", True))
        raw_targets = payload.get("build_targets")
        if raw_targets is None:
            build_targets = ["py"]
        else:
            build_targets = [str(t) for t in raw_targets if str(t) in SUPPORTED_TARGETS]
        provider = payload.get("provider") or None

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

    def submit_ambiguities(self, session_id: str, answers: dict[str, str]) -> InterviewSession:
        session = self.get_session(session_id)
        if session is None:
            raise KeyError(f"Unknown session: {session_id}")
        with session._lock:
            if session.status != "awaiting_ambiguities":
                raise ValueError(f"Session is not awaiting ambiguity answers (status={session.status})")
            session._submitted_ambiguities = {str(k): str(v) for k, v in answers.items()}
            session.pending_ambiguities = []
            session.status = "running"
            session.stage_message = "Clarifications received — synthesizing formal contract..."
            session._ambiguity_event.set()
        return session

    def submit_decisions(self, session_id: str, decisions_payload: list[dict[str, Any]]) -> InterviewSession:
        session = self.get_session(session_id)
        if session is None:
            raise KeyError(f"Unknown session: {session_id}")
        with session._lock:
            if session.status != "awaiting_confirmation":
                raise ValueError(f"Session is not awaiting confirmation (status={session.status})")
            expected = len(session.pending_findings)
            if len(decisions_payload) != expected:
                raise ValueError(f"Expected {expected} decision(s), got {len(decisions_payload)}")
            session._submitted_decisions = decisions_payload
            session.pending_findings = []
            session.status = "running"
            session.stage_message = "Decisions received — processing round..."
            session._decision_event.set()
        return session

    def cancel_session(self, session_id: str) -> InterviewSession:
        session = self.get_session(session_id)
        if session is None:
            raise KeyError(f"Unknown session: {session_id}")
        with session._lock:
            session._cancelled = True
            session.status = "cancelled"
            session.pending_ambiguities = []
            session.pending_findings = []
            session.stage_message = "Session cancelled by user."
            session._ambiguity_event.set()
            session._decision_event.set()
        return session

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
            impl_res = self._implement_fn(spec, provider=session.provider)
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
                tg = self._testgen_fn(dfy_path, method_name=spec.method_name, out_path=tg_out)
                if getattr(tg, "success", False):
                    test_path = tg.out_path
                    session.add_event(f"Exported boundary tests -> {_rel_display(test_path, self.repo_root)}", kind="success")

            exports_payload: list[dict[str, Any]] = []
            for target in session.build_targets:
                session.add_event(f"Compiling verified {target.upper()} library artifact...")
                b_res = self._build_fn(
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

        def _send_json(self, status: int, payload: Any) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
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

        def do_GET(self) -> None:  # noqa: N802
            if not self._check_request_origin_and_host(require_json_ct=False):
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            if path in ("/", "/index.html"):
                extra: list[tuple[str, str]] | None = None
                if owner_token:
                    qs = urllib.parse.parse_qs(parsed.query)
                    qtok = (qs.get("token") or [""])[0].strip()
                    if qtok and hmac.compare_digest(qtok, owner_token):
                        extra = [
                            ("Set-Cookie", f"witness_owner_token={owner_token}; HttpOnly; SameSite=Strict; Path=/"),
                        ]
                self._send_static("index.html", extra_headers=extra)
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
            if path.startswith("/api/") and not self._check_owner_token():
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
                sess = state.get_session(sid)
                if sess is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown session: {sid}"})
                    return
                self._send_json(HTTPStatus.OK, sess.snapshot())
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown route: {path}"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._check_request_origin_and_host(require_json_ct=True):
                return
            if not self._check_owner_token():
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            try:
                body = self._read_json_body()
            except (json.JSONDecodeError, ValueError) as exc:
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
                    try:
                        if action == "decisions":
                            decisions = body.get("decisions")
                            if not isinstance(decisions, list):
                                raise ValueError("decisions must be a list")
                            sess = state.submit_decisions(sid, decisions)
                            self._send_json(HTTPStatus.OK, sess.snapshot())
                            return
                        if action == "ambiguities":
                            answers = body.get("answers")
                            if not isinstance(answers, dict):
                                raise ValueError("answers must be an object")
                            sess = state.submit_ambiguities(sid, answers)
                            self._send_json(HTTPStatus.OK, sess.snapshot())
                            return
                        if action == "cancel":
                            sess = state.cancel_session(sid)
                            self._send_json(HTTPStatus.OK, sess.snapshot())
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
    server, _ = create_server(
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
        server.server_close()
    return 0
