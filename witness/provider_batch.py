"""Phase 4 async Provider Batch API waves (Gemini & Anthropic 50%-off batching).

Orchestrates bulk overnight/background Stage [1] (draft), Stage [2] (critique),
and Stage [6] (proof implementation) waves without changing Witness's local
formal-guarantee boundary:
  - LLMs run in discounted asynchronous cloud batch jobs (`google.genai` Batches
    or Anthropic Message Batches).
  - Every deterministic Dafny/Z3 check (`check_draft_syntax`, `check_constraints`,
    `verify_finding`, `execute_symbolic_attack`, `check_anti_cheat`, and
    `dafny verify`) still executes locally inside Witness when the wave is
    collected.
  - Human review gates (`STATUS_AWAITING_CONFIRMATION`,
    `STATUS_AWAITING_RATIFICATION`, `STATUS_CONFLICT_RESOLUTION`) are never
    bypassed.
"""

from __future__ import annotations

import os
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Protocol

from witness.batch import pick_next_work_items
from witness.build import BuildResult
from witness.converge import (
    check_constraints,
    format_feedback_constraints,
    format_prior_decisions_for_critic,
)
from witness.critique import DEFAULT_MODEL as STAGE2_DEFAULT_MODEL
from witness.critique import Finding, _findings_from_data, build_critique_request, verify_finding
from witness.draft import DEFAULT_MODEL as STAGE1_DEFAULT_MODEL
from witness.draft import DraftSpec, _draft_spec_from_data, build_draft_request
from witness.envfile import load_env
from witness.implement import (
    DEFAULT_MAX_ATTEMPTS,
    DEFAULT_MODEL as STAGE6_DEFAULT_MODEL,
    _verify_text,
    assemble_dafny,
    build_implement_request,
)
from witness.llm import (
    StructuredRequest,
    build_anthropic_message_params,
    build_gemini_generate_config,
    build_provider_client,
    parse_anthropic_structured_response,
    parse_gemini_structured_response,
    resolve_stage_config,
)
from witness.sanity_gate import check_anti_cheat
from witness.symbolic_critique import (
    AttackExecutionResult,
    SymbolicAttack,
    attacks_from_data,
    build_symbolic_critique_request,
    execute_symbolic_attack,
)
from witness.syntax_gate import DEFAULT_MAX_DRAFT_ATTEMPTS, SyntaxCheckResult, check_draft_syntax
from witness.session import (
    STATUS_BATCH_WAITING,
    STATUS_FAILED,
    STATUS_LOCKED,
    STATUS_QUEUED,
    STATUS_READY_FOR_CRITIQUE,
    ProviderWaveRecord,
    SessionRecord,
    SessionStore,
    compute_spec_hash,
    finalize_critique_findings,
    finalize_verified_implementation,
    serialize_spec_summary,
)

SUPPORTED_BATCH_PROVIDERS = ("gemini", "anthropic")
SUPPORTED_WAVE_STAGES = ("auto", "stage1_draft", "stage2_critique", "stage6_prove")


@dataclass(frozen=True)
class ProviderBatchItem:
    custom_id: str
    session_id: str
    kind: str  # "stage1_draft" | "stage2_symbolic" | "stage2_concrete" | "stage6_prove"
    request: StructuredRequest


@dataclass(frozen=True)
class ProviderBatchSubmission:
    job_id: str
    provider_state: str | None = None


@dataclass(frozen=True)
class ProviderBatchPollResult:
    status: str  # "submitted" | "running" | "succeeded" | "failed" | "cancelled"
    provider_state: str | None = None
    results: dict[str, dict[str, Any]] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)
    raw_error: str | None = None


class ProviderBatchBackend(Protocol):
    provider: str

    def submit(self, items: list[ProviderBatchItem], *, display_name: str) -> ProviderBatchSubmission: ...

    def poll(self, job_id: str, items: list[ProviderBatchItem]) -> ProviderBatchPollResult: ...

    def cancel(self, job_id: str) -> None: ...


class GeminiBatchBackend:
    """Google Gemini Developer API Batch backend (`client.batches.*`)."""

    provider = "gemini"

    def __init__(self, client: Any = None) -> None:
        self._client = client

    def _get_client(self) -> Any:
        if self._client is None:
            self._client = build_provider_client("gemini")
        return self._client

    def submit(self, items: list[ProviderBatchItem], *, display_name: str) -> ProviderBatchSubmission:
        from google.genai import types

        if not items:
            raise ValueError("Cannot submit an empty Gemini batch wave")
        client = self._get_client()
        model = items[0].request.model
        inlined_requests = [
            types.InlinedRequest(
                contents=it.request.user_content,
                config=types.GenerateContentConfig(**build_gemini_generate_config(it.request)),
                metadata={"custom_id": it.custom_id},
            )
            for it in items
        ]
        job = client.batches.create(
            model=model,
            src=inlined_requests,
            config=types.CreateBatchJobConfig(display_name=display_name),
        )
        job_name = str(getattr(job, "name", "") or "")
        if not job_name:
            raise RuntimeError("Gemini Batch API returned job without `name`")
        state = str(getattr(job, "state", "") or "")
        return ProviderBatchSubmission(job_id=job_name, provider_state=state)

    def poll(self, job_id: str, items: list[ProviderBatchItem]) -> ProviderBatchPollResult:
        client = self._get_client()
        job = client.batches.get(name=job_id)
        raw_state = str(getattr(job, "state", "") or "")
        state_upper = raw_state.upper()

        if any(s in state_upper for s in ("QUEUED", "PENDING", "UNSPECIFIED")):
            return ProviderBatchPollResult(status="submitted", provider_state=raw_state)
        if any(s in state_upper for s in ("RUNNING", "UPDATING")):
            return ProviderBatchPollResult(status="running", provider_state=raw_state)
        if "CANCEL" in state_upper:
            return ProviderBatchPollResult(status="cancelled", provider_state=raw_state)
        if any(s in state_upper for s in ("FAILED", "EXPIRED")):
            err = getattr(job, "error", None)
            return ProviderBatchPollResult(
                status="failed",
                provider_state=raw_state,
                raw_error=str(err) if err else raw_state,
            )

        by_cid = {it.custom_id: it for it in items}
        dest = getattr(job, "dest", None)
        inlined = getattr(dest, "inlined_responses", None) or []
        results: dict[str, dict[str, Any]] = {}
        errors: dict[str, str] = {}

        for idx, resp in enumerate(inlined):
            meta = getattr(resp, "metadata", None) or {}
            cid = meta.get("custom_id") if isinstance(meta, dict) else None
            if not cid and idx < len(items):
                cid = items[idx].custom_id
            if not cid or cid not in by_cid:
                continue

            item_err = getattr(resp, "error", None)
            if item_err:
                errors[cid] = str(item_err)
                continue

            raw_resp = getattr(resp, "response", None)
            if raw_resp is None:
                errors[cid] = "Empty response in Gemini batch output"
                continue
            try:
                results[cid] = parse_gemini_structured_response(raw_resp, by_cid[cid].request)
            except Exception as exc:
                errors[cid] = str(exc)

        for it in items:
            if it.custom_id not in results and it.custom_id not in errors:
                errors[it.custom_id] = "Missing response from Gemini batch job"

        return ProviderBatchPollResult(
            status="succeeded",
            provider_state=raw_state,
            results=results,
            errors=errors,
        )

    def cancel(self, job_id: str) -> None:
        self._get_client().batches.cancel(name=job_id)


class AnthropicBatchBackend:
    """Anthropic Message Batches API backend (`client.messages.batches.*`)."""

    provider = "anthropic"

    def __init__(self, client: Any = None) -> None:
        self._client = client

    def _get_client(self) -> Any:
        if self._client is None:
            self._client = build_provider_client("anthropic")
        return self._client

    def submit(self, items: list[ProviderBatchItem], *, display_name: str) -> ProviderBatchSubmission:
        if not items:
            raise ValueError("Cannot submit an empty Anthropic batch wave")
        client = self._get_client()
        requests = [
            {
                "custom_id": it.custom_id,
                "params": build_anthropic_message_params(it.request),
            }
            for it in items
        ]
        batch = client.messages.batches.create(requests=requests)
        batch_id = str(getattr(batch, "id", "") or "")
        if not batch_id:
            raise RuntimeError("Anthropic Message Batches returned batch without `id`")
        proc_status = str(getattr(batch, "processing_status", "") or "")
        return ProviderBatchSubmission(job_id=batch_id, provider_state=proc_status)

    def poll(self, job_id: str, items: list[ProviderBatchItem]) -> ProviderBatchPollResult:
        client = self._get_client()
        batch = client.messages.batches.retrieve(job_id)
        proc_status = str(getattr(batch, "processing_status", "") or "").lower()
        if proc_status in ("in_progress", "canceling", "cancelling", ""):
            return ProviderBatchPollResult(status="running", provider_state=proc_status)

        by_cid = {it.custom_id: it for it in items}
        results: dict[str, dict[str, Any]] = {}
        errors: dict[str, str] = {}

        for entry in client.messages.batches.results(job_id):
            cid = str(getattr(entry, "custom_id", "") or "")
            if cid not in by_cid:
                continue
            res_obj = getattr(entry, "result", None)
            rtype = str(getattr(res_obj, "type", "") or "").lower()
            if rtype == "succeeded":
                msg = getattr(res_obj, "message", None)
                try:
                    results[cid] = parse_anthropic_structured_response(msg, by_cid[cid].request.tool_name)
                except Exception as exc:
                    errors[cid] = str(exc)
            else:
                err_obj = getattr(res_obj, "error", None)
                errors[cid] = f"{rtype or 'error'}: {err_obj}" if err_obj else (rtype or "batch item error")

        for it in items:
            if it.custom_id not in results and it.custom_id not in errors:
                errors[it.custom_id] = "Missing response from Anthropic message batch"

        if not results and errors and all(v.startswith("canceled") for v in errors.values()):
            return ProviderBatchPollResult(
                status="cancelled",
                provider_state=proc_status,
                errors=errors,
            )

        return ProviderBatchPollResult(
            status="succeeded",
            provider_state=proc_status,
            results=results,
            errors=errors,
        )

    def cancel(self, job_id: str) -> None:
        self._get_client().messages.batches.cancel(job_id)


def resolve_batch_provider(explicit: str | None = None) -> str:
    """Determine which cloud batch provider to use (`gemini` or `anthropic`)."""
    if explicit is not None:
        clean = explicit.strip().lower()
        if clean not in SUPPORTED_BATCH_PROVIDERS:
            raise ValueError(
                f"Provider Batch API waves support {' or '.join(SUPPORTED_BATCH_PROVIDERS)}, got {explicit!r}. "
                "Local/sync execution uses `witness batch run`."
            )
        return clean

    env_batch = os.environ.get("WITNESS_BATCH_PROVIDER", "").strip().lower()
    if env_batch in SUPPORTED_BATCH_PROVIDERS:
        return env_batch

    env_def = os.environ.get("WITNESS_DEFAULT_PROVIDER", "").strip().lower()
    if env_def in SUPPORTED_BATCH_PROVIDERS:
        return env_def

    if os.environ.get("GOOGLE_API_KEY", "").strip() or os.environ.get("GEMINI_API_KEY", "").strip():
        return "gemini"
    if os.environ.get("ANTHROPIC_API_KEY", "").strip():
        return "anthropic"
    return "gemini"


def resolve_batch_backend(
    provider: str,
    *,
    client: Any = None,
    backend_impl: ProviderBatchBackend | None = None,
) -> ProviderBatchBackend:
    if backend_impl is not None:
        return backend_impl
    norm = resolve_batch_provider(provider)
    if norm == "gemini":
        return GeminiBatchBackend(client=client)
    return AnthropicBatchBackend(client=client)


def _load_repo_env_if_live(store: SessionStore, *, has_injected: bool) -> None:
    if has_injected:
        return
    repo_env = store.repo_root / ".env"
    if repo_env.exists():
        load_env(repo_env)
    else:
        load_env()


def _detect_auto_stage(
    store: SessionStore,
    *,
    batch_id: str | None = None,
) -> str:
    """Pick the next runnable cloud wave stage, prioritizing human-gate completion first."""
    sessions = store.list_sessions(batch_id=batch_id)
    if any(s.status == STATUS_READY_FOR_CRITIQUE and s.current_spec is not None for s in sessions):
        return "stage2_critique"
    if any(
        s.status == STATUS_QUEUED and not (s.two_step and s.locked_ontology is None)
        for s in sessions
    ):
        return "stage1_draft"
    if any(s.status == STATUS_LOCKED and s.auto_prove and s.current_spec is not None for s in sessions):
        return "stage6_prove"
    raise ValueError(
        "No sessions are eligible for a cloud batch wave "
        "(need `queued`, `ready_for_critique`, or `locked` with auto_prove=True)."
    )


def _stage_number_for_wave(stage: str) -> int:
    if stage == "stage1_draft":
        return 1
    if stage == "stage2_critique":
        return 2
    if stage == "stage6_prove":
        return 6
    raise ValueError(f"Unsupported wave stage: {stage!r}")


def _resolve_wave_model(provider: str, stage: str, explicit_model: str | None) -> str:
    stage_num = _stage_number_for_wave(stage)
    default_map = {
        1: STAGE1_DEFAULT_MODEL,
        2: STAGE2_DEFAULT_MODEL,
        6: STAGE6_DEFAULT_MODEL,
    }
    cfg = resolve_stage_config(
        stage_num,
        model=explicit_model,
        provider=provider,
        default_model=default_map[stage_num],
        load_dotenv=False,
        auto_detect_key=False,
    )
    return cfg.model


def _build_wave_items_for_sessions(
    sessions: list[SessionRecord],
    *,
    stage: str,
    provider: str,
    model: str,
) -> tuple[list[ProviderBatchItem], list[dict[str, Any]], list[SessionRecord]]:
    batch_items: list[ProviderBatchItem] = []
    meta_items: list[dict[str, Any]] = []
    included_sessions: list[SessionRecord] = []

    for sess in sessions:
        if stage == "stage1_draft":
            if sess.two_step and sess.locked_ontology is None:
                continue
            target_round = sess.current_round if sess.draft_attempt > 0 else (sess.current_round + 1)
            if target_round > sess.max_rounds:
                continue
            prior_spec = (
                sess.current_spec if (sess.accepted_decisions or sess.rejected_decisions) else None
            )
            feedback = (
                format_feedback_constraints(
                    prior_spec,
                    sess.accepted_decisions,
                    sess.rejected_decisions,
                    backend=sess.backend,
                )
                if (sess.accepted_decisions or sess.rejected_decisions)
                else None
            )
            req = build_draft_request(
                sess.requirement,
                model=model,
                previous_attempt=sess.last_draft_attempt_text,
                previous_error=sess.last_draft_error,
                backend=sess.backend,
                provider=provider,
                feedback_constraints=feedback,
                load_dotenv=False,
                auto_detect_key=False,
            )
            cid = f"{sess.id}:draft:r{target_round}:a{sess.draft_attempt}"
            batch_items.append(ProviderBatchItem(cid, sess.id, "stage1_draft", req))
            meta_items.append(
                {
                    "custom_id": cid,
                    "session_id": sess.id,
                    "kind": "stage1_draft",
                    "round_number": target_round,
                    "attempt": sess.draft_attempt,
                    "tool_name": req.tool_name,
                    "model": req.model,
                }
            )
            included_sessions.append(sess)

        elif stage == "stage2_critique":
            if sess.current_spec is None:
                continue
            prior_summary = (
                format_prior_decisions_for_critic(sess.accepted_decisions, sess.rejected_decisions)
                if (sess.accepted_decisions or sess.rejected_decisions)
                else None
            )
            added_any = False
            if sess.critique_mode in ("symbolic", "hybrid") and sess.backend == "dafny":
                sym_req = build_symbolic_critique_request(
                    sess.current_spec,
                    sess.requirement,
                    model=model,
                    provider=provider,
                    prior_decisions_summary=prior_summary,
                    load_dotenv=False,
                    auto_detect_key=False,
                )
                sym_cid = f"{sess.id}:sym:r{sess.current_round}"
                batch_items.append(ProviderBatchItem(sym_cid, sess.id, "stage2_symbolic", sym_req))
                meta_items.append(
                    {
                        "custom_id": sym_cid,
                        "session_id": sess.id,
                        "kind": "stage2_symbolic",
                        "round_number": sess.current_round,
                        "attempt": 0,
                        "tool_name": sym_req.tool_name,
                        "model": sym_req.model,
                    }
                )
                added_any = True

            if sess.critique_mode in ("concrete", "hybrid") or sess.backend != "dafny":
                conc_req = build_critique_request(
                    sess.current_spec,
                    sess.requirement,
                    model=model,
                    backend=sess.backend,
                    provider=provider,
                    prior_decisions_summary=prior_summary,
                    load_dotenv=False,
                    auto_detect_key=False,
                )
                conc_cid = f"{sess.id}:conc:r{sess.current_round}"
                batch_items.append(ProviderBatchItem(conc_cid, sess.id, "stage2_concrete", conc_req))
                meta_items.append(
                    {
                        "custom_id": conc_cid,
                        "session_id": sess.id,
                        "kind": "stage2_concrete",
                        "round_number": sess.current_round,
                        "attempt": 0,
                        "tool_name": conc_req.tool_name,
                        "model": conc_req.model,
                    }
                )
                added_any = True

            if added_any:
                included_sessions.append(sess)

        elif stage == "stage6_prove":
            if sess.current_spec is None:
                continue
            req = build_implement_request(
                sess.current_spec,
                previous_attempt=sess.last_prove_attempt_text,
                previous_error=sess.last_prove_error,
                model=model,
                provider=provider,
                load_dotenv=False,
                auto_detect_key=False,
            )
            cid = f"{sess.id}:prove:a{sess.prove_attempt}"
            batch_items.append(ProviderBatchItem(cid, sess.id, "stage6_prove", req))
            meta_items.append(
                {
                    "custom_id": cid,
                    "session_id": sess.id,
                    "kind": "stage6_prove",
                    "round_number": sess.current_round,
                    "attempt": sess.prove_attempt,
                    "tool_name": req.tool_name,
                    "model": req.model,
                }
            )
            included_sessions.append(sess)

    return batch_items, meta_items, included_sessions


def submit_batch_wave(
    store: SessionStore,
    *,
    stage: str = "auto",
    batch_id: str | None = None,
    provider: str | None = None,
    model: str | None = None,
    backend_impl: ProviderBatchBackend | None = None,
    client: Any = None,
) -> ProviderWaveRecord:
    """Pack eligible sessions into a single 50%-off Provider Batch API job."""
    if stage not in SUPPORTED_WAVE_STAGES:
        raise ValueError(f"Unsupported wave stage {stage!r}; expected one of {SUPPORTED_WAVE_STAGES}")

    _load_repo_env_if_live(store, has_injected=(client is not None or backend_impl is not None))
    resolved_provider = (
        backend_impl.provider
        if backend_impl is not None
        else resolve_batch_provider(provider)
    )
    resolved_stage = _detect_auto_stage(store, batch_id=batch_id) if stage == "auto" else stage
    resolved_model = _resolve_wave_model(resolved_provider, resolved_stage, model)

    all_sessions = store.list_sessions(batch_id=batch_id)
    if resolved_stage == "stage1_draft":
        candidates = [s for s in all_sessions if s.status == STATUS_QUEUED]
    elif resolved_stage == "stage2_critique":
        candidates = [s for s in all_sessions if s.status == STATUS_READY_FOR_CRITIQUE]
    else:
        candidates = [s for s in all_sessions if s.status == STATUS_LOCKED and s.auto_prove]

    candidates.sort(key=lambda s: (s.current_round, s.created_at))
    batch_items, meta_items, included = _build_wave_items_for_sessions(
        candidates,
        stage=resolved_stage,
        provider=resolved_provider,
        model=resolved_model,
    )
    if not batch_items or not included:
        raise ValueError(f"No sessions eligible for wave stage={resolved_stage!r}")

    backend = resolve_batch_backend(resolved_provider, client=client, backend_impl=backend_impl)
    wave_id = f"w_{uuid.uuid4().hex[:10]}"
    display_name = f"witness-{resolved_stage}-{wave_id}"
    submission = backend.submit(batch_items, display_name=display_name)

    wave = ProviderWaveRecord(
        id=wave_id,
        provider=resolved_provider,
        model=resolved_model,
        stage=resolved_stage,
        provider_job_id=submission.job_id,
        status="submitted",
        batch_id=batch_id,
        items=meta_items,
        provider_state=submission.provider_state,
    )
    store.save_wave(wave)

    for sess in included:
        prev_status = sess.status
        sess.wave_prev_status = prev_status
        sess.active_wave_id = wave.id
        if resolved_stage == "stage1_draft" and sess.draft_attempt == 0:
            sess.current_round += 1
        sess.status = STATUS_BATCH_WAITING
        sess.add_event(
            f"Submitted to {resolved_provider.capitalize()} batch wave {wave.id} ({resolved_stage}, job={submission.job_id})."
        )
        store.save_session(sess)

    return wave


def _reconstruct_poll_items(wave: ProviderWaveRecord) -> list[ProviderBatchItem]:
    items: list[ProviderBatchItem] = []
    for meta in wave.items:
        req = StructuredRequest(
            system_prompt="",
            user_content="",
            tool_name=str(meta.get("tool_name") or "submit"),
            tool_description="",
            json_schema={},
            model=str(meta.get("model") or wave.model),
            provider=wave.provider,
        )
        items.append(
            ProviderBatchItem(
                custom_id=str(meta["custom_id"]),
                session_id=str(meta["session_id"]),
                kind=str(meta["kind"]),
                request=req,
            )
        )
    return items


def _restore_waiting_sessions(
    store: SessionStore,
    wave: ProviderWaveRecord,
    *,
    reason: str,
) -> list[str]:
    restored: list[str] = []
    seen_sids: set[str] = set()
    for meta in wave.items:
        sid = str(meta["session_id"])
        if sid in seen_sids:
            continue
        seen_sids.add(sid)
        sess = store.load_session(sid)
        if sess is None or sess.status != STATUS_BATCH_WAITING or sess.active_wave_id != wave.id:
            continue
        prev = sess.wave_prev_status or STATUS_QUEUED
        if wave.stage == "stage1_draft" and sess.draft_attempt == 0 and prev == STATUS_QUEUED:
            sess.current_round = max(0, sess.current_round - 1)
        sess.status = prev
        sess.active_wave_id = None
        sess.wave_prev_status = None
        sess.add_event(reason, kind="warn")
        store.save_session(sess)
        restored.append(sid)
    return restored


def _apply_stage1_wave_result(
    store: SessionStore,
    sess: SessionRecord,
    raw_data: dict[str, Any] | None,
    err: str | None,
    *,
    syntax_checker: Callable[[DraftSpec], SyntaxCheckResult] | None,
    finding_verifier: Callable[[DraftSpec, Finding], Finding] | None,
    dafny_bin: Path | str | None,
) -> str:
    sess.active_wave_id = None
    sess.wave_prev_status = None

    spec: DraftSpec | None = None
    gate_err: str | None = err
    failure_status = "syntax_failed"

    if gate_err is None and raw_data is not None:
        try:
            spec = _draft_spec_from_data(raw_data)
        except Exception as exc:
            gate_err = f"Malformed DraftSpec payload: {exc}"

    if gate_err is None and spec is not None:
        run_syntax = syntax_checker or (
            lambda s: check_draft_syntax(s, dafny_bin=dafny_bin, backend=sess.backend)
        )
        syn = run_syntax(spec)
        if not syn.passed:
            gate_err = "\n".join(syn.unexpected_errors) or "Draft failed Dafny syntax/sanity gate."
            failure_status = "syntax_failed"
        elif sess.accepted_decisions or sess.rejected_decisions:
            run_fver = finding_verifier or (
                lambda s, f: verify_finding(s, f, dafny_bin=dafny_bin, backend=sess.backend)
            )
            cres = check_constraints(
                spec,
                sess.accepted_decisions,
                sess.rejected_decisions,
                backend=sess.backend,
                dafny_bin=dafny_bin,
                finding_verifier=run_fver,
            )
            if not cres.passed:
                gate_err = "\n".join(cres.format_errors()) or "Revised spec violated prior constraints."
                failure_status = "constraint_failed"

    if gate_err is None and spec is not None:
        sess.current_spec = spec
        sess.current_spec_hash = compute_spec_hash(spec, backend=sess.backend)
        sess.contract_summary = serialize_spec_summary(spec)
        sess.draft_attempt = 0
        sess.last_draft_attempt_text = None
        sess.last_draft_error = None
        sess.status = STATUS_READY_FOR_CRITIQUE
        sess.add_event(
            f"Wave Stage [1] passed local Dafny gates for {spec.method_name}; ready for Stage [2] critique.",
            kind="success",
        )
        store.save_session(sess)
        return "ready_for_critique"

    sess.draft_attempt += 1
    if spec is not None:
        sess.current_spec = spec
        sess.contract_summary = serialize_spec_summary(spec)
        sess.last_draft_attempt_text = (
            spec.to_whyml() if sess.backend == "whyml" else spec.to_dafny()
        )
    sess.last_draft_error = gate_err
    if sess.draft_attempt < DEFAULT_MAX_DRAFT_ATTEMPTS:
        sess.status = STATUS_QUEUED
        sess.add_event(
            f"Wave Stage [1] gate failed (attempt {sess.draft_attempt}/{DEFAULT_MAX_DRAFT_ATTEMPTS}); re-queued for retry wave.",
            kind="warn",
        )
        store.save_session(sess)
        return "retry_queued"

    sess.status = STATUS_FAILED
    sess.failure_status = failure_status
    sess.error = gate_err
    sess.add_event(f"Stage [1] failed after {sess.draft_attempt} attempt(s): {gate_err}", kind="error")
    store.save_session(sess)
    return "failed"


def _apply_stage2_wave_result(
    store: SessionStore,
    sess: SessionRecord,
    item_metas: list[dict[str, Any]],
    results: dict[str, dict[str, Any]],
    errors: dict[str, str],
    *,
    finding_verifier: Callable[[DraftSpec, Finding], Finding] | None,
    symbolic_attack_executor: Callable[[DraftSpec, SymbolicAttack], AttackExecutionResult] | None,
    dafny_bin: Path | str | None,
) -> str:
    sess.active_wave_id = None
    sess.wave_prev_status = None

    if sess.current_spec is None:
        sess.status = STATUS_FAILED
        sess.failure_status = "missing_spec"
        sess.error = "Missing DraftSpec during Stage [2] collection."
        store.save_session(sess)
        return "failed"

    spec = sess.current_spec
    gate_passed: list[Finding] = []
    all_errored = True
    err_msgs: list[str] = []

    for meta in item_metas:
        cid = str(meta["custom_id"])
        kind = str(meta["kind"])
        if cid in errors:
            err_msgs.append(f"{kind}: {errors[cid]}")
            continue
        raw_data = results.get(cid)
        if raw_data is None:
            err_msgs.append(f"{kind}: missing payload")
            continue
        all_errored = False
        if kind == "stage2_symbolic":
            try:
                attacks = attacks_from_data(raw_data)
            except Exception as exc:
                err_msgs.append(f"symbolic parse error: {exc}")
                continue
            exec_fn = symbolic_attack_executor or (
                lambda s, atk: execute_symbolic_attack(s, atk, dafny_bin=dafny_bin)
            )
            for atk in attacks:
                res = exec_fn(spec, atk)
                if res.status == "attack_verified" and res.finding is not None:
                    gate_passed.append(res.finding)
        elif kind == "stage2_concrete":
            try:
                raw_findings = _findings_from_data(raw_data)
            except Exception as exc:
                err_msgs.append(f"concrete parse error: {exc}")
                continue
            ver_fn = finding_verifier or (
                lambda s, f: verify_finding(s, f, dafny_bin=dafny_bin, backend=sess.backend)
            )
            for rf in raw_findings:
                checked = ver_fn(spec, rf)
                if checked.gate_passed:
                    gate_passed.append(checked)

    if all_errored and err_msgs:
        sess.status = STATUS_READY_FOR_CRITIQUE
        sess.add_event(
            f"Wave Stage [2] errors ({'; '.join(err_msgs)}); restored to ready_for_critique.",
            kind="warn",
        )
        store.save_session(sess)
        return "retry_critique"

    updated = finalize_critique_findings(store, sess, spec, gate_passed)
    return updated.status


def _apply_stage6_wave_result(
    store: SessionStore,
    sess: SessionRecord,
    raw_data: dict[str, Any] | None,
    err: str | None,
    *,
    verify_impl_fn: Callable[[str], tuple[bool, str]] | None,
    testgen_fn: Callable[..., Any] | None,
    build_fn: Callable[..., BuildResult] | None,
    dafny_bin: Path | str | None,
) -> str:
    sess.active_wave_id = None
    sess.wave_prev_status = None

    if sess.current_spec is None:
        sess.status = STATUS_FAILED
        sess.failure_status = "missing_spec"
        sess.error = "Missing DraftSpec during Stage [6] collection."
        store.save_session(sess)
        return "failed"

    spec = sess.current_spec
    dfy_text: str | None = None
    verify_err: str | None = err

    if verify_err is None and raw_data is not None:
        try:
            body = str(raw_data["method_body"])
            lemmas = list(raw_data.get("additional_lemmas") or [])
            dfy_text = assemble_dafny(spec, body, lemmas)
        except Exception as exc:
            verify_err = f"Malformed Stage [6] implementation payload: {exc}"

    if verify_err is None and dfy_text is not None:
        cheat_res = check_anti_cheat(dfy_text)
        if not cheat_res.passed:
            verify_err = "Anti-cheat rejected candidate: " + "; ".join(cheat_res.format_errors())
        else:
            verifier = verify_impl_fn or (lambda src: _verify_text(src, dafny_bin=dafny_bin))
            ok, out = verifier(dfy_text)
            if not ok:
                verify_err = out or "Dafny verification failed."

    if verify_err is None and dfy_text is not None:
        attempts = sess.prove_attempt + 1
        finalize_verified_implementation(
            store,
            sess,
            spec,
            dfy_text,
            attempts=attempts,
            testgen_fn=testgen_fn,
            build_fn=build_fn,
        )
        return "completed"

    sess.prove_attempt += 1
    if dfy_text is not None:
        sess.last_prove_attempt_text = dfy_text
    sess.last_prove_error = verify_err
    if sess.prove_attempt < DEFAULT_MAX_ATTEMPTS:
        sess.status = STATUS_LOCKED
        sess.add_event(
            f"Wave Stage [6] verification failed (attempt {sess.prove_attempt}/{DEFAULT_MAX_ATTEMPTS}); re-queued for retry wave.",
            kind="warn",
        )
        store.save_session(sess)
        return "retry_prove"

    sess.status = STATUS_FAILED
    sess.failure_status = "proof_failed"
    sess.error = verify_err
    sess.add_event(f"Stage [6] failed after {sess.prove_attempt} attempt(s): {verify_err}", kind="error")
    store.save_session(sess)
    return "failed"


def collect_batch_wave(
    store: SessionStore,
    wave_id: str,
    *,
    backend_impl: ProviderBatchBackend | None = None,
    client: Any = None,
    wait: bool = False,
    poll_interval: float = 15.0,
    max_wait_seconds: float | None = None,
    syntax_checker: Callable[[DraftSpec], SyntaxCheckResult] | None = None,
    finding_verifier: Callable[[DraftSpec, Finding], Finding] | None = None,
    symbolic_attack_executor: Callable[[DraftSpec, SymbolicAttack], AttackExecutionResult] | None = None,
    verify_impl_fn: Callable[[str], tuple[bool, str]] | None = None,
    testgen_fn: Callable[..., Any] | None = None,
    build_fn: Callable[..., BuildResult] | None = None,
    dafny_bin: Path | str | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Poll a cloud batch wave and run deterministic local Dafny/Z3 gates once complete."""
    wave = store.load_wave(wave_id)
    if wave is None:
        raise KeyError(f"Unknown wave: {wave_id}")
    if wave.status in ("collected", "cancelled"):
        return {
            "wave_id": wave.id,
            "status": wave.status,
            "provider_state": wave.provider_state,
            "summary": wave.summary or {},
        }

    _load_repo_env_if_live(store, has_injected=(client is not None or backend_impl is not None))
    backend = resolve_batch_backend(wave.provider, client=client, backend_impl=backend_impl)
    poll_items = _reconstruct_poll_items(wave)

    started = time.monotonic()
    while True:
        poll_res = backend.poll(wave.provider_job_id, poll_items)
        wave.provider_state = poll_res.provider_state
        if poll_res.status in ("succeeded", "failed", "cancelled"):
            break
        wave.status = poll_res.status
        store.save_wave(wave)
        if not wait:
            return {
                "wave_id": wave.id,
                "status": wave.status,
                "provider_state": wave.provider_state,
                "summary": {},
            }
        if max_wait_seconds is not None and (time.monotonic() - started) >= max_wait_seconds:
            return {
                "wave_id": wave.id,
                "status": wave.status,
                "provider_state": wave.provider_state,
                "timed_out": True,
                "summary": {},
            }
        sleep_fn(poll_interval)

    if poll_res.status in ("failed", "cancelled"):
        restored = _restore_waiting_sessions(
            store,
            wave,
            reason=f"Cloud batch wave {wave.id} {poll_res.status} ({poll_res.raw_error or poll_res.provider_state}); restored session state.",
        )
        wave.status = poll_res.status
        wave.error = poll_res.raw_error
        wave.summary = {"restored": len(restored)}
        store.save_wave(wave)
        return {
            "wave_id": wave.id,
            "status": wave.status,
            "provider_state": wave.provider_state,
            "summary": wave.summary,
        }

    # Group items by session_id preserving submission order
    by_sid: dict[str, list[dict[str, Any]]] = {}
    for meta in wave.items:
        by_sid.setdefault(str(meta["session_id"]), []).append(meta)

    outcomes: dict[str, int] = {}
    for sid, metas in by_sid.items():
        sess = store.load_session(sid)
        if sess is None or sess.status != STATUS_BATCH_WAITING:
            continue
        if wave.stage == "stage1_draft":
            cid = str(metas[0]["custom_id"])
            res_tag = _apply_stage1_wave_result(
                store,
                sess,
                poll_res.results.get(cid),
                poll_res.errors.get(cid),
                syntax_checker=syntax_checker,
                finding_verifier=finding_verifier,
                dafny_bin=dafny_bin,
            )
        elif wave.stage == "stage2_critique":
            res_tag = _apply_stage2_wave_result(
                store,
                sess,
                metas,
                poll_res.results,
                poll_res.errors,
                finding_verifier=finding_verifier,
                symbolic_attack_executor=symbolic_attack_executor,
                dafny_bin=dafny_bin,
            )
        else:
            cid = str(metas[0]["custom_id"])
            res_tag = _apply_stage6_wave_result(
                store,
                sess,
                poll_res.results.get(cid),
                poll_res.errors.get(cid),
                verify_impl_fn=verify_impl_fn,
                testgen_fn=testgen_fn,
                build_fn=build_fn,
                dafny_bin=dafny_bin,
            )
        outcomes[res_tag] = outcomes.get(res_tag, 0) + 1

    wave.status = "collected"
    wave.summary = outcomes
    store.save_wave(wave)
    return {
        "wave_id": wave.id,
        "status": wave.status,
        "provider_state": wave.provider_state,
        "summary": outcomes,
    }


def collect_all_active_waves(
    store: SessionStore,
    **kwargs: Any,
) -> list[dict[str, Any]]:
    """Collect every non-terminal ProviderWaveRecord currently in `.witness-sessions/waves/`."""
    active = [w for w in store.list_waves() if w.status in ("submitted", "running")]
    reports: list[dict[str, Any]] = []
    for w in active:
        reports.append(collect_batch_wave(store, w.id, **kwargs))
    return reports


def cancel_batch_wave(
    store: SessionStore,
    wave_id: str,
    *,
    backend_impl: ProviderBatchBackend | None = None,
    client: Any = None,
) -> ProviderWaveRecord:
    """Cancel a wave at the cloud provider (best-effort) and restore waiting sessions."""
    wave = store.load_wave(wave_id)
    if wave is None:
        raise KeyError(f"Unknown wave: {wave_id}")
    if wave.status in ("collected", "cancelled"):
        return wave

    _load_repo_env_if_live(store, has_injected=(client is not None or backend_impl is not None))
    try:
        backend = resolve_batch_backend(wave.provider, client=client, backend_impl=backend_impl)
        backend.cancel(wave.provider_job_id)
    except Exception:
        pass

    restored = _restore_waiting_sessions(
        store,
        wave,
        reason=f"Cancelled cloud batch wave {wave.id}; restored previous session status.",
    )
    wave.status = "cancelled"
    wave.summary = {"restored": len(restored)}
    store.save_wave(wave)
    return wave
