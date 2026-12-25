"""Phase 3 multi-interviewee review packets and scoped review tokens.

Supports two complementary handoff mechanisms for distributed/async review:
  1. Portable JSON Review Packets (`witness review export` / `import`) so external
     stakeholders (legal, compliance, domain owners) can review assigned edge
     cases offline and return decisions bound to `(round, finding_id, spec_hash)`.
  2. Scoped Web Review Tokens (`witness review link` / `X-Witness-Review-Token`)
     so Tailscale / LAN reviewers only view and act on their assigned items.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from witness.presenter import (
    DEFER_REASONS,
    REJECT_REASONS,
    build_ratification_examples,
    present_finding,
    present_finding_cached,
)

from witness.session import (
    HUMAN_GATE_STATUSES,
    STATUS_AWAITING_AMBIGUITIES,
    STATUS_AWAITING_CONFIRMATION,
    STATUS_AWAITING_RATIFICATION,
    STATUS_CONFLICT_RESOLUTION,
    SUPPORTED_VERDICTS,
    Respondent,
    SessionRecord,
    SessionStore,
    _atomic_write_json,
    can_resolve_conflict,
    default_respondent,
    is_finding_assigned_to,
    parse_respondent_spec,
    ratify_session,
    record_ambiguities,
    record_decisions,
    resolve_conflicts,
    resolve_respondent_profile,
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _resolve_target_sessions(store: SessionStore, target: str | None) -> list[SessionRecord]:
    if target is None:
        return store.inbox_sessions()
    one = store.load_session(target)
    if one is not None:
        return [one] if one.status in HUMAN_GATE_STATUSES else []
    batch = store.load_batch(target)
    if batch is None:
        raise KeyError(f"Unknown session or batch: {target}")
    return store.inbox_sessions(batch_id=batch.id)


def _find_respondent_in_sessions(
    sessions: list[SessionRecord],
    respondent_id: str,
) -> Respondent:
    for sess in sessions:
        for r in sess.policy.respondents:
            if r.id == respondent_id:
                return r
        if sess.policy.arbiter == respondent_id:
            return Respondent(id=respondent_id, role="arbiter", display_name=respondent_id)
    return Respondent(id=respondent_id, role="reviewer", display_name=respondent_id)


def compute_packet_challenge_sha256(packet: dict[str, Any]) -> str:
    """Deterministic SHA-256 over the immutable challenge payload of a review packet."""
    sessions_canon: list[dict[str, Any]] = []
    for s in packet.get("sessions") or []:
        if not isinstance(s, dict):
            continue
        findings_canon = [
            {
                "category": str(f.get("category") or ""),
                "finding_id": str(f.get("finding_id") or ""),
                "inputs": f.get("inputs") or {},
                "output": f.get("output"),
            }
            for f in (s.get("findings") or [])
            if isinstance(f, dict)
        ]
        ambigs_canon = [
            str(q.get("question_id") or "")
            for q in (s.get("ambiguities") or [])
            if isinstance(q, dict) and q.get("question_id")
        ]
        sessions_canon.append(
            {
                "ambiguities": ambigs_canon,
                "findings": findings_canon,
                "round": s.get("round"),
                "session_id": str(s.get("session_id") or ""),
                "spec_hash": s.get("spec_hash"),
                "status": str(s.get("status") or ""),
            }
        )
    challenge = {
        "format_version": str(packet.get("format_version") or "1"),
        "sessions": sessions_canon,
    }
    raw = json.dumps(challenge, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def canonical_response_payload(packet: dict[str, Any]) -> dict[str, Any]:
    """Build the normalized response payload hashed by both Python and offline JS."""
    raw_resp = packet.get("respondent")
    resp_norm: dict[str, Any] | None = None
    if isinstance(raw_resp, dict):
        resp_norm = {
            "display_name": str(raw_resp.get("display_name") or raw_resp.get("id") or ""),
            "id": str(raw_resp.get("id") or ""),
            "role": str(raw_resp.get("role") or "reviewer"),
        }

    sessions_norm: list[dict[str, Any]] = []
    for s in packet.get("sessions") or []:
        if not isinstance(s, dict):
            continue
        raw_ans = s.get("answers")
        if isinstance(raw_ans, dict) and raw_ans:
            ans_norm: dict[str, str | None] | None = {
                str(k): (None if raw_ans[k] is None else str(raw_ans[k]))
                for k in sorted(raw_ans.keys())
            }
        else:
            ans_norm = None

        findings_norm: list[dict[str, Any]] = []
        for f in s.get("findings") or []:
            if not isinstance(f, dict):
                continue
            verdict_val = f.get("verdict")
            rc_val = f.get("reason_code")
            findings_norm.append(
                {
                    "finding_id": str(f.get("finding_id") or ""),
                    "is_resolution": bool(f.get("is_resolution", False)),
                    "note": str(f.get("note") or ""),
                    "pin": bool(f.get("pin", False)),
                    "reason_code": (str(rc_val) if rc_val else None),
                    "verdict": (str(verdict_val).strip().lower() if verdict_val is not None else None),
                }
            )

        raw_rat = s.get("ratification")
        if isinstance(raw_rat, dict):
            rat_norm: dict[str, Any] | None = {
                "approve": (None if raw_rat.get("approve") is None else bool(raw_rat.get("approve"))),
                "note": str(raw_rat.get("note") or ""),
            }
        else:
            rat_norm = None

        sessions_norm.append(
            {
                "answers": ans_norm,
                "findings": findings_norm,
                "ratification": rat_norm,
                "round": s.get("round"),
                "session_id": str(s.get("session_id") or ""),
                "spec_hash": s.get("spec_hash"),
                "status": str(s.get("status") or ""),
            }
        )

    return {
        "format_version": str(packet.get("format_version") or "1"),
        "packet_sha256": str(packet.get("packet_sha256") or ""),
        "respondent": resp_norm,
        "sessions": sessions_norm,
    }


def compute_response_checksum(packet: dict[str, Any]) -> str:
    """Deterministic SHA-256 over a review response packet's normalized decisions."""
    payload = canonical_response_payload(packet)
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def export_review_packet(
    store: SessionStore,
    *,
    target: str | None = None,
    respondent_id: str | None = None,
    out_path: Path | None = None,
) -> dict[str, Any]:
    """Export a portable v1 review packet scoped optionally to `target` and `respondent_id`."""
    candidates = _resolve_target_sessions(store, target)
    profile = (
        _find_respondent_in_sessions(candidates, respondent_id)
        if respondent_id
        else None
    )

    exported_sessions: list[dict[str, Any]] = []
    for sess in candidates:
        snap = sess.snapshot(actor_id=respondent_id)
        if sess.status == STATUS_AWAITING_CONFIRMATION:
            raw_findings = snap.get("pending_findings") or []
            if respondent_id:
                raw_findings = [
                    f
                    for f in raw_findings
                    if is_finding_assigned_to(sess.policy, str(f.get("category") or ""), respondent_id)
                ]
            if not raw_findings:
                continue
            spec_ctx = sess.current_spec or snap.get("contract_summary")
            packet_findings = [
                {
                    "finding_id": f["finding_id"],
                    "index": f["index"],
                    "category": f["category"],
                    "headline": f["headline"],
                    "human_concern": f["human_concern"],
                    "question": f["question"],
                    "inputs": f.get("inputs") or {},
                    "output": f.get("output"),
                    "output_unique": f.get("output_unique"),
                    "presentation": f.get("presentation") or present_finding(spec_ctx, f),
                    "assigned_to": f.get("assigned_to") or [],
                    "quorum_progress": f.get("quorum_progress") or {},
                    "prior_responses": f.get("responses") or [],
                    "verdict": f.get("verdict"),
                    "reason_code": f.get("reason_code"),
                    "note": f.get("note") or "",
                    "pin": bool(f.get("pin", False)),
                }
                for f in raw_findings
            ]
            exported_sessions.append(
                {
                    "session_id": sess.id,
                    "batch_id": sess.batch_id,
                    "method_name": (sess.contract_summary or {}).get("method_name") or sess.label or sess.id,
                    "requirement": sess.requirement,
                    "status": sess.status,
                    "round": sess.current_round,
                    "spec_hash": sess.current_spec_hash,
                    "contract_summary": sess.contract_summary,
                    "findings": packet_findings,
                }
            )
        elif sess.status == STATUS_CONFLICT_RESOLUTION:
            if respondent_id and not can_resolve_conflict(sess.policy, respondent_id):
                continue
            conflicts = snap.get("conflicts") or []
            if not conflicts:
                continue
            spec_ctx = sess.current_spec or snap.get("contract_summary")
            exported_sessions.append(
                {
                    "session_id": sess.id,
                    "batch_id": sess.batch_id,
                    "method_name": (sess.contract_summary or {}).get("method_name") or sess.label or sess.id,
                    "requirement": sess.requirement,
                    "status": sess.status,
                    "round": sess.current_round,
                    "spec_hash": sess.current_spec_hash,
                    "contract_summary": sess.contract_summary,
                    "resolution_required": True,
                    "findings": [
                        {
                            "finding_id": f["finding_id"],
                            "index": f["index"],
                            "category": f["category"],
                            "headline": f["headline"],
                            "human_concern": f["human_concern"],
                            "inputs": f.get("inputs") or {},
                            "output": f.get("output"),
                            "output_unique": f.get("output_unique"),
                            "presentation": f.get("presentation") or present_finding(spec_ctx, f),
                            "prior_responses": f.get("responses") or [],
                            "is_resolution": True,
                            "verdict": None,
                            "reason_code": None,
                            "note": "",
                            "pin": False,
                        }
                        for f in conflicts
                    ],
                }
            )
        elif sess.status == STATUS_AWAITING_AMBIGUITIES:
            exported_sessions.append(
                {
                    "session_id": sess.id,
                    "batch_id": sess.batch_id,
                    "method_name": (sess.contract_summary or {}).get("method_name") or sess.label or sess.id,
                    "requirement": sess.requirement,
                    "status": sess.status,
                    "round": sess.current_round,
                    "ambiguities": list(sess.pending_ambiguities),
                    "answers": {
                        q["question_id"]: None for q in sess.pending_ambiguities if q.get("question_id")
                    },
                }
            )
        elif sess.status == STATUS_AWAITING_RATIFICATION:
            exported_sessions.append(
                {
                    "session_id": sess.id,
                    "batch_id": sess.batch_id,
                    "method_name": (sess.contract_summary or {}).get("method_name") or sess.label or sess.id,
                    "requirement": sess.requirement,
                    "status": sess.status,
                    "round": sess.current_round,
                    "spec_hash": sess.current_spec_hash,
                    "contract_summary": sess.contract_summary,
                    "ratification_examples": build_ratification_examples(
                        snap.get("contract_summary"),
                        snap.get("round_history") or [],
                        sess.responses,
                    ),
                    "ratification": {"approve": None, "note": ""},
                }
            )

    packet: dict[str, Any] = {
        "format_version": "1",
        "exported_at": _now_iso(),
        "target": target,
        "respondent": profile.to_dict() if profile is not None else None,
        "reject_reasons": REJECT_REASONS,
        "defer_reasons": DEFER_REASONS,
        "sessions": exported_sessions,
    }
    packet["packet_sha256"] = compute_packet_challenge_sha256(packet)
    if out_path is not None:
        _atomic_write_json(Path(out_path), packet)
    return packet


def export_review_html(
    store: SessionStore,
    *,
    target: str | None = None,
    respondent_id: str | None = None,
    out_path: Path | None = None,
) -> tuple[dict[str, Any], str]:
    """Export a zero-dependency single-file offline HTML review harness."""
    from witness.review_html import render_offline_review_html

    packet = export_review_packet(store, target=target, respondent_id=respondent_id)
    html_text = render_offline_review_html(packet)
    if out_path is not None:
        dest = Path(out_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(html_text, encoding="utf-8")
    return packet, html_text


@dataclass
class ImportReport:
    applied_decisions: int = 0
    applied_resolutions: int = 0
    applied_ambiguities: int = 0
    applied_ratifications: int = 0
    verified_signatures: int = 0
    stale_skipped: list[str] = field(default_factory=list)
    conflicts_triggered: list[str] = field(default_factory=list)
    sessions_updated: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "applied_decisions": self.applied_decisions,
            "applied_resolutions": self.applied_resolutions,
            "applied_ambiguities": self.applied_ambiguities,
            "applied_ratifications": self.applied_ratifications,
            "verified_signatures": self.verified_signatures,
            "stale_skipped": list(self.stale_skipped),
            "conflicts_triggered": list(self.conflicts_triggered),
            "sessions_updated": list(self.sessions_updated),
            "errors": list(self.errors),
        }


def packet_to_reviewer_decision_payload(
    packet: dict[str, Any],
    *,
    reviewer_id: str | None = None,
) -> dict[str, Any]:
    """Extract a canonical reviewer-signing payload from a review packet."""
    raw_resp = packet.get("respondent") if isinstance(packet.get("respondent"), dict) else {}
    clean_id = str(reviewer_id or raw_resp.get("id") or "").strip()
    role = str(raw_resp.get("role") or "reviewer").strip()
    return {
        "reviewer_id": clean_id,
        "role": role,
        "packet_sha256": str(packet.get("packet_sha256") or ""),
        "sessions": list(packet.get("sessions") or []),
    }


def sign_review_packet(
    packet_or_path: dict[str, Any] | Path | str,
    private_key_path: Path,
    *,
    reviewer_id: str | None = None,
    out_path: Path | None = None,
) -> dict[str, Any]:
    """Compute response checksum and attach a cryptographic `reviewer_signature`."""
    from witness.reviewer_auth import sign_reviewer_decision

    if isinstance(packet_or_path, (Path, str)):
        packet = json.loads(Path(packet_or_path).read_text(encoding="utf-8"))
    else:
        packet = json.loads(json.dumps(packet_or_path))

    packet["response_sha256"] = compute_response_checksum(packet)
    sig_payload = packet_to_reviewer_decision_payload(packet, reviewer_id=reviewer_id)
    sig_obj = sign_reviewer_decision(sig_payload, private_key_path, reviewer_id=reviewer_id)
    packet["reviewer_signature"] = sig_obj
    if out_path is not None:
        _atomic_write_json(Path(out_path), packet)
    return packet


def import_review_packet(
    store: SessionStore,
    packet_or_path: dict[str, Any] | Path | str,
    *,
    actor_override: str | None = None,
    log_path: Path | None = None,
    reviewer_keys: Path | dict[str, str | Path] | None = None,
    require_signed: bool = False,
) -> ImportReport:
    """Validate and apply a completed review packet against live durable sessions."""
    if isinstance(packet_or_path, (Path, str)):
        packet = json.loads(Path(packet_or_path).read_text(encoding="utf-8"))
    else:
        packet = dict(packet_or_path)

    if not isinstance(packet, dict) or str(packet.get("format_version") or "") != "1":
        raise ValueError("Review packet must have format_version == '1'")
    raw_sessions = packet.get("sessions")
    if not isinstance(raw_sessions, list):
        raise ValueError("Review packet must contain a `sessions` array")

    claimed_checksum = str(packet.get("response_sha256") or "").strip().lower()
    if claimed_checksum:
        actual_checksum = compute_response_checksum(packet)
        if actual_checksum != claimed_checksum:
            raise ValueError(
                f"Review response checksum mismatch (file was modified or corrupted): "
                f"expected {claimed_checksum[:12]}..., got {actual_checksum[:12]}..."
            )

    if actor_override and actor_override.strip():
        base_actor = default_respondent(actor_override.strip(), repo_root=store.repo_root)
    elif isinstance(packet.get("respondent"), dict):
        base_actor = Respondent.from_dict(packet["respondent"])
    else:
        base_actor = default_respondent(repo_root=store.repo_root)

    verified_sigs = 0
    sig_obj = packet.get("reviewer_signature")
    if require_signed and not isinstance(sig_obj, dict):
        raise ValueError("Signed reviewer decision required (missing reviewer_signature)")
    if isinstance(sig_obj, dict) and (reviewer_keys is not None or require_signed):
        from witness.reviewer_auth import load_reviewer_key_registry, verify_reviewer_signature

        if reviewer_keys is None:
            raise ValueError("Pinned reviewer key registry required to verify reviewer_signature")
        registry = load_reviewer_key_registry(reviewer_keys)
        sig_reviewer = str(sig_obj.get("reviewer_id") or base_actor.id).strip()
        pub_key = registry.get(sig_reviewer)
        if pub_key is None:
            raise ValueError(f"Reviewer {sig_reviewer!r} is not present in the pinned reviewer key registry")
        ok, sig_errs = verify_reviewer_signature(
            packet_to_reviewer_decision_payload(packet, reviewer_id=sig_reviewer),
            sig_obj,
            pub_key,
        )
        if not ok:
            raise ValueError("Reviewer signature verification failed: " + "; ".join(sig_errs))
        verified_sigs = 1

    report = ImportReport(verified_signatures=verified_sigs)

    for entry in raw_sessions:
        if not isinstance(entry, dict) or not entry.get("session_id"):
            report.errors.append("Skipped malformed session entry without session_id")
            continue

        sid = str(entry["session_id"])
        sess = store.load_session(sid)
        if sess is None:
            report.errors.append(f"Unknown session: {sid}")
            continue

        entry_actor = (
            Respondent.from_dict(entry["respondent"])
            if (not actor_override and isinstance(entry.get("respondent"), dict))
            else base_actor
        )
        sess_actor = resolve_respondent_profile(sess.policy, entry_actor)

        # 1. Ambiguities
        raw_answers = entry.get("answers")
        if isinstance(raw_answers, dict) and raw_answers:
            cleaned = {str(k): str(v).strip() for k, v in raw_answers.items() if v is not None and str(v).strip()}
            if cleaned:
                if sess.status != STATUS_AWAITING_AMBIGUITIES:
                    report.stale_skipped.append(sid)
                    continue
                record_ambiguities(store, sid, cleaned, respondent=sess_actor, surface="packet")
                report.applied_ambiguities += len(cleaned)
                report.sessions_updated.append(sid)
                continue

        # 2. Ratification
        raw_rat = entry.get("ratification")
        if isinstance(raw_rat, dict) and raw_rat.get("approve") is not None:
            if sess.status != STATUS_AWAITING_RATIFICATION or entry.get("spec_hash") != sess.current_spec_hash:
                report.stale_skipped.append(sid)
                continue
            note = str(raw_rat.get("note") or "").strip() or None
            ratify_session(
                store,
                sid,
                approve=bool(raw_rat["approve"]),
                note=note,
                respondent=sess_actor,
                surface="packet",
            )
            report.applied_ratifications += 1
            report.sessions_updated.append(sid)
            continue

        # 3. Findings / Conflicts
        raw_findings = entry.get("findings")
        if not isinstance(raw_findings, list):
            continue

        filled_decisions: list[dict[str, Any]] = []
        filled_resolutions: list[dict[str, Any]] = []
        is_conflict_entry = entry.get("status") == STATUS_CONFLICT_RESOLUTION

        for f in raw_findings:
            if not isinstance(f, dict):
                continue
            verdict_raw = f.get("verdict")
            if verdict_raw is None:
                continue
            verdict = str(verdict_raw).strip().lower()
            if verdict not in SUPPORTED_VERDICTS:
                report.errors.append(f"{sid}: unsupported verdict {verdict!r} on {f.get('finding_id')}")
                continue
            payload = {
                "finding_id": f.get("finding_id"),
                "verdict": verdict,
                "reason_code": str(f.get("reason_code") or "").strip() or None,
                "note": str(f.get("note") or "").strip() or None,
                "pin": bool(f.get("pin", False)),
            }
            if is_conflict_entry or bool(f.get("is_resolution")):
                filled_resolutions.append(payload)
            else:
                filled_decisions.append(payload)

        if not filled_decisions and not filled_resolutions:
            continue

        # Verify live round + spec_hash match before accepting any finding verdicts
        if entry.get("round") != sess.current_round or entry.get("spec_hash") != sess.current_spec_hash:
            report.stale_skipped.append(sid)
            continue

        if filled_resolutions:
            if sess.status != STATUS_CONFLICT_RESOLUTION:
                report.stale_skipped.append(sid)
                continue
            try:
                updated = resolve_conflicts(
                    store,
                    sid,
                    filled_resolutions,
                    arbiter=sess_actor,
                    surface="packet",
                    log_path=log_path,
                )
            except (ValueError, PermissionError) as exc:
                report.errors.append(f"{sid}: {exc}")
                continue
            report.applied_resolutions += len(filled_resolutions)
            if sid not in report.sessions_updated:
                report.sessions_updated.append(sid)
            if updated.status == STATUS_CONFLICT_RESOLUTION and sid not in report.conflicts_triggered:
                report.conflicts_triggered.append(sid)

        if filled_decisions:
            if sess.status not in (STATUS_AWAITING_CONFIRMATION, STATUS_CONFLICT_RESOLUTION):
                report.stale_skipped.append(sid)
                continue
            try:
                updated = record_decisions(
                    store,
                    sid,
                    filled_decisions,
                    respondent=sess_actor,
                    surface="packet",
                    allow_partial=True,
                    log_path=log_path,
                )
            except ValueError as exc:
                report.errors.append(f"{sid}: {exc}")
                continue
            report.applied_decisions += len(filled_decisions)
            if sid not in report.sessions_updated:
                report.sessions_updated.append(sid)
            if updated.status == STATUS_CONFLICT_RESOLUTION and sid not in report.conflicts_triggered:
                report.conflicts_triggered.append(sid)

    return report


@dataclass(frozen=True)
class ReviewToken:
    token: str
    respondent: Respondent
    batch_id: str | None = None
    session_ids: list[str] = field(default_factory=list)
    can_resolve_conflicts: bool = False
    created_at: str = field(default_factory=_now_iso)
    revoked: bool = False
    expires_at: str | None = None
    last_seen_at: str | None = None
    usage_count: int = 0
    blind_votes: bool = True
    label: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "token": self.token,
            "respondent": self.respondent.to_dict(),
            "batch_id": self.batch_id,
            "session_ids": list(self.session_ids),
            "can_resolve_conflicts": self.can_resolve_conflicts,
            "created_at": self.created_at,
            "revoked": self.revoked,
            "blind_votes": self.blind_votes,
            "usage_count": self.usage_count,
        }
        if self.expires_at is not None:
            d["expires_at"] = self.expires_at
        if self.last_seen_at is not None:
            d["last_seen_at"] = self.last_seen_at
        if self.label is not None:
            d["label"] = self.label
        return d

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ReviewToken:
        return cls(
            token=str(data["token"]),
            respondent=Respondent.from_dict(data.get("respondent")),
            batch_id=data.get("batch_id"),
            session_ids=[str(sid) for sid in data.get("session_ids", [])],
            can_resolve_conflicts=bool(data.get("can_resolve_conflicts", False)),
            created_at=str(data.get("created_at") or _now_iso()),
            revoked=bool(data.get("revoked", False)),
            expires_at=str(data["expires_at"]) if data.get("expires_at") else None,
            last_seen_at=str(data["last_seen_at"]) if data.get("last_seen_at") else None,
            usage_count=int(data.get("usage_count") or 0),
            blind_votes=bool(data.get("blind_votes", True)),
            label=(str(data["label"]).strip() or None) if data.get("label") else None,
        )


def is_token_expired(rtok: ReviewToken, *, now: datetime | None = None) -> bool:
    if not rtok.expires_at:
        return False
    try:
        exp = datetime.fromisoformat(rtok.expires_at)
    except ValueError:
        return False
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    ref = now or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    return ref >= exp


def create_review_token(
    store: SessionStore,
    respondent: Respondent | str,
    *,
    batch_id: str | None = None,
    session_ids: list[str] | None = None,
    can_resolve_conflicts: bool = False,
    expires_days: float | None = 7.0,
    blind_votes: bool = True,
    label: str | None = None,
) -> ReviewToken:
    """Create and persist a scoped bearer token for external/Tailscale reviewer links."""
    resp = parse_respondent_spec(respondent)
    tok_str = f"wt_{secrets.token_urlsafe(24)}"
    now_dt = datetime.now(timezone.utc)
    expires_at: str | None = None
    if expires_days is not None and float(expires_days) > 0:
        expires_at = (now_dt + timedelta(days=float(expires_days))).isoformat()
    clean_label = str(label).strip() or None if label else None
    record = ReviewToken(
        token=tok_str,
        respondent=resp,
        batch_id=batch_id,
        session_ids=list(session_ids or []),
        can_resolve_conflicts=bool(can_resolve_conflicts),
        created_at=now_dt.isoformat(),
        expires_at=expires_at,
        blind_votes=bool(blind_votes),
        label=clean_label,
    )
    tokens = store.load_review_tokens()
    tokens[tok_str] = record.to_dict()
    store.save_review_tokens(tokens)
    return record


def resolve_review_token(
    store: SessionStore,
    token: str | None,
    *,
    touch: bool = False,
) -> ReviewToken | None:
    if not token or not token.strip():
        return None
    clean = token.strip()
    tokens = store.load_review_tokens()
    raw = tokens.get(clean)
    if not raw:
        return None
    rtok = ReviewToken.from_dict(raw)
    if rtok.revoked or is_token_expired(rtok):
        return None
    if touch:
        updated = dict(raw)
        updated["last_seen_at"] = _now_iso()
        updated["usage_count"] = int(updated.get("usage_count") or 0) + 1
        tokens[clean] = updated
        store.save_review_tokens(tokens)
        return ReviewToken.from_dict(updated)
    return rtok


def list_review_tokens(
    store: SessionStore,
    *,
    include_revoked: bool = False,
) -> list[ReviewToken]:
    tokens = store.load_review_tokens()
    out: list[ReviewToken] = []
    for raw in tokens.values():
        try:
            rtok = ReviewToken.from_dict(raw)
        except Exception:
            continue
        if not include_revoked and rtok.revoked:
            continue
        out.append(rtok)
    out.sort(key=lambda t: t.created_at, reverse=True)
    return out


def revoke_review_token(store: SessionStore, token: str) -> bool:
    tokens = store.load_review_tokens()
    clean = token.strip()
    if clean not in tokens:
        return False
    entry = dict(tokens[clean])
    entry["revoked"] = True
    tokens[clean] = entry
    store.save_review_tokens(tokens)
    return True


def token_allows_session(rtok: ReviewToken, session: SessionRecord) -> bool:
    if rtok.session_ids and session.id not in rtok.session_ids:
        return False
    if rtok.batch_id and session.batch_id != rtok.batch_id:
        return False
    return True


def scope_session_snapshot_for_token(
    session: SessionRecord,
    rtok: ReviewToken,
) -> dict[str, Any]:
    """Return a session snapshot strictly filtered to findings assigned to `rtok`."""
    actor_id = rtok.respondent.id
    snap = session.snapshot(actor_id=actor_id)
    spec_ctx = session.current_spec or snap.get("contract_summary")

    if session.status == STATUS_CONFLICT_RESOLUTION:
        scoped_conflicts = list(snap.get("conflicts") or []) if rtok.can_resolve_conflicts else []
        for item in scoped_conflicts:
            if "presentation" not in item:
                if session.current_spec_hash and item.get("finding_id"):
                    item["presentation"] = present_finding_cached(
                        spec_ctx,
                        item,
                        spec_hash=session.current_spec_hash,
                        finding_id=str(item["finding_id"]),
                    )
                else:
                    item["presentation"] = present_finding(spec_ctx, item)
        snap["conflicts"] = scoped_conflicts
        snap["pending_findings"] = scoped_conflicts if rtok.can_resolve_conflicts else []
        snap["can_resolve_conflicts"] = bool(
            rtok.can_resolve_conflicts and can_resolve_conflict(session.policy, actor_id)
        )
    else:
        assigned = [
            item
            for item in (snap.get("pending_findings") or [])
            if is_finding_assigned_to(session.policy, str(item.get("category") or ""), actor_id)
        ]
        for item in assigned:
            if "presentation" not in item:
                if session.current_spec_hash and item.get("finding_id"):
                    item["presentation"] = present_finding_cached(
                        spec_ctx,
                        item,
                        spec_hash=session.current_spec_hash,
                        finding_id=str(item["finding_id"]),
                    )
                else:
                    item["presentation"] = present_finding(spec_ctx, item)
            resps = list(item.get("responses") or [])
            actor_voted = any(r.get("respondent_id") == actor_id for r in resps)
            other_count = sum(1 for r in resps if r.get("respondent_id") != actor_id)
            if rtok.blind_votes and not actor_voted:
                item["responses"] = []
                item["votes_blinded"] = True
                item["other_votes_count"] = len(resps)
            else:
                item["votes_blinded"] = False
                item["other_votes_count"] = other_count
        snap["pending_findings"] = assigned
        if not rtok.can_resolve_conflicts:
            snap["conflicts"] = []
        snap["can_resolve_conflicts"] = False

    if session.status == STATUS_AWAITING_RATIFICATION:
        snap["ratification_examples"] = build_ratification_examples(
            snap.get("contract_summary"),
            snap.get("round_history") or [],
            session.responses,
        )

    snap["scoped"] = True
    snap["scoped_respondent"] = rtok.respondent.to_dict()
    snap["blind_votes"] = bool(rtok.blind_votes)
    snap["reject_reasons"] = REJECT_REASONS
    snap["defer_reasons"] = DEFER_REASONS
    return snap


def format_review_url(
    token: str,
    *,
    host: str = "127.0.0.1",
    port: int = 7860,
    scheme: str = "http",
) -> str:
    return f"{scheme}://{host}:{port}/review?token={token}"


def build_orchestrator_overview(
    store: SessionStore,
    *,
    batch_id: str | None = None,
) -> dict[str, Any]:
    """Aggregate stakeholder progress matrix, deferred questions, and conflicts for Studio Tab 2."""
    sessions = [
        s
        for s in store.list_sessions()
        if batch_id is None or s.batch_id == batch_id
    ]

    matrix_map: dict[str, dict[str, Any]] = {}
    deferred_feed: list[dict[str, Any]] = []
    conflicts_feed: list[dict[str, Any]] = []

    def _ensure_row(resp_id: str, *, display_name: str = "", role: str = "reviewer") -> dict[str, Any]:
        entry = matrix_map.get(resp_id)
        if entry is None:
            entry = {
                "respondent_id": resp_id,
                "display_name": display_name or resp_id,
                "role": role or "reviewer",
                "assigned_total": 0,
                "decided_count": 0,
                "accepted_count": 0,
                "rejected_count": 0,
                "deferred_count": 0,
                "pending_count": 0,
                "sessions": [],
            }
            matrix_map[resp_id] = entry
        elif display_name and entry["display_name"] == resp_id:
            entry["display_name"] = display_name
        return entry

    for sess in sessions:
        method_name = (sess.contract_summary or {}).get("method_name") or sess.label or sess.id
        snap = sess.snapshot()
        active_round = sess.current_round
        findings_by_id = {
            str(f.get("finding_id") or ""): f
            for f in (sess.pending_findings or [])
            if f.get("finding_id")
        }

        # Collect stakeholders mentioned in policy or responses
        resp_ids_for_sess: list[Respondent] = list(sess.policy.respondents or [])
        seen_ids = {r.id for r in resp_ids_for_sess}
        for rec in sess.responses:
            if rec.respondent.id not in seen_ids:
                resp_ids_for_sess.append(rec.respondent)
                seen_ids.add(rec.respondent.id)

        # Stakeholder matrix aggregation (for active confirmation / conflict sessions or anyone who responded)
        if sess.status in (STATUS_AWAITING_CONFIRMATION, STATUS_CONFLICT_RESOLUTION):
            for r in resp_ids_for_sess:
                row = _ensure_row(r.id, display_name=r.display_name, role=r.role)
                assigned_fids = [
                    str(f["finding_id"])
                    for f in (sess.pending_findings or [])
                    if f.get("finding_id")
                    and is_finding_assigned_to(sess.policy, str(f.get("category") or ""), r.id)
                ]
                latest_by_fid: dict[str, Any] = {}
                for rec in sess.responses:
                    if (
                        rec.round == active_round
                        and rec.respondent.id == r.id
                        and rec.finding_id in assigned_fids
                        and not rec.is_resolution
                    ):
                        latest_by_fid[rec.finding_id] = rec
                decided = len(latest_by_fid)
                pending = max(0, len(assigned_fids) - decided)
                acc = sum(1 for rec in latest_by_fid.values() if rec.verdict == "accept")
                rej = sum(1 for rec in latest_by_fid.values() if rec.verdict == "reject")
                dfd = sum(1 for rec in latest_by_fid.values() if rec.verdict == "defer")
                row["assigned_total"] += len(assigned_fids)
                row["decided_count"] += decided
                row["accepted_count"] += acc
                row["rejected_count"] += rej
                row["deferred_count"] += dfd
                row["pending_count"] += pending
                if assigned_fids or decided:
                    row["sessions"].append(
                        {
                            "session_id": sess.id,
                            "method_name": method_name,
                            "status": sess.status,
                            "assigned": len(assigned_fids),
                            "decided": decided,
                            "pending": pending,
                        }
                    )

        # Deferred questions feed (latest response per (respondent, finding_id) in current round)
        latest_all: dict[tuple[str, str], Any] = {}
        for rec in sess.responses:
            if rec.round == active_round:
                latest_all[(rec.respondent.id, rec.finding_id)] = rec
        for (_rid, fid), rec in latest_all.items():
            if rec.verdict != "defer":
                continue
            f_meta = findings_by_id.get(fid) or {}
            deferred_feed.append(
                {
                    "session_id": sess.id,
                    "method_name": method_name,
                    "round": active_round,
                    "finding_id": fid,
                    "headline": f_meta.get("headline") or fid,
                    "category": f_meta.get("category") or "",
                    "respondent_id": rec.respondent.id,
                    "display_name": rec.respondent.display_name,
                    "role": rec.respondent.role,
                    "reason_code": rec.reason_code,
                    "note": rec.note or "",
                    "decided_at": rec.decided_at,
                }
            )

        # Side-by-side conflicts feed
        if sess.status == STATUS_CONFLICT_RESOLUTION:
            spec_ctx = sess.current_spec or snap.get("contract_summary")
            for item in snap.get("conflicts") or []:
                fid = str(item.get("finding_id") or "")
                resps = list(item.get("responses") or [])
                accept_votes = [r for r in resps if r.get("verdict") == "accept"]
                reject_votes = [r for r in resps if r.get("verdict") == "reject"]
                defer_votes = [r for r in resps if r.get("verdict") == "defer"]
                pres = item.get("presentation") or (
                    present_finding_cached(
                        spec_ctx,
                        item,
                        spec_hash=sess.current_spec_hash,
                        finding_id=fid,
                    )
                    if (sess.current_spec_hash and fid)
                    else present_finding(spec_ctx, item)
                )
                conflicts_feed.append(
                    {
                        "session_id": sess.id,
                        "method_name": method_name,
                        "round": active_round,
                        "arbiter": sess.policy.arbiter,
                        "finding_id": fid,
                        "category": item.get("category") or "",
                        "headline": item.get("headline") or fid,
                        "inputs": item.get("inputs") or {},
                        "output": item.get("output"),
                        "presentation": pres,
                        "accept_votes": accept_votes,
                        "reject_votes": reject_votes,
                        "defer_votes": defer_votes,
                    }
                )

    stakeholder_matrix = sorted(
        matrix_map.values(),
        key=lambda r: (-int(r["pending_count"]), str(r["respondent_id"])),
    )
    deferred_feed.sort(key=lambda d: str(d.get("decided_at") or ""), reverse=True)

    return {
        "batch_id": batch_id,
        "stakeholder_matrix": stakeholder_matrix,
        "deferred_feed": deferred_feed,
        "conflicts_feed": conflicts_feed,
        "counts": {
            "stakeholders": len(stakeholder_matrix),
            "deferred": len(deferred_feed),
            "conflicts": len(conflicts_feed),
        },
    }
