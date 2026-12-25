"""Optional human-clarified requirement draft artifacts (Roadmap #6 / §3.5).

Produces a structured JSON artifact (`clarified-requirement.json`) summarizing
confirmed/pinned/noted interview decisions alongside the original plain-English
requirement for human editing and optional inclusion in a signed Witness bundle.

Trust invariant (§0.3): a prose requirement is **never** a formally proven
artifact. `is_proven` MUST remain literally `false` — validation fails closed
otherwise.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CLARIFIED_REQUIREMENT_FORMAT_VERSION = "1"
CLARIFIED_REQUIREMENT_FILENAME = "clarified-requirement.json"
CLARIFIED_ARTIFACT_KIND = "human_clarified_requirement_draft"
UNPROVEN_DISCLAIMER = (
    "Human-edited plain-English draft — NOT a formally verified artifact. "
    "Formal guarantees apply strictly to the locked Dafny contracts and compiled code."
)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _format_inputs(inputs: Any) -> str:
    if isinstance(inputs, dict):
        return ", ".join(f"{k}={v}" for k, v in inputs.items())
    return str(inputs or "")


def _build_suggested_clarification(
    method_name: str,
    original_req: str,
    confirmations: list[dict[str, Any]],
) -> str:
    lines: list[str] = []
    if original_req:
        lines.append(original_req.strip())
    clarifications: list[str] = []
    for c in confirmations:
        if not isinstance(c, dict):
            continue
        accepted = bool(c.get("accepted", True))
        status = "Confirmed" if accepted else "Rejected"
        if c.get("pinned"):
            status = "Confirmed (pinned)"
        inp = _format_inputs(c.get("inputs"))
        out = c.get("output")
        note = str(c.get("note") or "").strip()
        concern = str(c.get("human_concern") or "").strip()
        if inp and out is not None and str(out) != "":
            core = f"{status}: for {inp}, output {out}"
        elif inp:
            core = f"{status}: case {inp}"
        else:
            core = status
        detail = note or concern
        clarifications.append(f"- {core} — {detail}" if detail else f"- {core}")
    if clarifications:
        lines.append("")
        lines.append(f"Confirmed clarifications for {method_name}:")
        lines.extend(clarifications)
    return "\n".join(lines).strip()


def draft_clarified_requirement_from_locks(
    locked_paths: list[Path],
    *,
    author: str,
    edited_text: str | None = None,
    human_edited: bool = False,
) -> dict[str, Any]:
    """Build a `clarified-requirement.json` payload from one or more `*.locked.json` specs."""
    if not locked_paths:
        raise ValueError("At least one locked spec JSON path is required.")
    clean_author = str(author or "").strip()
    if not clean_author:
        raise ValueError("Author must be a non-empty string.")

    source_specs: list[dict[str, str]] = []
    per_function: list[dict[str, Any]] = []
    orig_parts: list[str] = []
    clar_parts: list[str] = []

    for raw_path in locked_paths:
        path = Path(raw_path)
        if not path.is_file():
            raise FileNotFoundError(f"Locked spec not found: {path}")
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"Invalid locked spec JSON object: {path}")
        method_name = str(data.get("method_name") or path.stem.replace(".locked", "")).strip()
        orig_req = str(data.get("requirement") or "").strip()
        confs = [c for c in (data.get("confirmations") or []) if isinstance(c, dict)]
        suggested = _build_suggested_clarification(method_name, orig_req, confs)

        source_specs.append(
            {
                "method_name": method_name,
                "locked_spec_sha256": _sha256_file(path),
            }
        )
        per_function.append(
            {
                "method_name": method_name,
                "original_requirement": orig_req,
                "clarified_requirement": suggested,
                "decisions_referenced": len(confs),
            }
        )
        if len(locked_paths) > 1:
            orig_parts.append(f"{method_name}: {orig_req}" if orig_req else f"{method_name}: (unspecified)")
            clar_parts.append(f"{method_name}: {suggested}" if suggested else f"{method_name}: (unspecified)")
        else:
            if orig_req:
                orig_parts.append(orig_req)
            if suggested:
                clar_parts.append(suggested)

    original_requirement = "\n\n".join(orig_parts).strip() or "(no original requirement recorded)"
    clarified_requirement = (
        edited_text.strip()
        if (edited_text is not None and edited_text.strip())
        else ("\n\n".join(clar_parts).strip() or original_requirement)
    )

    return {
        "format_version": CLARIFIED_REQUIREMENT_FORMAT_VERSION,
        "artifact_kind": CLARIFIED_ARTIFACT_KIND,
        "is_proven": False,
        "disclaimer": UNPROVEN_DISCLAIMER,
        "author": clean_author,
        "edited_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "human_edited": bool(human_edited or (edited_text is not None and edited_text.strip())),
        "source_locked_specs": source_specs,
        "original_requirement": original_requirement,
        "clarified_requirement": clarified_requirement,
        "per_function": per_function,
    }


def validate_clarified_requirement(data: Any) -> list[str]:
    """Validate a `clarified-requirement.json` payload. Empty list means valid."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["clarified-requirement.json must be a JSON object"]

    if str(data.get("format_version") or "") != CLARIFIED_REQUIREMENT_FORMAT_VERSION:
        errors.append(
            f"Unsupported format_version {data.get('format_version')!r} "
            f"(expected {CLARIFIED_REQUIREMENT_FORMAT_VERSION!r})"
        )
    if data.get("artifact_kind") != CLARIFIED_ARTIFACT_KIND:
        errors.append(
            f"Invalid artifact_kind {data.get('artifact_kind')!r} "
            f"(expected {CLARIFIED_ARTIFACT_KIND!r})"
        )
    if data.get("is_proven") is not False:
        errors.append("clarified-requirement.json must set `is_proven` to false (prose drafts are never proven)")

    for req_key in ("disclaimer", "author", "original_requirement", "clarified_requirement"):
        val = data.get(req_key)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"clarified-requirement.json missing non-empty string field {req_key!r}")

    if not isinstance(data.get("source_locked_specs"), list):
        errors.append("clarified-requirement.json `source_locked_specs` must be an array")

    return errors
