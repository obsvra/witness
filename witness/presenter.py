"""Grounded plain-English presenter for Witness human review cards (Phase A).

Translates formal Dafny finding metadata and camelCase/snake_case parameter names
into plain English for non-engineer stakeholders while enforcing a strict
soundness invariant: **verified input and output literals are NEVER rewritten,
summarized, or paraphrased**.
"""

from __future__ import annotations

import os
import re
import threading
from typing import Any

CATEGORY_META: dict[str, dict[str, str]] = {
    "A": {
        "label": "Potential Loophole",
        "tone": "warn",
        "subtitle": "Current draft allows this output — confirm whether this is intended or a bug.",
    },
    "B": {
        "label": "Boundary Case",
        "tone": "info",
        "subtitle": "Edge input within the stated rules — confirm expected behavior.",
    },
    "C": {
        "label": "Scope Assumption",
        "tone": "neutral",
        "subtitle": "Current draft excludes this input — confirm that exclusion.",
    },
}

REJECT_REASONS: list[dict[str, str]] = [
    {"code": "wrong_rounding", "label": "Wrong rounding / tie-break"},
    {"code": "wrong_calculation", "label": "Wrong calculation"},
    {"code": "reject_input", "label": "Input should be rejected"},
    {"code": "missing_rule", "label": "Missing rule / exception"},
    {"code": "wrong_output", "label": "Wrong return value"},
    {"code": "other", "label": "Other"},
]

DEFER_REASONS: list[dict[str, str]] = [
    {"code": "needs_other_owner", "label": "Needs another owner"},
    {"code": "need_more_context", "label": "Need more context"},
    {"code": "requirement_unclear", "label": "Original requirement is unclear"},
    {"code": "other", "label": "Other"},
]

_REASON_LABEL_MAP: dict[str, str] = {
    item["code"]: item["label"] for item in (REJECT_REASONS + DEFER_REASONS)
}

_CAMEL_RE = re.compile(r"(?<=[a-z0-9])([A-Z])")
_MULTI_UPPER_RE = re.compile(r"([A-Z]+)([A-Z][a-z])")


def presenter_enabled(explicit: bool | None = None) -> bool:
    """Plain-English presentation is on by default, opt-out via ``WITNESS_NO_PRESENTER``."""
    if explicit is not None:
        return bool(explicit)
    raw = os.environ.get("WITNESS_NO_PRESENTER", "").strip().lower()
    return raw not in ("1", "true", "yes", "on")


def reason_label(code: str | None) -> str | None:
    if not code:
        return None
    clean = str(code).strip()
    return _REASON_LABEL_MAP.get(clean, clean.replace("_", " ").capitalize())


def humanize_identifier(name: str) -> str:
    """Convert camelCase / snake_case identifiers into readable field labels."""
    clean = str(name or "").strip()
    if not clean:
        return ""
    s = clean.replace("_", " ")
    s = _MULTI_UPPER_RE.sub(r"\1 \2", s)
    s = _CAMEL_RE.sub(r" \1", s)
    words = [w for w in s.split() if w]
    if not words:
        return clean
    out: list[str] = []
    for idx, word in enumerate(words):
        lw = word.lower()
        if lw == "bps":
            out.append("(bps)")
        elif lw == "pct":
            out.append("(%)")
        elif lw in ("id", "usd", "api"):
            out.append(lw.upper())
        elif idx == 0:
            out.append(word[0].upper() + word[1:].lower())
        else:
            out.append(word.lower())
    return " ".join(out)


def _attr_or_key(obj: Any, key: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _extract_method_and_return(spec: Any) -> tuple[str, str]:
    if spec is None:
        return "Function", "result"
    method_name = str(_attr_or_key(spec, "method_name", "") or "Function")
    return_name = str(_attr_or_key(spec, "return_name", "") or "").strip()
    if not return_name:
        sig = str(_attr_or_key(spec, "signature", "") or "")
        # signature format: "MethodName(...) -> return_name: ReturnType"
        if "->" in sig:
            rhs = sig.split("->", 1)[1].strip()
            return_name = rhs.split(":", 1)[0].strip()
    return method_name, (return_name or "result")


def _default_card_title(
    category: str,
    method_name: str,
    input_rows: list[dict[str, str]],
    output_row: dict[str, str] | None,
    *,
    output_unique: bool | None = None,
) -> str:
    first_input = f"{input_rows[0]['label'].lower()} = {input_rows[0]['value']}" if input_rows else "this input"
    if len(input_rows) == 2:
        first_input = (
            f"{input_rows[0]['label'].lower()} = {input_rows[0]['value']} and "
            f"{input_rows[1]['label'].lower()} = {input_rows[1]['value']}"
        )
    if category == "C" or output_row is None:
        return f"{humanize_identifier(method_name)} excludes {first_input}"
    verb = "may return" if output_unique is False else "returns"
    return f"When {first_input}, current draft {verb} {output_row['value']}"


def _default_decision_question(
    category: str,
    method_name: str,
    input_rows: list[dict[str, str]],
    output_row: dict[str, str] | None,
    *,
    output_unique: bool | None = None,
    use_plain: bool = True,
) -> str:
    def _lbl(row: dict[str, str]) -> str:
        return row["label"].lower() if use_plain else row["label"]

    if not input_rows:
        input_desc = "this input"
    elif len(input_rows) == 1:
        input_desc = f"{_lbl(input_rows[0])} = {input_rows[0]['value']}"
    elif len(input_rows) == 2:
        input_desc = (
            f"{_lbl(input_rows[0])} = {input_rows[0]['value']} and "
            f"{_lbl(input_rows[1])} = {input_rows[1]['value']}"
        )
    else:
        input_desc = ", ".join(f"{_lbl(r)} = {r['value']}" for r in input_rows)

    if category == "C" or output_row is None:
        if input_rows:
            target = humanize_identifier(method_name) if use_plain else method_name
            return f"Does excluding {input_desc} from {target} match your intent?"
        return "Does keeping this scope restriction in the current draft match your intent?"
    if output_unique is False:
        return f"Does allowing {output_row['value']} when {input_desc} match your intent?"
    return f"Does returning {output_row['value']} when {input_desc} match your intent?"


def _default_accept_consequence(
    category: str,
    output_row: dict[str, str] | None,
) -> str:
    if category == "C" or output_row is None:
        return "Yes keeps this scope restriction in the verified spec. No sends the spec back to be revised."
    return f"Yes permits the verified code to return {output_row['value']} for these inputs. No sends the spec back to be revised."


def present_finding(
    spec: Any,
    finding: Any,
    *,
    enabled: bool | None = None,
) -> dict[str, Any]:
    """Build a strictly grounded presentation dict for a verified Finding or finding metadata dict.

    Never alters literal input or output strings from the verified Finding.
    """
    use_plain = presenter_enabled(enabled)
    method_name, return_name = _extract_method_and_return(spec)

    cat = str(_attr_or_key(finding, "category", "B") or "B").strip().upper()
    raw_inputs = _attr_or_key(finding, "inputs", {}) or {}
    if not isinstance(raw_inputs, dict):
        raw_inputs = {}
    output = _attr_or_key(finding, "output", None)
    output_unique = _attr_or_key(finding, "output_unique", None)
    human_concern = str(_attr_or_key(finding, "human_concern", "") or "").strip()
    headline = str(_attr_or_key(finding, "headline", "") or "").strip()

    piggy_title = str(_attr_or_key(finding, "card_title", "") or "").strip()
    piggy_summary = str(_attr_or_key(finding, "plain_summary", "") or "").strip()
    piggy_conseq = str(_attr_or_key(finding, "accept_consequence", "") or "").strip()

    input_rows = [
        {
            "name": str(k),
            "label": humanize_identifier(str(k)) if use_plain else str(k),
            "value": str(v),
        }
        for k, v in raw_inputs.items()
    ]
    output_row = (
        {
            "name": return_name,
            "label": humanize_identifier(return_name) if use_plain else return_name,
            "value": str(output),
        }
        if output is not None and str(output) != ""
        else None
    )

    meta = CATEGORY_META.get(
        cat,
        {
            "label": f"Edge Case ({cat})",
            "tone": "neutral",
            "subtitle": "Review this verified case against your intent.",
        },
    )

    decision_question = _default_decision_question(
        cat, method_name, input_rows, output_row, output_unique=output_unique, use_plain=use_plain
    )

    if not use_plain:
        return {
            "presenter_mode": "raw",
            "category_label": f"Category {cat}",
            "category_tone": meta["tone"],
            "category_subtitle": "",
            "card_title": headline or f"Category {cat}: {method_name}",
            "decision_question": decision_question,
            "plain_summary": human_concern or headline,
            "accept_consequence": "",
            "input_rows": input_rows,
            "output_row": output_row,
        }

    return {
        "presenter_mode": "plain",
        "category_label": meta["label"],
        "category_tone": meta["tone"],
        "category_subtitle": meta["subtitle"],
        "card_title": piggy_title
        or _default_card_title(cat, method_name, input_rows, output_row, output_unique=output_unique),
        "decision_question": decision_question,
        "plain_summary": piggy_summary or human_concern or meta["subtitle"],
        "accept_consequence": piggy_conseq or _default_accept_consequence(cat, output_row),
        "input_rows": input_rows,
        "output_row": output_row,
    }


_PRESENTATION_CACHE_LOCK = threading.Lock()
_PRESENTATION_CACHE: dict[tuple[str, str, bool], dict[str, Any]] = {}
_PRESENTATION_CACHE_MAX = 512


def _clone_presentation(pres: dict[str, Any]) -> dict[str, Any]:
    return {
        **pres,
        "input_rows": [dict(r) for r in (pres.get("input_rows") or [])],
        "output_row": dict(pres["output_row"]) if isinstance(pres.get("output_row"), dict) else pres.get("output_row"),
    }


def present_finding_cached(
    spec: Any,
    finding: Any,
    *,
    spec_hash: str,
    finding_id: str,
    enabled: bool | None = None,
) -> dict[str, Any]:
    """Thread-safe cached wrapper around `present_finding` keyed by `(spec_hash, finding_id, enabled)`.

    Returns an isolated copy so callers can never mutate cached entries, and never
    rewrites verified input/output literals.
    """
    use_plain = presenter_enabled(enabled)
    key = (str(spec_hash), str(finding_id), use_plain)
    with _PRESENTATION_CACHE_LOCK:
        cached = _PRESENTATION_CACHE.get(key)
        if cached is not None:
            return _clone_presentation(cached)

    pres = present_finding(spec, finding, enabled=use_plain)
    with _PRESENTATION_CACHE_LOCK:
        if len(_PRESENTATION_CACHE) >= _PRESENTATION_CACHE_MAX:
            _PRESENTATION_CACHE.pop(next(iter(_PRESENTATION_CACHE)))
        _PRESENTATION_CACHE[key] = _clone_presentation(pres)
    return _clone_presentation(pres)


def clear_presentation_cache() -> None:
    """Clear the in-memory grounded presentation cache."""
    with _PRESENTATION_CACHE_LOCK:
        _PRESENTATION_CACHE.clear()


def build_ratification_examples(
    contract_summary: dict[str, Any] | None,
    round_history: list[dict[str, Any]],
    responses: list[Any] | None = None,
    *,
    limit: int = 6,
) -> list[dict[str, Any]]:
    """Collect representative concrete accepted behaviors for zero-finding ratification screens."""
    examples: list[dict[str, Any]] = []
    seen: set[str] = set()
    for rnd in round_history or []:
        rnum = rnd.get("round")
        for item in rnd.get("items") or []:
            if not item.get("accepted"):
                continue
            headline = str(item.get("headline") or "").strip()
            concern = str(item.get("human_concern") or "").strip()
            key = headline.lower()
            if not headline or key in seen:
                continue
            seen.add(key)
            examples.append(
                {
                    "round": rnum,
                    "headline": headline,
                    "summary": concern or headline,
                    "note": item.get("note") or None,
                    "decided_by": item.get("decided_by") or None,
                }
            )
            if len(examples) >= limit:
                return examples
    return examples
