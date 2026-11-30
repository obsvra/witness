"""Headless `agy -p` adapter for cross-family local evaluations.

Implements the `.call_structured(request)` duck-typed protocol expected by
`witness.llm.call_structured`, so any pipeline stage (`draft_spec`,
`critique_spec`, `converge_spec`, `implement_and_verify`) can benchmark
Gemini, Claude, and GPT-OSS slugs via `agy` with zero changes to `witness/`.

Safety & quota rules:
  - Every `agy -p` invocation runs inside a fresh isolated temporary directory
    with `--sandbox` and `--disable-slash-commands` enabled.
  - Frontier quota-pool slugs (`gemini-4-argon`, `claude-*`, `gpt-oss*`) are
    distinguished from standard sweep slugs (`gemini-4-neon`, `gemini-3.8-flash`)
    so large eval sweeps don't accidentally drain weekly/5-hour frontier pools
    without explicit opt-in.
"""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from witness.llm import StructuredRequest

DEFAULT_AGY_BIN = "agy"
DEFAULT_TIMEOUT_SECONDS = 180
FRONTIER_SWEEP_THRESHOLD = 5

_FRONTIER_PREFIXES = (
    "gemini-4-argon",
    "gemini-4-carbon",
    "claude",
    "gpt-oss",
)

_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)


@dataclass(frozen=True)
class AgyCallRecord:
    model: str
    tool_name: str
    elapsed_seconds: float
    exit_code: int


def classify_quota_tier(model: str) -> str:
    """Classify a model slug as 'frontier_targeted' or 'standard_sweep'."""
    lower = model.strip().lower()
    if any(lower.startswith(prefix) or f"/{prefix}" in lower for prefix in _FRONTIER_PREFIXES):
        return "frontier_targeted"
    return "standard_sweep"


def check_sweep_quota_guard(
    models: list[str],
    case_count: int,
    *,
    allow_frontier_sweep: bool = False,
    threshold: int = FRONTIER_SWEEP_THRESHOLD,
) -> list[str]:
    """Guard against accidentally running large sweeps on frontier quota pools.

    Returns a list of warnings. Raises `ValueError` when a frontier-pool model
    is scheduled for more than `threshold` cases without `allow_frontier_sweep=True`.
    """
    warnings: list[str] = []
    frontier_models = [m for m in models if classify_quota_tier(m) == "frontier_targeted"]
    if not frontier_models:
        return warnings

    if case_count > threshold and not allow_frontier_sweep:
        raise ValueError(
            f"Refusing to run a {case_count}-case eval sweep on frontier quota-pool model(s) "
            f"{', '.join(frontier_models)} (threshold={threshold}). "
            "Use a standard-pool model like 'gemini-4-neon' for large sweeps, reduce --cases, "
            "or pass --allow-frontier-sweep to opt in explicitly."
        )

    warnings.append(
        f"Running targeted benchmark ({case_count} case(s)) against frontier-pool model(s): "
        f"{', '.join(frontier_models)}"
    )
    return warnings


def _extract_json_dict(value: Any) -> dict[str, Any] | None:
    """Recursively unwrap JSON objects from `agy --output-format json` envelopes."""
    if isinstance(value, dict):
        # Check common CLI JSON envelope keys before assuming the dict itself
        # is the structured payload.
        for key in ("structured_output", "structuredOutput"):
            if key in value and isinstance(value[key], dict):
                return value[key]

        for key in ("result", "response", "output", "text", "content", "message"):
            if key in value:
                nested = _extract_json_dict(value[key])
                if nested is not None:
                    return nested

        return value

    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return _extract_json_dict(parsed)
        except json.JSONDecodeError:
            pass

        match = _FENCE_RE.search(text)
        if match:
            try:
                parsed = json.loads(match.group(1))
                if isinstance(parsed, dict):
                    return _extract_json_dict(parsed)
            except json.JSONDecodeError:
                pass

        # Last resort: extract outermost JSON object span.
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end > start:
            try:
                parsed = json.loads(text[start : end + 1])
                if isinstance(parsed, dict):
                    return _extract_json_dict(parsed)
            except json.JSONDecodeError:
                pass

    return None


def parse_agy_json_output(stdout: str) -> dict[str, Any]:
    """Parse structured JSON output returned by `agy -p --output-format json`."""
    raw = stdout.strip()
    if not raw:
        raise ValueError("agy CLI returned empty stdout")

    # Handle NDJSON / multi-line stdout where diagnostic lines precede the JSON.
    parsed = _extract_json_dict(raw)
    if parsed is not None:
        return parsed

    for line in reversed(raw.splitlines()):
        parsed = _extract_json_dict(line)
        if parsed is not None:
            return parsed

    raise ValueError(f"Could not parse JSON object from agy output: {raw[:240]!r}")


def _compose_prompt(request: StructuredRequest) -> str:
    return (
        f"{request.system_prompt.strip()}\n\n"
        f"{request.user_content.strip()}\n\n"
        f"Return ONLY a single JSON object matching the required schema for `{request.tool_name}` "
        "(no markdown prose outside the JSON)."
    )


class AgyCLIClient:
    """Adapter executing `agy -p` inside an isolated sandboxed temp directory."""

    def __init__(
        self,
        *,
        model: str | None = None,
        agy_bin: str = DEFAULT_AGY_BIN,
        effort: str | None = None,
        timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
        runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    ) -> None:
        self.model = model
        self.agy_bin = agy_bin
        self.effort = effort
        self.timeout_seconds = timeout_seconds
        self._runner = runner
        self.calls: list[AgyCallRecord] = []

    def call_structured(self, request: StructuredRequest) -> dict[str, Any]:
        resolved_model = self.model or request.model
        prompt = _compose_prompt(request)

        with tempfile.TemporaryDirectory(prefix="witness_agy_eval_") as tmp:
            schema_path = Path(tmp) / "schema.json"
            schema_path.write_text(json.dumps(request.json_schema, indent=2))

            cmd = [
                self.agy_bin,
                "-p",
                prompt,
                "--model",
                resolved_model,
                "--output-format",
                "json",
                "--json-schema",
                str(schema_path),
                "--sandbox",
                "--disable-slash-commands",
                "--print-timeout",
                f"{self.timeout_seconds}s",
            ]
            if self.effort:
                cmd.extend(["--effort", self.effort])

            t0 = time.monotonic()
            proc = self._runner(
                cmd,
                cwd=tmp,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds + 15,
            )
            elapsed = round(time.monotonic() - t0, 3)

        self.calls.append(
            AgyCallRecord(
                model=resolved_model,
                tool_name=request.tool_name,
                elapsed_seconds=elapsed,
                exit_code=proc.returncode,
            )
        )

        if proc.returncode != 0:
            raise RuntimeError(
                f"agy CLI failed (exit {proc.returncode}) for model={resolved_model!r}: "
                f"{(proc.stderr or proc.stdout).strip()[:300]}"
            )

        return parse_agy_json_output(proc.stdout)
