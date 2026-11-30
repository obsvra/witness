"""Unified structured-output LLM adapter for Witness pipeline stages.

Decouples stages [1], [2], and [6] from any single vendor SDK so each stage
can route independently to:
  - Google Gemini Developer API (`google-genai`, `GOOGLE_API_KEY` or `GEMINI_API_KEY`)
  - Anthropic (`anthropic`, `ANTHROPIC_API_KEY`)
  - OpenRouter / OpenAI-compatible endpoints (`openai`, `OPENROUTER_API_KEY` or `OPENAI_API_KEY`)

Design goals:
- Model and provider selection stay runtime config (args -> stage env vars ->
  provider default -> legacy stage default), never hardcoded to one vendor.
- Structured output is enforced at the API level on every provider:
  Gemini uses `response_mime_type="application/json"` + `response_json_schema`
  (with optional `thinking_budget` and `cached_content`), Anthropic uses forced
  `tool_choice`, and OpenAI/OpenRouter uses forced function calling with retry
  on transient empty-choices responses.
- Full backward compatibility with existing duck-typed test fakes: passing a
  fake client with `.messages` (Anthropic), `.chat` (OpenAI/OpenRouter),
  `.models` (Gemini), or `.call_structured` (adapter protocol) routes cleanly
  without requiring live credentials.
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass
from typing import Any, Callable

from witness.envfile import load_env

OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
MAX_OPENAI_EMPTY_RETRIES = 3
OPENAI_RETRY_DELAY_SECONDS = 2
GEMINI_MIN_OUTPUT_TOKENS = 16384
GEMINI_DEFAULT_THINKING_BUDGET = 4096
GEMINI_FALLBACK_THINKING_BUDGET = 1024
_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)

# Empirically validated Gemini Developer API defaults per stage.
GEMINI_STAGE_DEFAULTS: dict[int, str] = {
    1: "gemini-4-neon",
    2: "gemini-4-hydrogen",
    6: "gemini-4-neon",
}

SUPPORTED_PROVIDERS = ("gemini", "anthropic", "openrouter", "openai")


@dataclass(frozen=True)
class StageConfig:
    model: str
    provider: str
    thinking_budget: int | None = None
    cached_content: str | None = None


@dataclass(frozen=True)
class StructuredRequest:
    system_prompt: str
    user_content: str
    tool_name: str
    tool_description: str
    json_schema: dict[str, Any]
    model: str
    max_tokens: int = 2048
    provider: str | None = None
    thinking_budget: int | None = None
    cached_content: str | None = None


def infer_provider(model: str, explicit_provider: str | None = None) -> str:
    """Determine which SDK provider handles `model`.

    An explicit provider always wins; otherwise infer from the model slug:
      - `gemini*` / `models/gemini*` -> "gemini"
      - `claude*`                    -> "anthropic"
      - anything else                -> "openrouter"
    """
    if explicit_provider:
        normalized = explicit_provider.strip().lower()
        if normalized not in SUPPORTED_PROVIDERS:
            raise ValueError(
                f"Unsupported LLM provider {explicit_provider!r}. "
                f"Expected one of: {', '.join(SUPPORTED_PROVIDERS)}"
            )
        return normalized

    lower = model.strip().lower()
    if lower.startswith("gemini") or lower.startswith("models/gemini"):
        return "gemini"
    if lower.startswith("claude"):
        return "anthropic"
    return "openrouter"


def _parse_optional_int(raw: str | None, env_name: str) -> int | None:
    if raw is None or not raw.strip():
        return None
    try:
        return int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{env_name} must be an integer, got {raw!r}") from exc


def resolve_stage_config(
    stage: int,
    *,
    model: str | None = None,
    provider: str | None = None,
    default_model: str,
    thinking_budget: int | None = None,
    cached_content: str | None = None,
    load_dotenv: bool = False,
    auto_detect_key: bool = False,
) -> StageConfig:
    """Resolve model, provider, thinking_budget, and cached_content for a stage.

    Precedence:
      1. Explicit function arguments
      2. Stage-specific env vars (`WITNESS_STAGE{stage}_MODEL`,
         `WITNESS_STAGE{stage}_PROVIDER`, `WITNESS_STAGE{stage}_THINKING_BUDGET`,
         `WITNESS_STAGE{stage}_CACHED_CONTENT`)
      3. Global default provider (`WITNESS_DEFAULT_PROVIDER`) — when set to
         `"gemini"` with no explicit stage model, selects `GEMINI_STAGE_DEFAULTS[stage]`
      4. When `auto_detect_key=True` (live calls with no injected test client)
         and the legacy default provider's key is missing while `GOOGLE_API_KEY`
         (or `GEMINI_API_KEY`) is set, automatically selects Gemini defaults
      5. `default_model` (preserving existing Anthropic/OpenRouter defaults)
    """
    if load_dotenv:
        load_env()

    stage_provider_env = os.environ.get(f"WITNESS_STAGE{stage}_PROVIDER") or None
    global_provider_env = os.environ.get("WITNESS_DEFAULT_PROVIDER") or None
    explicit_provider = provider or stage_provider_env

    stage_model_env = os.environ.get(f"WITNESS_STAGE{stage}_MODEL") or None
    resolved_model = model or stage_model_env

    if resolved_model is None:
        effective_default_provider = explicit_provider or global_provider_env
        if effective_default_provider and effective_default_provider.strip().lower() == "gemini":
            resolved_model = GEMINI_STAGE_DEFAULTS.get(stage, "gemini-4-neon")
        elif auto_detect_key and not effective_default_provider:
            legacy_provider = infer_provider(default_model)
            has_google = bool(os.environ.get("GOOGLE_API_KEY") or os.environ.get("GEMINI_API_KEY"))
            has_legacy_key = (
                bool(os.environ.get("ANTHROPIC_API_KEY"))
                if legacy_provider == "anthropic"
                else bool(os.environ.get("OPENROUTER_API_KEY"))
                if legacy_provider == "openrouter"
                else bool(os.environ.get("OPENAI_API_KEY"))
            )
            if not has_legacy_key and has_google:
                resolved_model = GEMINI_STAGE_DEFAULTS.get(stage, "gemini-4-neon")
            else:
                resolved_model = default_model
        else:
            resolved_model = default_model

    resolved_provider = infer_provider(resolved_model, explicit_provider)

    resolved_thinking = (
        thinking_budget
        if thinking_budget is not None
        else _parse_optional_int(
            os.environ.get(f"WITNESS_STAGE{stage}_THINKING_BUDGET"),
            f"WITNESS_STAGE{stage}_THINKING_BUDGET",
        )
    )
    resolved_cache = cached_content or os.environ.get(f"WITNESS_STAGE{stage}_CACHED_CONTENT") or None

    return StageConfig(
        model=resolved_model,
        provider=resolved_provider,
        thinking_budget=resolved_thinking,
        cached_content=resolved_cache,
    )


def _build_client(provider: str) -> Any:
    load_env()
    if provider == "gemini":
        from google import genai

        api_key = os.environ.get("GOOGLE_API_KEY") or os.environ.get("GEMINI_API_KEY")
        if not api_key:
            raise KeyError("GOOGLE_API_KEY (or GEMINI_API_KEY) must be set to use the Gemini provider")
        return genai.Client(api_key=api_key)

    if provider == "anthropic":
        import anthropic

        return anthropic.Anthropic()

    if provider == "openrouter":
        import openai

        return openai.OpenAI(base_url=OPENROUTER_BASE_URL, api_key=os.environ["OPENROUTER_API_KEY"])

    if provider == "openai":
        import openai

        return openai.OpenAI()

    raise ValueError(f"Unsupported LLM provider {provider!r}")


def _call_anthropic(request: StructuredRequest, client: Any) -> dict[str, Any]:
    tool = {
        "name": request.tool_name,
        "description": request.tool_description,
        "input_schema": request.json_schema,
    }
    response = client.messages.create(
        model=request.model,
        max_tokens=request.max_tokens,
        system=request.system_prompt,
        tools=[tool],
        tool_choice={"type": "tool", "name": request.tool_name},
        messages=[{"role": "user", "content": request.user_content}],
    )
    for block in response.content:
        if getattr(block, "type", None) == "tool_use":
            return block.input
    raise ValueError(f"Anthropic model did not return a tool_use block for {request.tool_name!r}")


def _call_openai_compat(
    request: StructuredRequest,
    client: Any,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    tool = {
        "type": "function",
        "function": {
            "name": request.tool_name,
            "description": request.tool_description,
            "parameters": request.json_schema,
        },
    }
    kwargs: dict[str, Any] = {
        "model": request.model,
        "messages": [
            {"role": "system", "content": request.system_prompt},
            {"role": "user", "content": request.user_content},
        ],
        "tools": [tool],
        "tool_choice": {"type": "function", "function": {"name": request.tool_name}},
    }

    # Retry on confirmed OpenRouter free-tier transient failure: response with
    # choices=None/empty and no exception raised.
    last_detail = None
    response = None
    for attempt in range(1, MAX_OPENAI_EMPTY_RETRIES + 1):
        candidate = client.chat.completions.create(**kwargs)
        if getattr(candidate, "choices", None):
            response = candidate
            break
        last_detail = f"attempt {attempt}/{MAX_OPENAI_EMPTY_RETRIES}: response.choices was empty/None"
        if attempt < MAX_OPENAI_EMPTY_RETRIES:
            sleep_fn(OPENAI_RETRY_DELAY_SECONDS)

    if response is None:
        raise RuntimeError(
            f"OpenAI-compatible provider returned no usable choices after {MAX_OPENAI_EMPTY_RETRIES} attempts "
            f"(likely a transient provider issue, not a request problem). Last: {last_detail}"
        )

    message = response.choices[0].message
    tool_calls = getattr(message, "tool_calls", None)
    if not tool_calls:
        raise ValueError(f"Model ignored tool_choice; got plain content instead: {getattr(message, 'content', None)!r}")
    raw_args = tool_calls[0].function.arguments
    data = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object from tool call {request.tool_name!r}, got {type(data).__name__}")
    return data


def _default_gemini_thinking_budget() -> int | None:
    raw = os.environ.get("WITNESS_DEFAULT_THINKING_BUDGET")
    if raw is None:
        return GEMINI_DEFAULT_THINKING_BUDGET
    stripped = raw.strip().lower()
    if stripped in ("", "none", "unbounded", "off"):
        return None
    try:
        return int(stripped)
    except ValueError:
        return GEMINI_DEFAULT_THINKING_BUDGET


def _call_gemini(request: StructuredRequest, client: Any) -> dict[str, Any]:
    from google.genai import types

    # Gemini thinking models count `thoughts_token_count` against
    # `max_output_tokens`. Bounding thinking by default (4096) and reserving
    # >= 8192 tokens above it prevents a long redraft from burning all 16,384
    # tokens in reasoning and emitting empty text (`MAX_TOKENS`). If a call
    # still hits `MAX_TOKENS`, we retry once with a tighter thinking budget.
    initial_budget = (
        request.thinking_budget
        if request.thinking_budget is not None
        else _default_gemini_thinking_budget()
    )
    attempts: list[tuple[int | None, int]] = [
        (
            initial_budget,
            max(
                request.max_tokens,
                (initial_budget + max(request.max_tokens, 8192)) if initial_budget is not None else GEMINI_MIN_OUTPUT_TOKENS,
                GEMINI_MIN_OUTPUT_TOKENS,
            ),
        ),
        (GEMINI_FALLBACK_THINKING_BUDGET, 32768),
    ]

    last_error: ValueError | None = None
    for idx, (budget, max_out) in enumerate(attempts):
        config_kwargs: dict[str, Any] = {
            "max_output_tokens": max_out,
            "response_mime_type": "application/json",
            "response_json_schema": request.json_schema,
        }
        if request.cached_content:
            # Gemini disallows passing system_instruction alongside cached_content
            # because the system prompt lives inside the cached context resource.
            config_kwargs["cached_content"] = request.cached_content
        else:
            config_kwargs["system_instruction"] = request.system_prompt

        if budget is not None:
            config_kwargs["thinking_config"] = types.ThinkingConfig(thinking_budget=budget)

        config = types.GenerateContentConfig(**config_kwargs)
        response = client.models.generate_content(
            model=request.model,
            contents=request.user_content,
            config=config,
        )

        parsed = getattr(response, "parsed", None)
        if isinstance(parsed, dict):
            return parsed

        candidates = getattr(response, "candidates", None) or []
        finish_reason = getattr(candidates[0], "finish_reason", None) if candidates else None
        usage = getattr(response, "usage_metadata", None)
        thoughts = getattr(usage, "thoughts_token_count", None) if usage else None
        diag_suffix = f" (finish_reason={finish_reason}, thoughts_tokens={thoughts})" if finish_reason or thoughts else ""
        hit_max_tokens = "MAX_TOKENS" in str(finish_reason or "").upper()

        raw_text = getattr(response, "text", None)
        if not raw_text:
            last_error = ValueError(
                f"Gemini model {request.model!r} returned empty text for structured output "
                f"{request.tool_name!r}{diag_suffix}"
            )
            if hit_max_tokens and idx + 1 < len(attempts):
                continue
            raise last_error

        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            fence_match = _JSON_FENCE_RE.search(raw_text)
            if fence_match:
                try:
                    data = json.loads(fence_match.group(1))
                except json.JSONDecodeError:
                    last_error = ValueError(
                        f"Gemini model {request.model!r} returned invalid JSON{diag_suffix}: {raw_text[:200]!r}"
                    )
                    if hit_max_tokens and idx + 1 < len(attempts):
                        continue
                    raise last_error from exc
            else:
                last_error = ValueError(
                    f"Gemini model {request.model!r} returned invalid JSON{diag_suffix}: {raw_text[:200]!r}"
                )
                if hit_max_tokens and idx + 1 < len(attempts):
                    continue
                raise last_error from exc

        if not isinstance(data, dict):
            raise ValueError(f"Expected JSON object from Gemini structured output, got {type(data).__name__}")
        return data

    assert last_error is not None
    raise last_error


def call_structured(
    request: StructuredRequest,
    *,
    client: Any = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Execute a structured-output LLM call across Gemini, Anthropic, or OpenAI/OpenRouter.

    When `client` is provided, dispatches by client shape so existing test fakes
    work unchanged:
      - `.call_structured` -> direct adapter protocol
      - `.models`          -> Gemini (`google.genai.Client`)
      - `.messages`        -> Anthropic (`anthropic.Anthropic`)
      - `.chat`            -> OpenAI / OpenRouter (`openai.OpenAI`)
    """
    if client is not None:
        if hasattr(client, "call_structured"):
            return client.call_structured(request)
        if hasattr(client, "models"):
            return _call_gemini(request, client)
        if hasattr(client, "messages"):
            return _call_anthropic(request, client)
        if hasattr(client, "chat"):
            return _call_openai_compat(request, client, sleep_fn=sleep_fn)
        raise TypeError(
            "Injected client must expose one of .call_structured, .models (Gemini), "
            ".messages (Anthropic), or .chat (OpenAI/OpenRouter)"
        )

    provider = infer_provider(request.model, request.provider)
    real_client = _build_client(provider)
    if provider == "gemini":
        return _call_gemini(request, real_client)
    if provider == "anthropic":
        return _call_anthropic(request, real_client)
    return _call_openai_compat(request, real_client, sleep_fn=sleep_fn)
