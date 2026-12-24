"""Unified structured-output LLM adapter for Witness pipeline stages.

Decouples stages [0], [1], [2], and [6] from any single vendor SDK so each stage
can route independently to:
  - Google Gemini Developer API (`google-genai`, `GOOGLE_API_KEY` or `GEMINI_API_KEY`)
  - Anthropic (`anthropic`, `ANTHROPIC_API_KEY`)
  - OpenRouter / OpenAI (`openai`, `OPENROUTER_API_KEY` or `OPENAI_API_KEY`, with optional `WITNESS_OPENAI_BASE_URL` / `OPENAI_BASE_URL`)
  - Amazon Bedrock (`bedrock/<modelId>` or `us.anthropic.*` / `amazon.nova-*` / `meta.*` via Bedrock Converse API; zero-dependency Bearer token via `AWS_BEARER_TOKEN_BEDROCK` / `WITNESS_BEDROCK_API_KEY` or standard AWS IAM/SSO via optional `boto3`)
  - Local OpenAI-compatible servers (`ollama/<model>`, `local/<model>`, `WITNESS_LOCAL_BASE_URL` or `OLLAMA_HOST`, defaulting to Ollama `http://localhost:11434/v1` — compatible with Ollama, LM Studio, vLLM, llama.cpp, and MLX)

Design goals:
- Model and provider selection stay runtime config (args -> stage env vars ->
  provider default -> legacy stage default), never hardcoded to one vendor.
- Structured output is enforced at the API level on every provider:
  Gemini uses `response_mime_type="application/json"` + `response_json_schema`
  (with optional `thinking_budget` and `cached_content`), Anthropic uses forced
  `tool_choice`, OpenAI/OpenRouter uses forced function calling with retry
  on transient empty-choices responses, Amazon Bedrock uses Converse API
  `toolConfig` + forced `toolChoice` (with JSON-prompt fallback for models that
  reject `toolChoice` and throttling retry), and local models default to
  structured `response_format` (`json_schema` with `json_object` fallback, or
  optional `WITNESS_LOCAL_STRUCTURED_MODE=tool_choice`).
- Full backward compatibility with existing duck-typed test fakes: passing a
  fake client with `.messages` (Anthropic), `.chat` (OpenAI/OpenRouter/Local),
  `.models` (Gemini), `.converse` (Amazon Bedrock), or `.call_structured`
  (adapter protocol) routes cleanly without requiring live credentials.
"""

from __future__ import annotations

import json
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable

from witness.envfile import load_env

OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
DEFAULT_LOCAL_BASE_URL = "http://localhost:11434/v1"
DEFAULT_LOCAL_API_KEY = "local"
DEFAULT_BEDROCK_REGION = "us-east-1"
MAX_BEDROCK_THROTTLE_RETRIES = 3
BEDROCK_RETRY_DELAY_SECONDS = 2
MAX_OPENAI_EMPTY_RETRIES = 3
OPENAI_RETRY_DELAY_SECONDS = 2
GEMINI_MIN_OUTPUT_TOKENS = 16384
GEMINI_DEFAULT_THINKING_BUDGET = 4096
GEMINI_FALLBACK_THINKING_BUDGET = 1024
_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)
_OPENAI_SLUG_RE = re.compile(r"^(?:gpt-|o[134](?:$|[-.]))")
_BEDROCK_MODEL_RE = re.compile(
    r"^(?:(?:us|eu|ap|global)\.)?(?:anthropic|amazon|meta|mistral|deepseek|cohere|ai21|qwen|openai)\."
)
_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)

# Empirically validated Gemini Developer API defaults per stage.
GEMINI_STAGE_DEFAULTS: dict[int, str] = {
    1: "gemini-4-neon",
    2: "gemini-4-hydrogen",
    6: "gemini-4-neon",
}

# Recommended Amazon Bedrock Converse API defaults per stage.
BEDROCK_STAGE_DEFAULTS: dict[int, str] = {
    1: "us.anthropic.claude-sonnet-4-5-20250929-v1:0",
    2: "us.anthropic.claude-haiku-4-5-20251001-v1:0",
    6: "us.anthropic.claude-sonnet-4-5-20250929-v1:0",
}

SUPPORTED_PROVIDERS = ("gemini", "anthropic", "openrouter", "openai", "bedrock", "local")
_PROVIDER_ALIASES: dict[str, str] = {"ollama": "local", "aws": "bedrock", "aws-bedrock": "bedrock"}
CLI_PROVIDER_CHOICES: tuple[str, ...] = (*SUPPORTED_PROVIDERS, "ollama", "aws")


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


def _normalize_provider_name(raw: str) -> str:
    stripped = raw.strip().lower()
    normalized = _PROVIDER_ALIASES.get(stripped, stripped)
    if normalized not in SUPPORTED_PROVIDERS:
        valid = ", ".join((*SUPPORTED_PROVIDERS, *sorted(_PROVIDER_ALIASES)))
        raise ValueError(f"Unsupported LLM provider {raw!r}. Expected one of: {valid}")
    return normalized


def _strip_local_prefix(model: str) -> str:
    lower = model.strip().lower()
    for prefix in ("ollama/", "local/"):
        if lower.startswith(prefix):
            return model.strip()[len(prefix):]
    return model


def _resolve_local_base_url() -> str:
    explicit = os.environ.get("WITNESS_LOCAL_BASE_URL")
    if explicit and explicit.strip():
        return explicit.strip().rstrip("/")
    ollama_host = os.environ.get("OLLAMA_HOST")
    if ollama_host and ollama_host.strip():
        host = ollama_host.strip().rstrip("/")
        if "://" not in host:
            host = f"http://{host}"
        if not host.endswith("/v1"):
            host = f"{host}/v1"
        return host
    return DEFAULT_LOCAL_BASE_URL


def _resolve_openai_base_url() -> str | None:
    for env_name in ("WITNESS_OPENAI_BASE_URL", "OPENAI_BASE_URL"):
        raw = os.environ.get(env_name)
        if raw and raw.strip():
            return raw.strip()
    return None


def _strip_bedrock_prefix(model: str) -> str:
    stripped = model.strip()
    if stripped.lower().startswith("bedrock/"):
        return stripped[len("bedrock/"):]
    return stripped


def _resolve_bedrock_region() -> str:
    for env_name in ("WITNESS_BEDROCK_REGION", "AWS_REGION", "AWS_DEFAULT_REGION"):
        raw = os.environ.get(env_name)
        if raw and raw.strip():
            return raw.strip()
    return DEFAULT_BEDROCK_REGION


def _resolve_bedrock_endpoint_url() -> str | None:
    raw = os.environ.get("WITNESS_BEDROCK_ENDPOINT_URL")
    if raw and raw.strip():
        return raw.strip().rstrip("/")
    return None


def _resolve_bedrock_bearer_token() -> str | None:
    for env_name in ("WITNESS_BEDROCK_API_KEY", "AWS_BEARER_TOKEN_BEDROCK"):
        raw = os.environ.get(env_name)
        if raw and raw.strip():
            return raw.strip()
    return None


def _local_structured_mode() -> str:
    mode = (os.environ.get("WITNESS_LOCAL_STRUCTURED_MODE") or "json_schema").strip().lower()
    if mode in ("prompt_json", "json_prompt", "plain_json"):
        return "prompt_json"
    if mode in ("tool_required", "required"):
        return "tool_required"
    if mode in ("tool_choice", "tools", "function"):
        return "tool_choice"
    return "json_schema"


def _local_max_tokens(default_min: int, requested: int) -> int:
    raw = (os.environ.get("WITNESS_LOCAL_MAX_TOKENS") or "").strip()
    if raw:
        try:
            parsed = int(raw)
            if parsed > 0:
                return parsed
        except ValueError:
            pass
    return max(requested, default_min)


def _local_reasoning_effort() -> str | None:
    raw = (os.environ.get("WITNESS_LOCAL_REASONING_EFFORT") or "").strip().lower()
    if raw in ("none", "minimal", "low", "medium", "high"):
        return raw
    return None


def _local_uses_json_schema() -> bool:
    return _local_structured_mode() == "json_schema"


def infer_provider(model: str, explicit_provider: str | None = None) -> str:
    """Determine which SDK provider handles `model`.

    An explicit provider always wins; otherwise infer from the model slug:
      - `ollama/<model>` / `local/<model>`          -> "local"
      - `bedrock/<modelId>` / Bedrock profile IDs    -> "bedrock"
      - `gemini*` / `models/gemini*`                 -> "gemini"
      - `claude*`                                    -> "anthropic"
      - `gpt-*` / `o1*` / `o3*` / `o4*`              -> "openai"
      - anything else                                -> "openrouter"
    """
    if explicit_provider:
        return _normalize_provider_name(explicit_provider)

    lower = model.strip().lower()
    if lower.startswith("ollama/") or lower.startswith("local/"):
        return "local"
    if (
        lower.startswith("bedrock/")
        or lower.startswith("arn:aws:bedrock:")
        or lower.startswith("arn:aws-us-gov:bedrock:")
        or _BEDROCK_MODEL_RE.match(lower)
    ):
        return "bedrock"
    if lower.startswith("gemini") or lower.startswith("models/gemini"):
        return "gemini"
    if lower.startswith("claude"):
        return "anthropic"
    if _OPENAI_SLUG_RE.match(lower):
        return "openai"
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
        normalized_default_provider = (
            _normalize_provider_name(effective_default_provider)
            if effective_default_provider
            else None
        )
        if normalized_default_provider == "gemini":
            resolved_model = GEMINI_STAGE_DEFAULTS.get(stage, "gemini-4-neon")
        elif normalized_default_provider == "bedrock":
            resolved_model = (
                (os.environ.get("WITNESS_BEDROCK_MODEL") or "").strip()
                or BEDROCK_STAGE_DEFAULTS.get(stage, BEDROCK_STAGE_DEFAULTS[1])
            )
            explicit_provider = "bedrock"
        elif normalized_default_provider == "local":
            resolved_model = os.environ.get("WITNESS_LOCAL_MODEL") or default_model
            explicit_provider = "local"
        elif auto_detect_key and not effective_default_provider:
            legacy_provider = infer_provider(default_model)
            has_google = bool(os.environ.get("GOOGLE_API_KEY") or os.environ.get("GEMINI_API_KEY"))
            has_bedrock = bool(
                _resolve_bedrock_bearer_token()
                or (os.environ.get("WITNESS_BEDROCK_MODEL") or "").strip()
            )
            has_legacy_key = (
                bool(os.environ.get("ANTHROPIC_API_KEY"))
                if legacy_provider == "anthropic"
                else bool(os.environ.get("OPENROUTER_API_KEY"))
                if legacy_provider == "openrouter"
                else bool(os.environ.get("OPENAI_API_KEY"))
                if legacy_provider == "openai"
                else True
            )
            if not has_legacy_key and has_google:
                resolved_model = GEMINI_STAGE_DEFAULTS.get(stage, "gemini-4-neon")
            elif not has_legacy_key and has_bedrock:
                resolved_model = (
                    (os.environ.get("WITNESS_BEDROCK_MODEL") or "").strip()
                    or BEDROCK_STAGE_DEFAULTS.get(stage, BEDROCK_STAGE_DEFAULTS[1])
                )
                explicit_provider = "bedrock"
            elif not has_legacy_key and (os.environ.get("WITNESS_LOCAL_MODEL") or "").strip():
                resolved_model = os.environ["WITNESS_LOCAL_MODEL"].strip()
                explicit_provider = "local"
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


class _BedrockHTTPError(RuntimeError):
    """HTTP error raised by the Bedrock Bearer-token Converse transport."""

    def __init__(self, status_code: int, body: str):
        super().__init__(f"Bedrock HTTP {status_code}: {body[:300]}")
        self.status_code = status_code
        self.body = body


class _BedrockBearerClient:
    """Zero-dependency HTTPS client for Amazon Bedrock API Keys (`AWS_BEARER_TOKEN_BEDROCK`)."""

    def __init__(
        self,
        *,
        token: str,
        region: str,
        endpoint_url: str | None = None,
        timeout: float = 120.0,
    ):
        self.token = token
        self.region = region
        self.endpoint_url = endpoint_url.rstrip("/") if endpoint_url else None
        self.timeout = timeout

    def converse(self, *, modelId: str, **body: Any) -> dict[str, Any]:
        base_url = self.endpoint_url or f"https://bedrock-runtime.{self.region}.amazonaws.com"
        encoded_model = urllib.parse.quote(modelId, safe="")
        url = f"{base_url}/model/{encoded_model}/converse"
        payload = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=payload,
            method="POST",
            headers={
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
        )
        try:
            import certifi

            ssl_context = ssl.create_default_context(cafile=certifi.where())
        except ImportError:
            ssl_context = ssl.create_default_context()

        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=ssl_context) as resp:
                raw = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace") if exc.fp is not None else str(exc)
            raise _BedrockHTTPError(exc.code, detail) from exc

        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise ValueError(f"Expected JSON object from Bedrock Converse API, got {type(parsed).__name__}")
        return parsed


def _build_client(provider: str) -> Any:
    load_env()
    if provider == "bedrock":
        region = _resolve_bedrock_region()
        endpoint_url = _resolve_bedrock_endpoint_url()
        token = _resolve_bedrock_bearer_token()
        if token:
            return _BedrockBearerClient(token=token, region=region, endpoint_url=endpoint_url)
        try:
            import boto3
        except ImportError as exc:
            raise ImportError(
                "Amazon Bedrock IAM authentication requires `boto3` "
                "(`pip install 'witness-verify[bedrock]'` or `pip install boto3`), "
                "or set AWS_BEARER_TOKEN_BEDROCK for zero-dependency Bedrock API key authentication."
            ) from exc
        kwargs: dict[str, Any] = {"region_name": region}
        if endpoint_url:
            kwargs["endpoint_url"] = endpoint_url
        return boto3.client("bedrock-runtime", **kwargs)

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

        base_url = _resolve_openai_base_url()
        api_key = os.environ.get("WITNESS_OPENAI_API_KEY") or os.environ.get("OPENAI_API_KEY")
        if base_url:
            return openai.OpenAI(base_url=base_url, api_key=api_key or DEFAULT_LOCAL_API_KEY)
        if api_key:
            return openai.OpenAI(api_key=api_key)
        return openai.OpenAI()

    if provider == "local":
        import openai

        base_url = _resolve_local_base_url()
        api_key = (
            os.environ.get("WITNESS_LOCAL_API_KEY")
            or os.environ.get("OLLAMA_API_KEY")
            or DEFAULT_LOCAL_API_KEY
        )
        return openai.OpenAI(base_url=base_url, api_key=api_key)

    raise ValueError(f"Unsupported LLM provider {provider!r}")


def build_provider_client(provider: str) -> Any:
    """Construct the official SDK client for `provider` from current env vars."""
    return _build_client(provider)


def build_anthropic_message_params(request: StructuredRequest) -> dict[str, Any]:
    """Build Anthropic Messages API parameters for a `StructuredRequest`."""
    tool = {
        "name": request.tool_name,
        "description": request.tool_description,
        "input_schema": request.json_schema,
    }
    return {
        "model": request.model,
        "max_tokens": request.max_tokens,
        "system": request.system_prompt,
        "tools": [tool],
        "tool_choice": {"type": "tool", "name": request.tool_name},
        "messages": [{"role": "user", "content": request.user_content}],
    }


def parse_anthropic_structured_response(message: Any, tool_name: str) -> dict[str, Any]:
    """Extract structured tool_use input dict from an Anthropic Message object or dict."""
    content = message.get("content", []) if isinstance(message, dict) else getattr(message, "content", [])
    for block in content or []:
        btype = block.get("type") if isinstance(block, dict) else getattr(block, "type", None)
        if btype == "tool_use":
            binput = block.get("input") if isinstance(block, dict) else getattr(block, "input", None)
            if isinstance(binput, dict):
                return binput
    raise ValueError(f"Anthropic model did not return a tool_use block for {tool_name!r}")


def _call_anthropic(request: StructuredRequest, client: Any) -> dict[str, Any]:
    response = client.messages.create(**build_anthropic_message_params(request))
    return parse_anthropic_structured_response(response, request.tool_name)


_XML_TOOL_CALL_RE = re.compile(r"<tool_call>\s*(.*?)\s*</tool_call>", re.DOTALL | re.IGNORECASE)
_XML_PARAM_RE = re.compile(r"<parameter=([^>\s]+)>\s*(.*?)\s*</parameter>", re.DOTALL | re.IGNORECASE)


def _extract_xml_tool_call(raw_text: str) -> dict[str, Any] | None:
    """Parse raw `<tool_call>` XML/JSON blocks leaked by local inference servers.

    Handles both Qwen3/Qwen4 `<function=...><parameter=k>v</parameter></function>`
    blocks (including repeated list-valued `<parameter=...>` tags) and JSON-style
    `<tool_call>{"name": ..., "arguments": {...}}</tool_call>` blocks.
    """
    cleaned = _THINK_BLOCK_RE.sub("", raw_text).strip()
    blocks = _XML_TOOL_CALL_RE.findall(cleaned)
    if not blocks and "<parameter=" in cleaned:
        blocks = [cleaned]
    for block in blocks:
        params = _XML_PARAM_RE.findall(block)
        if params:
            parsed: dict[str, Any] = {}
            for key, raw_val in params:
                val_str = raw_val.strip()
                try:
                    val: Any = json.loads(val_str)
                except json.JSONDecodeError:
                    val = val_str
                if key in parsed:
                    existing = parsed[key]
                    if isinstance(existing, list) and isinstance(val, list):
                        existing.extend(val)
                    elif isinstance(existing, list):
                        existing.append(val)
                    elif isinstance(val, list):
                        parsed[key] = [existing, *val]
                    else:
                        parsed[key] = [existing, val]
                else:
                    parsed[key] = val
            if parsed:
                return parsed
        try:
            obj = json.loads(block.strip())
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            args = obj.get("arguments")
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = None
            if isinstance(args, dict):
                return args
    return None


def _extract_json_object(raw_text: str, *, model: str) -> dict[str, Any]:
    cleaned = _THINK_BLOCK_RE.sub("", raw_text).strip()
    candidates = [cleaned]
    fence_match = _JSON_FENCE_RE.search(cleaned)
    if fence_match:
        candidates.append(fence_match.group(1).strip())
    first_brace = cleaned.find("{")
    last_brace = cleaned.rfind("}")
    if first_brace != -1 and last_brace > first_brace:
        candidates.append(cleaned[first_brace : last_brace + 1])

    for candidate in candidates:
        if not candidate:
            continue
        try:
            data = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict):
            return data
        raise ValueError(f"Expected JSON object from model {model!r}, got {type(data).__name__}")

    raise ValueError(f"Model {model!r} returned invalid JSON for structured output: {raw_text[:200]!r}")


def _call_openai_compat(
    request: StructuredRequest,
    client: Any,
    sleep_fn: Callable[[float], None] = time.sleep,
    *,
    use_json_schema: bool = False,
    structured_mode: str | None = None,
    is_local: bool = False,
) -> dict[str, Any]:
    wire_model = _strip_local_prefix(request.model)
    mode = structured_mode or ("json_schema" if use_json_schema else "tool_choice")
    kwargs: dict[str, Any]
    if mode == "json_schema":
        # Local servers (Ollama, vLLM, LM Studio, llama.cpp) enforce JSON Schema
        # reliably via GBNF / structured decoding in `response_format`, whereas
        # forced named `tool_choice` is often unsupported or ignored.
        system_prompt = (
            f"{request.system_prompt}\n\n"
            f"Respond ONLY with a valid JSON object for `{request.tool_name}` matching the required schema."
        )
        kwargs = {
            "model": wire_model,
            "max_tokens": _local_max_tokens(4096, request.max_tokens) if is_local else max(request.max_tokens, 4096),
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": request.user_content},
            ],
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": request.tool_name,
                    "strict": True,
                    "schema": request.json_schema,
                },
            },
        }
    elif mode == "prompt_json":
        # Prompt-guided JSON without GBNF `response_format` or `tools`: lets
        # local thinking models (e.g. Qwen4, Inkling-2 in LM Studio) use full
        # chain-of-thought reasoning without GBNF suppressing `<think>` or
        # server-side tool-call parsers dropping/corrupting tool invocations.
        schema_prompt = (
            f"{request.system_prompt}\n\n"
            f"Do NOT call any tools and do NOT write prose outside the JSON.\n"
            f"Respond with a single valid JSON object matching this exact JSON Schema for `{request.tool_name}`:\n"
            f"```json\n{json.dumps(request.json_schema, indent=2)}\n```"
        )
        kwargs = {
            "model": wire_model,
            "max_tokens": _local_max_tokens(16384, request.max_tokens),
            "messages": [
                {"role": "system", "content": schema_prompt},
                {"role": "user", "content": request.user_content},
            ],
        }
        effort = _local_reasoning_effort()
        if effort is not None:
            kwargs["reasoning_effort"] = effort
    else:
        tool = {
            "type": "function",
            "function": {
                "name": request.tool_name,
                "description": request.tool_description,
                "parameters": request.json_schema,
            },
        }
        tool_choice: Any = (
            "required"
            if mode == "tool_required"
            else {"type": "function", "function": {"name": request.tool_name}}
        )
        kwargs = {
            "model": wire_model,
            "messages": [
                {"role": "system", "content": request.system_prompt},
                {"role": "user", "content": request.user_content},
            ],
            "tools": [tool],
            "tool_choice": tool_choice,
        }
        if is_local:
            kwargs["max_tokens"] = _local_max_tokens(16384, request.max_tokens)
            effort = _local_reasoning_effort()
            if effort is not None:
                kwargs["reasoning_effort"] = effort

    if is_local and request.thinking_budget is not None:
        kwargs["extra_body"] = {"thinking_budget": request.thinking_budget}

    # Retry on confirmed OpenRouter free-tier transient failure: response with
    # choices=None/empty and no exception raised. Also fall back once from
    # strict `json_schema` to `json_object` for older local servers, and from
    # named function `tool_choice` to `"required"` for local servers (e.g.
    # LM Studio) that reject object-shaped `tool_choice` with HTTP 400.
    last_detail = None
    response = None
    for attempt in range(1, MAX_OPENAI_EMPTY_RETRIES + 1):
        try:
            candidate = client.chat.completions.create(**kwargs)
        except Exception as exc:
            err_lower = str(exc).lower()
            if (
                mode == "json_schema"
                and kwargs.get("response_format", {}).get("type") == "json_schema"
                and ("json_schema" in err_lower or "response_format" in err_lower)
            ):
                schema_hint = (
                    f"{request.system_prompt}\n\n"
                    f"Respond ONLY with a valid JSON object matching this JSON Schema:\n"
                    f"{json.dumps(request.json_schema)}"
                )
                kwargs["messages"] = [
                    {"role": "system", "content": schema_hint},
                    {"role": "user", "content": request.user_content},
                ]
                kwargs["response_format"] = {"type": "json_object"}
                candidate = client.chat.completions.create(**kwargs)
            elif (
                is_local
                and isinstance(kwargs.get("tool_choice"), dict)
                and ("400" in err_lower or "bad request" in err_lower or "tool_choice" in err_lower)
            ):
                kwargs["tool_choice"] = "required"
                candidate = client.chat.completions.create(**kwargs)
            else:
                raise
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
    if tool_calls:
        raw_args = tool_calls[0].function.arguments
        data = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
        if not isinstance(data, dict):
            raise ValueError(f"Expected JSON object from tool call {request.tool_name!r}, got {type(data).__name__}")
        return data

    content = getattr(message, "content", None)
    if mode in ("json_schema", "prompt_json"):
        if isinstance(content, str) and content.strip():
            return _extract_json_object(content, model=wire_model)
        # Some local servers (e.g. LM Studio with thinking templates under GBNF)
        # place the grammar-constrained JSON inside `reasoning_content` / `reasoning`
        # while leaving `content` empty.
        for attr in ("reasoning_content", "reasoning"):
            alt = getattr(message, attr, None)
            if isinstance(alt, str) and alt.strip():
                return _extract_json_object(alt, model=wire_model)
    elif is_local:
        for text in (
            content,
            getattr(message, "reasoning_content", None),
            getattr(message, "reasoning", None),
        ):
            if not isinstance(text, str) or not text.strip():
                continue
            xml_data = _extract_xml_tool_call(text)
            if xml_data is not None:
                return xml_data
        if isinstance(content, str) and content.strip():
            try:
                return _extract_json_object(content, model=wire_model)
            except ValueError:
                pass

    raise ValueError(f"Model ignored tool_choice; got plain content instead: {content!r}")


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


def build_gemini_generate_config(
    request: StructuredRequest,
    *,
    thinking_budget: int | None = None,
    max_output_tokens: int | None = None,
) -> dict[str, Any]:
    """Build Gemini `GenerateContentConfig` kwargs for a `StructuredRequest`."""
    from google.genai import types

    budget = (
        thinking_budget
        if thinking_budget is not None
        else (
            request.thinking_budget
            if request.thinking_budget is not None
            else _default_gemini_thinking_budget()
        )
    )
    max_out = max_output_tokens or max(
        request.max_tokens,
        (budget + max(request.max_tokens, 8192)) if budget is not None else GEMINI_MIN_OUTPUT_TOKENS,
        GEMINI_MIN_OUTPUT_TOKENS,
    )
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
    return config_kwargs


def _gemini_response_diag(response: Any) -> tuple[str, bool]:
    candidates = getattr(response, "candidates", None) or []
    finish_reason = getattr(candidates[0], "finish_reason", None) if candidates else None
    usage = getattr(response, "usage_metadata", None)
    thoughts = getattr(usage, "thoughts_token_count", None) if usage else None
    diag_suffix = f" (finish_reason={finish_reason}, thoughts_tokens={thoughts})" if finish_reason or thoughts else ""
    hit_max_tokens = "MAX_TOKENS" in str(finish_reason or "").upper()
    return diag_suffix, hit_max_tokens


def parse_gemini_structured_response(response: Any, request: StructuredRequest) -> dict[str, Any]:
    """Parse structured JSON output from a Gemini GenerateContentResponse."""
    parsed = getattr(response, "parsed", None)
    if isinstance(parsed, dict):
        return parsed

    diag_suffix, _ = _gemini_response_diag(response)
    raw_text = getattr(response, "text", None)
    if not raw_text:
        candidates = getattr(response, "candidates", None) or []
        if candidates:
            content = getattr(candidates[0], "content", None)
            parts = getattr(content, "parts", None) or []
            raw_text = "".join(getattr(p, "text", "") or "" for p in parts).strip() or None
    if not raw_text:
        raise ValueError(
            f"Gemini model {request.model!r} returned empty text for structured output "
            f"{request.tool_name!r}{diag_suffix}"
        )

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        fence_match = _JSON_FENCE_RE.search(raw_text)
        if fence_match:
            try:
                data = json.loads(fence_match.group(1))
            except json.JSONDecodeError:
                raise ValueError(
                    f"Gemini model {request.model!r} returned invalid JSON{diag_suffix}: {raw_text[:200]!r}"
                ) from exc
        else:
            raise ValueError(
                f"Gemini model {request.model!r} returned invalid JSON{diag_suffix}: {raw_text[:200]!r}"
            ) from exc

    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object from Gemini structured output, got {type(data).__name__}")
    return data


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
        config_kwargs = build_gemini_generate_config(
            request,
            thinking_budget=budget,
            max_output_tokens=max_out,
        )
        config = types.GenerateContentConfig(**config_kwargs)
        response = client.models.generate_content(
            model=request.model,
            contents=request.user_content,
            config=config,
        )
        _, hit_max_tokens = _gemini_response_diag(response)
        try:
            return parse_gemini_structured_response(response, request)
        except ValueError as exc:
            last_error = exc
            if hit_max_tokens and idx + 1 < len(attempts):
                continue
            raise

    assert last_error is not None
    raise last_error


def _is_bedrock_retryable_error(exc: Exception) -> bool:
    if isinstance(exc, _BedrockHTTPError) and exc.status_code in (429, 500, 502, 503, 504):
        return True
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        code = str(response.get("Error", {}).get("Code", ""))
        if code in (
            "ThrottlingException",
            "ServiceUnavailableException",
            "InternalServerException",
            "ModelTimeoutException",
        ):
            return True
    err_lower = str(exc).lower()
    return (
        "throttlingexception" in err_lower
        or "too many requests" in err_lower
        or "rate exceeded" in err_lower
    )


def _is_bedrock_tool_choice_unsupported(exc: Exception) -> bool:
    err_lower = str(exc).lower()
    if isinstance(exc, _BedrockHTTPError) and exc.status_code != 400:
        return False
    return (
        "toolchoice" in err_lower
        or "tool choice" in err_lower
        or "toolconfig" in err_lower
        or "does not support tool" in err_lower
        or ("tool use" in err_lower and ("not support" in err_lower or "unsupported" in err_lower))
    )


def _call_bedrock(
    request: StructuredRequest,
    client: Any,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    wire_model = _strip_bedrock_prefix(request.model)
    base_kwargs: dict[str, Any] = {
        "modelId": wire_model,
        "system": [{"text": request.system_prompt}],
        "messages": [{"role": "user", "content": [{"text": request.user_content}]}],
        "inferenceConfig": {"maxTokens": request.max_tokens},
    }
    tool_config: dict[str, Any] = {
        "tools": [
            {
                "toolSpec": {
                    "name": request.tool_name,
                    "description": request.tool_description,
                    "inputSchema": {"json": request.json_schema},
                }
            }
        ],
        "toolChoice": {"tool": {"name": request.tool_name}},
    }

    def _invoke(kwargs: dict[str, Any]) -> dict[str, Any]:
        for attempt in range(1, MAX_BEDROCK_THROTTLE_RETRIES + 1):
            try:
                return client.converse(**kwargs)
            except Exception as exc:
                if _is_bedrock_retryable_error(exc) and attempt < MAX_BEDROCK_THROTTLE_RETRIES:
                    sleep_fn(BEDROCK_RETRY_DELAY_SECONDS * attempt)
                    continue
                raise
        raise AssertionError("Unreachable")

    try:
        response = _invoke({**base_kwargs, "toolConfig": tool_config})
    except Exception as exc:
        if not _is_bedrock_tool_choice_unsupported(exc):
            raise
        json_prompt = (
            f"{request.system_prompt}\n\n"
            f"Respond ONLY with a valid JSON object for `{request.tool_name}` matching this JSON Schema:\n"
            f"{json.dumps(request.json_schema)}"
        )
        fallback_kwargs = dict(base_kwargs)
        fallback_kwargs["system"] = [{"text": json_prompt}]
        response = _invoke(fallback_kwargs)

    blocks = response.get("output", {}).get("message", {}).get("content", [])
    text_parts: list[str] = []
    for block in blocks:
        if not isinstance(block, dict):
            continue
        tool_use = block.get("toolUse")
        if isinstance(tool_use, dict):
            tool_input = tool_use.get("input")
            if isinstance(tool_input, dict):
                return tool_input
            if isinstance(tool_input, str):
                return _extract_json_object(tool_input, model=wire_model)
            raise ValueError(
                f"Bedrock model {wire_model!r} returned non-object toolUse input for {request.tool_name!r}: "
                f"{type(tool_input).__name__}"
            )
        text = block.get("text")
        if isinstance(text, str) and text.strip():
            text_parts.append(text)

    if text_parts:
        return _extract_json_object("\n".join(text_parts), model=wire_model)

    raise ValueError(
        f"Bedrock model {wire_model!r} did not return a toolUse block or JSON text for {request.tool_name!r}"
    )


def call_structured(
    request: StructuredRequest,
    *,
    client: Any = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Execute a structured-output LLM call across all configured providers.

    When `client` is provided, dispatches by client shape so existing test fakes
    work unchanged:
      - `.call_structured` -> direct adapter protocol
      - `.models`          -> Gemini (`google.genai.Client`)
      - `.messages`        -> Anthropic (`anthropic.Anthropic`)
      - `.converse`        -> Amazon Bedrock (`boto3.client("bedrock-runtime")` or `_BedrockBearerClient`)
      - `.chat`            -> OpenAI / OpenRouter / Local (`openai.OpenAI`)
    """
    if client is not None:
        if hasattr(client, "call_structured"):
            return client.call_structured(request)
        if hasattr(client, "models"):
            return _call_gemini(request, client)
        if hasattr(client, "messages"):
            return _call_anthropic(request, client)
        if hasattr(client, "converse"):
            return _call_bedrock(request, client, sleep_fn=sleep_fn)
        if hasattr(client, "chat"):
            resolved_provider = infer_provider(request.model, request.provider)
            local = resolved_provider == "local"
            return _call_openai_compat(
                request,
                client,
                sleep_fn=sleep_fn,
                structured_mode=_local_structured_mode() if local else "tool_choice",
                is_local=local,
            )
        raise TypeError(
            "Injected client must expose one of .call_structured, .models (Gemini), "
            ".messages (Anthropic), .converse (Bedrock), or .chat (OpenAI/OpenRouter/Local)"
        )

    provider = infer_provider(request.model, request.provider)
    real_client = _build_client(provider)
    if provider == "gemini":
        return _call_gemini(request, real_client)
    if provider == "anthropic":
        return _call_anthropic(request, real_client)
    if provider == "bedrock":
        return _call_bedrock(request, real_client, sleep_fn=sleep_fn)
    local = provider == "local"
    return _call_openai_compat(
        request,
        real_client,
        sleep_fn=sleep_fn,
        structured_mode=_local_structured_mode() if local else "tool_choice",
        is_local=local,
    )
