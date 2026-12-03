"""Unit tests for Unit 1: unified LLM provider adapter and Gemini routing."""

import json
import os
import unittest
from unittest.mock import patch

from witness.critique import critique_spec
from witness.draft import DraftSpec, draft_spec
from witness.implement import _generate_candidate
from witness.llm import (
    DEFAULT_LOCAL_API_KEY,
    DEFAULT_LOCAL_BASE_URL,
    GEMINI_STAGE_DEFAULTS,
    StructuredRequest,
    _build_client,
    call_structured,
    infer_provider,
    resolve_stage_config,
)


class _FakeGeminiResponse:
    def __init__(self, text: str | None = None, parsed: dict | None = None):
        self.text = text
        self.parsed = parsed


class _FakeGeminiModels:
    def __init__(self, response: _FakeGeminiResponse):
        self._response = response
        self.last_call_kwargs = None

    def generate_content(self, **kwargs):
        self.last_call_kwargs = kwargs
        return self._response


class _FakeGeminiClient:
    def __init__(self, payload: dict | None = None, *, raw_text: str | None = None, parsed: dict | None = None):
        text = raw_text if raw_text is not None else (json.dumps(payload) if payload is not None else None)
        self.models = _FakeGeminiModels(_FakeGeminiResponse(text=text, parsed=parsed))


class _FakeAdapterClient:
    def __init__(self, payload: dict):
        self._payload = payload
        self.last_request: StructuredRequest | None = None

    def call_structured(self, request: StructuredRequest) -> dict:
        self.last_request = request
        return self._payload


SIMPLE_SPEC = DraftSpec(
    method_name="Double",
    parameters=[{"name": "x", "type": "nat"}],
    return_name="y",
    return_type="nat",
    requires=[],
    ensures=["y == 2 * x"],
)

SAMPLE_DRAFT_PAYLOAD = {
    "helper_functions": [],
    "method_name": "Double",
    "parameters": [{"name": "x", "type": "nat"}],
    "return_name": "y",
    "return_type": "nat",
    "requires": [],
    "ensures": ["y == 2 * x"],
}


class TestProviderInferenceAndConfig(unittest.TestCase):
    def test_infers_provider_from_model_slug(self):
        self.assertEqual(infer_provider("gemini-4-argon"), "gemini")
        self.assertEqual(infer_provider("models/gemini-3.8-flash"), "gemini")
        self.assertEqual(infer_provider("claude-sonnet-5"), "anthropic")
        self.assertEqual(infer_provider("nvidia/nemotron-3-ultra-550b-a55b:free"), "openrouter")

    def test_explicit_provider_overrides_inference(self):
        self.assertEqual(infer_provider("custom-model", "openai"), "openai")
        self.assertEqual(infer_provider("custom-model", "GEMINI"), "gemini")

    def test_rejects_unknown_provider(self):
        with self.assertRaises(ValueError):
            infer_provider("gemini-4-argon", "bogus-provider")

    def test_default_provider_gemini_selects_stage_defaults(self):
        with patch.dict(os.environ, {"WITNESS_DEFAULT_PROVIDER": "gemini"}, clear=True):
            c1 = resolve_stage_config(1, default_model="claude-sonnet-5")
            c2 = resolve_stage_config(2, default_model="nvidia/nemotron:free")
            c6 = resolve_stage_config(6, default_model="claude-sonnet-5")
        self.assertEqual((c1.provider, c1.model), ("gemini", GEMINI_STAGE_DEFAULTS[1]))
        self.assertEqual((c2.provider, c2.model), ("gemini", GEMINI_STAGE_DEFAULTS[2]))
        self.assertEqual((c6.provider, c6.model), ("gemini", GEMINI_STAGE_DEFAULTS[6]))

    def test_stage_model_env_does_not_get_overridden_by_default_provider(self):
        env = {
            "WITNESS_DEFAULT_PROVIDER": "gemini",
            "WITNESS_STAGE2_MODEL": "nvidia/nemotron-3-ultra-550b-a55b:free",
        }
        with patch.dict(os.environ, env, clear=True):
            c2 = resolve_stage_config(2, default_model="nvidia/nemotron:free")
        self.assertEqual(c2.provider, "openrouter")
        self.assertEqual(c2.model, "nvidia/nemotron-3-ultra-550b-a55b:free")

    def test_resolves_thinking_budget_and_cached_content_from_env(self):
        env = {
            "WITNESS_STAGE1_MODEL": "gemini-4-argon",
            "WITNESS_STAGE1_THINKING_BUDGET": "4096",
            "WITNESS_STAGE1_CACHED_CONTENT": "cachedContents/dafny-prelude-v1",
        }
        with patch.dict(os.environ, env, clear=True):
            cfg = resolve_stage_config(1, default_model="claude-sonnet-5")
        self.assertEqual(cfg.provider, "gemini")
        self.assertEqual(cfg.thinking_budget, 4096)
        self.assertEqual(cfg.cached_content, "cachedContents/dafny-prelude-v1")

    def test_invalid_thinking_budget_raises_value_error(self):
        with patch.dict(os.environ, {"WITNESS_STAGE1_THINKING_BUDGET": "high"}, clear=True):
            with self.assertRaises(ValueError):
                resolve_stage_config(1, default_model="claude-sonnet-5")

    def test_auto_detect_key_routes_to_gemini_when_only_google_api_key_is_set(self):
        with patch.dict(os.environ, {"GOOGLE_API_KEY": "test-google-key"}, clear=True):
            c1 = resolve_stage_config(1, default_model="claude-sonnet-5", auto_detect_key=True)
            c2 = resolve_stage_config(2, default_model="nvidia/nemotron:free", auto_detect_key=True)
        self.assertEqual((c1.provider, c1.model), ("gemini", GEMINI_STAGE_DEFAULTS[1]))
        self.assertEqual((c2.provider, c2.model), ("gemini", GEMINI_STAGE_DEFAULTS[2]))

    def test_load_dotenv_reads_stage_model_before_resolving(self):
        def fake_load_env():
            os.environ["WITNESS_STAGE1_MODEL"] = "gemini-4-carbon"

        with patch("witness.llm.load_env", side_effect=fake_load_env), patch.dict(os.environ, {}, clear=True):
            cfg = resolve_stage_config(1, default_model="claude-sonnet-5", load_dotenv=True)
        self.assertEqual((cfg.provider, cfg.model), ("gemini", "gemini-4-carbon"))

    def test_envfile_strips_inline_comments_on_unquoted_values(self):
        import tempfile
        from pathlib import Path
        from witness.envfile import load_env

        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            env_file.write_text(
                "WITNESS_STAGE1_MODEL=gemini-4-neon  # inline comment\n"
                "WITNESS_STAGE2_MODEL=\"gemini-4-hydrogen\" # quoted\n"
                "QUOTED_HASH=\"abc#123\"\n"
            )
            with patch.dict(os.environ, {}, clear=True):
                load_env(env_file)
                self.assertEqual(os.environ["WITNESS_STAGE1_MODEL"], "gemini-4-neon")
                self.assertEqual(os.environ["QUOTED_HASH"], "abc#123")


class TestGeminiStructuredRouting(unittest.TestCase):
    def test_gemini_draft_spec_uses_json_schema_and_thinking_budget(self):
        client = _FakeGeminiClient(SAMPLE_DRAFT_PAYLOAD)
        spec = draft_spec(
            "double a natural number",
            model="gemini-4-argon",
            thinking_budget=2048,
            client=client,
        )
        self.assertEqual(spec.method_name, "Double")
        kwargs = client.models.last_call_kwargs
        self.assertEqual(kwargs["model"], "gemini-4-argon")
        config = kwargs["config"]
        self.assertEqual(config.response_mime_type, "application/json")
        self.assertIsNotNone(config.response_json_schema)
        self.assertEqual(config.thinking_config.thinking_budget, 2048)
        self.assertIn("Dafny", config.system_instruction)

    def test_gemini_cached_content_omits_duplicate_system_instruction(self):
        client = _FakeGeminiClient(SAMPLE_DRAFT_PAYLOAD)
        draft_spec(
            "double a natural number",
            model="gemini-4-argon",
            cached_content="cachedContents/dafny-v1",
            client=client,
        )
        config = client.models.last_call_kwargs["config"]
        self.assertEqual(config.cached_content, "cachedContents/dafny-v1")
        self.assertIsNone(config.system_instruction)

    def test_gemini_critique_spec_parses_findings(self):
        payload = {
            "findings": [
                {
                    "category": "B",
                    "inputs": {"x": "0"},
                    "output": "0",
                    "spec_justification": "x: nat allows 0",
                    "human_concern": "zero input returns zero",
                }
            ]
        }
        client = _FakeGeminiClient(payload)
        findings = critique_spec(SIMPLE_SPEC, "double a number", model="gemini-3.8-flash", client=client)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].category, "B")
        self.assertEqual(client.models.last_call_kwargs["model"], "gemini-3.8-flash")

    def test_gemini_implement_candidate_parses_body_and_lemmas(self):
        client = _FakeGeminiClient({"method_body": "y := 2 * x;", "additional_lemmas": []})
        body, lemmas = _generate_candidate(
            SIMPLE_SPEC,
            previous_attempt=None,
            previous_error=None,
            model="gemini-4-argon",
            client=client,
        )
        self.assertEqual(body, "y := 2 * x;")
        self.assertEqual(lemmas, [])

    def test_gemini_invalid_json_raises_clear_value_error(self):
        client = _FakeGeminiClient(raw_text="not json at all")
        with self.assertRaises(ValueError):
            draft_spec("double a number", model="gemini-4-argon", client=client)

    def test_custom_adapter_protocol_receives_structured_request(self):
        client = _FakeAdapterClient(SAMPLE_DRAFT_PAYLOAD)
        spec = draft_spec("double a number", model="gemini-4-carbon", client=client)
        self.assertEqual(spec.method_name, "Double")
        self.assertIsNotNone(client.last_request)
        self.assertEqual(client.last_request.provider, "gemini")
        self.assertEqual(client.last_request.model, "gemini-4-carbon")

    def test_gemini_max_tokens_empty_text_retries_with_tighter_thinking_budget(self):
        class _Cand:
            finish_reason = "FinishReason.MAX_TOKENS"

        class _Usage:
            thoughts_token_count = 16384

        class _EmptyMaxTokensResp:
            parsed = None
            text = None
            candidates = [_Cand()]
            usage_metadata = _Usage()

        class _RetryModels:
            def __init__(self):
                self.calls = []

            def generate_content(self, **kwargs):
                self.calls.append(kwargs)
                if len(self.calls) == 1:
                    return _EmptyMaxTokensResp()
                return _FakeGeminiResponse(text=json.dumps(SAMPLE_DRAFT_PAYLOAD))

        class _RetryClient:
            def __init__(self):
                self.models = _RetryModels()

        client = _RetryClient()
        spec = draft_spec("double a natural number", model="gemini-4-neon", client=client)
        self.assertEqual(spec.method_name, "Double")
        self.assertEqual(len(client.models.calls), 2)
        retry_cfg = client.models.calls[1]["config"]
        self.assertEqual(retry_cfg.max_output_tokens, 32768)
        self.assertEqual(retry_cfg.thinking_config.thinking_budget, 1024)

    def test_missing_google_api_key_raises_key_error(self):
        req = StructuredRequest(
            system_prompt="sys",
            user_content="user",
            tool_name="t",
            tool_description="d",
            json_schema={"type": "object"},
            model="gemini-4-argon",
        )
        with patch("witness.llm.load_env"), patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(KeyError):
                call_structured(req)


class _FakeChatMessage:
    def __init__(self, content: str | None = None, tool_calls: list | None = None):
        self.content = content
        self.tool_calls = tool_calls


class _FakeChatChoice:
    def __init__(self, message: _FakeChatMessage):
        self.message = message


class _FakeChatCompletion:
    def __init__(self, message: _FakeChatMessage):
        self.choices = [_FakeChatChoice(message)]


class _FakeToolCallFn:
    def __init__(self, arguments: str):
        self.arguments = arguments


class _FakeToolCall:
    def __init__(self, arguments: str):
        self.function = _FakeToolCallFn(arguments)


class _FakeOpenAIChatCompletions:
    def __init__(self, handler):
        self._handler = handler
        self.calls: list[dict] = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        return self._handler(kwargs, len(self.calls))


class _FakeOpenAIChat:
    def __init__(self, handler):
        self.completions = _FakeOpenAIChatCompletions(handler)


class _FakeOpenAIClient:
    def __init__(self, handler):
        self.chat = _FakeOpenAIChat(handler)


class TestLocalAndOpenAIBaseUrlRouting(unittest.TestCase):
    def test_infers_local_and_openai_slugs(self):
        self.assertEqual(infer_provider("ollama/qwen3-coder:32b"), "local")
        self.assertEqual(infer_provider("local/deepseek-r1:32b"), "local")
        self.assertEqual(infer_provider("gpt-4o"), "openai")
        self.assertEqual(infer_provider("gpt-5"), "openai")
        self.assertEqual(infer_provider("o3-mini"), "openai")
        self.assertEqual(infer_provider("o4-mini"), "openai")
        self.assertEqual(infer_provider("custom-model", "ollama"), "local")
        self.assertEqual(infer_provider("custom-model", "local"), "local")

    def test_build_client_local_defaults_and_env_overrides(self):
        with patch("witness.llm.load_env"), patch("openai.OpenAI") as mock_openai:
            with patch.dict(os.environ, {}, clear=True):
                _build_client("local")
            mock_openai.assert_called_with(base_url=DEFAULT_LOCAL_BASE_URL, api_key=DEFAULT_LOCAL_API_KEY)

            with patch.dict(
                os.environ,
                {"WITNESS_LOCAL_BASE_URL": "http://localhost:1234/v1/", "WITNESS_LOCAL_API_KEY": "lm-key"},
                clear=True,
            ):
                _build_client("local")
            mock_openai.assert_called_with(base_url="http://localhost:1234/v1", api_key="lm-key")

            with patch.dict(os.environ, {"OLLAMA_HOST": "192.168.1.50:11434"}, clear=True):
                _build_client("local")
            mock_openai.assert_called_with(base_url="http://192.168.1.50:11434/v1", api_key=DEFAULT_LOCAL_API_KEY)

            with patch.dict(os.environ, {"OLLAMA_HOST": "http://mac-studio.local:11434/"}, clear=True):
                _build_client("local")
            mock_openai.assert_called_with(
                base_url="http://mac-studio.local:11434/v1",
                api_key=DEFAULT_LOCAL_API_KEY,
            )

    def test_build_client_openai_custom_base_url(self):
        with patch("witness.llm.load_env"), patch("openai.OpenAI") as mock_openai:
            with patch.dict(os.environ, {"WITNESS_OPENAI_BASE_URL": "https://gateway.example/v1"}, clear=True):
                _build_client("openai")
            mock_openai.assert_called_with(base_url="https://gateway.example/v1", api_key=DEFAULT_LOCAL_API_KEY)

    def test_resolve_stage_config_local_default_and_auto_detect(self):
        with patch.dict(
            os.environ,
            {"WITNESS_DEFAULT_PROVIDER": "ollama", "WITNESS_LOCAL_MODEL": "qwen3-coder:32b"},
            clear=True,
        ):
            cfg = resolve_stage_config(1, default_model="claude-sonnet-5")
        self.assertEqual((cfg.provider, cfg.model), ("local", "qwen3-coder:32b"))

        with patch.dict(os.environ, {"WITNESS_LOCAL_MODEL": "qwen3-coder:32b"}, clear=True):
            cfg_auto = resolve_stage_config(1, default_model="claude-sonnet-5", auto_detect_key=True)
        self.assertEqual((cfg_auto.provider, cfg_auto.model), ("local", "qwen3-coder:32b"))

    def test_local_draft_spec_uses_json_schema_strips_prefix_and_think_tags(self):
        client = _FakeOpenAIClient(
            lambda kwargs, _: _FakeChatCompletion(
                _FakeChatMessage(
                    content=(
                        "<think>reasoning about nat doubling</think>\n"
                        "```json\n" + json.dumps(SAMPLE_DRAFT_PAYLOAD) + "\n```"
                    )
                )
            )
        )
        with patch.dict(os.environ, {}, clear=True):
            spec = draft_spec("double a natural number", model="ollama/qwen3-coder:32b", client=client)

        self.assertEqual(spec.method_name, "Double")
        call_kwargs = client.chat.completions.calls[0]
        self.assertEqual(call_kwargs["model"], "qwen3-coder:32b")
        self.assertEqual(call_kwargs["response_format"]["type"], "json_schema")
        self.assertNotIn("tool_choice", call_kwargs)

    def test_local_falls_back_to_json_object_when_json_schema_unsupported(self):
        def _handler(kwargs, call_num):
            if call_num == 1:
                raise RuntimeError("response_format json_schema is not supported by this backend")
            return _FakeChatCompletion(_FakeChatMessage(content=json.dumps(SAMPLE_DRAFT_PAYLOAD)))

        client = _FakeOpenAIClient(_handler)
        with patch.dict(os.environ, {}, clear=True):
            spec = draft_spec("double a natural number", model="local/llama-3.3-70b", client=client)

        self.assertEqual(spec.method_name, "Double")
        self.assertEqual(len(client.chat.completions.calls), 2)
        self.assertEqual(client.chat.completions.calls[0]["response_format"]["type"], "json_schema")
        self.assertEqual(client.chat.completions.calls[1]["response_format"], {"type": "json_object"})

    def test_local_tool_choice_override(self):
        client = _FakeOpenAIClient(
            lambda kwargs, _: _FakeChatCompletion(
                _FakeChatMessage(tool_calls=[_FakeToolCall(json.dumps(SAMPLE_DRAFT_PAYLOAD))])
            )
        )
        with patch.dict(os.environ, {"WITNESS_LOCAL_STRUCTURED_MODE": "tool_choice"}, clear=True):
            spec = draft_spec("double a natural number", model="ollama/qwen3-coder:32b", client=client)

        self.assertEqual(spec.method_name, "Double")
        call_kwargs = client.chat.completions.calls[0]
        self.assertEqual(call_kwargs["model"], "qwen3-coder:32b")
        self.assertEqual(call_kwargs["tool_choice"]["type"], "function")
        self.assertNotIn("response_format", call_kwargs)


if __name__ == "__main__":
    unittest.main()
