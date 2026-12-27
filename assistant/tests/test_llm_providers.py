#!/usr/bin/env python3
"""Offline regression tests for provider endpoints and request payloads."""

from __future__ import annotations

import contextlib
import io
import os
import socket
import sys
import tempfile
from types import SimpleNamespace
import unittest
from pathlib import Path
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import llm  # noqa: E402
import preflight  # noqa: E402
import runner  # noqa: E402
from schema import JSON_SCHEMA  # noqa: E402

MARK = "MARK-IN-URL"
# A Base URL has a scheme, a host, a port and a path. All of these have more, or less.
UNUSABLE_ROOTS = (
    f"http://user:{MARK}@127.0.0.1:9/v1", f"http://{MARK}@127.0.0.1:9/v1",
    f"http://127.0.0.1:9/v1?key={MARK}", f"http://127.0.0.1:9/v1?filter=(demo)&key={MARK}",
    f"http://127.0.0.1:9/v1#{MARK}", f"http://127.0.0.1:9/v1 {MARK}", f"http://127.0.0.1:9/v1\n{MARK}",
    f"user:{MARK}@example.invalid/v1", f"//user:{MARK}@example.invalid/v1",
    f"http:user:{MARK}@example.invalid/v1", f"http:///user:{MARK}@example.invalid/v1",
    f"ftp://user:{MARK}@example.invalid/v1", f"http://user:{MARK}/@127.0.0.1:9/v1",
    f"http://user:12/{MARK}@127.0.0.1:9/v1", f"http://user:12?{MARK}@127.0.0.1:9/v1",
    f"http://127.0.0.1:{MARK}/v1", f"http://[::1/{MARK}", f"http://127.0.0.1\\{MARK}@example.invalid/v1",
    "http://", "http://ex\u00e4mple.invalid/v1", "localhost:11434/v1", "local://mock", "(invalid endpoint)")


def completion_response(content: str = "pong") -> Mock:
    response = Mock()
    response.json.return_value = {
        "choices": [
            {
                "finish_reason": "stop",
                "message": {"content": content},
            }
        ]
    }
    return response


class ProviderPayloadTests(unittest.TestCase):
    @patch.object(llm, "_post")
    def test_official_openai_uses_gpt55_parameters(self, post: Mock) -> None:
        post.return_value = completion_response()
        with patch.dict(
            os.environ,
            {
                "OPENAI_BASE_URL": "https://api.openai.com/v1",
                "OPENAI_API_KEY": "test-key",
            },
            clear=False,
        ):
            output, meta = llm._openai("system", "user", "gpt-5.5")

        self.assertEqual(output, "pong")
        self.assertEqual(
            meta["request_config"]["reasoning_effort"], "unset (vendor default)"
        )
        url, headers, payload = post.call_args.args
        self.assertEqual(
            url, "https://api.openai.com/v1/chat/completions"
        )
        self.assertEqual(headers["Authorization"], "Bearer test-key")
        self.assertEqual(payload["max_completion_tokens"], llm._MAX_TOKENS)
        self.assertNotIn("max_tokens", payload)
        self.assertNotIn("temperature", payload)
        self.assertNotIn("response_format", payload)
        # Unset by default -> the model's vendor default effort applies.
        self.assertNotIn("reasoning_effort", payload)

    @patch.object(llm, "_post")
    def test_third_party_openai_compatible_keeps_legacy_parameters(
        self, post: Mock
    ) -> None:
        post.return_value = completion_response()
        with patch.dict(
            os.environ,
            {
                "OPENAI_BASE_URL": "https://integrate.api.nvidia.com/v1",
                "OPENAI_API_KEY": "test-key",
            },
            clear=False,
        ):
            llm._openai("system", "user", "vendor/model")

        url, _, payload = post.call_args.args
        self.assertEqual(
            url, "https://integrate.api.nvidia.com/v1/chat/completions"
        )
        self.assertEqual(payload["max_tokens"], llm._MAX_TOKENS)
        self.assertEqual(payload["temperature"], 0)
        self.assertNotIn("max_completion_tokens", payload)
        self.assertNotIn("reasoning_effort", payload)

    @patch.object(llm, "_post")
    def test_ollama_uses_separate_base_url(self, post: Mock) -> None:
        post.return_value = completion_response()
        with patch.dict(
            os.environ,
            {
                "OPENAI_BASE_URL": "https://api.openai.com/v1",
                "OLLAMA_BASE_URL": "http://localhost:11434/v1",
                "ALERTMIND_OLLAMA_TEMPERATURE": "0",
                "ALERTMIND_OLLAMA_TOP_P": "",
                "ALERTMIND_OLLAMA_SEED": "",
                "ALERTMIND_OLLAMA_STRUCTURED_OUTPUTS": "0",
            },
            clear=False,
        ):
            _, meta = llm._ollama("system", "user", "llama3.1:8b")

        url, _, payload = post.call_args.args
        self.assertEqual(
            url, "http://localhost:11434/v1/chat/completions"
        )
        self.assertEqual(payload["max_tokens"], llm._MAX_TOKENS)
        self.assertEqual(payload["temperature"], 0)
        self.assertNotIn("top_p", payload)
        self.assertNotIn("seed", payload)
        self.assertNotIn("response_format", payload)
        self.assertFalse(meta["request_config"]["structured_outputs"])

    @patch.object(llm, "_post")
    def test_ollama_qwen_final_configuration_is_explicit_and_audited(
        self, post: Mock
    ) -> None:
        post.return_value = completion_response()
        with patch.dict(
            os.environ,
            {
                "OLLAMA_BASE_URL": "http://localhost:11434/v1",
                "ALERTMIND_MAX_TOKENS": "4096",
                "ALERTMIND_OLLAMA_TEMPERATURE": "0.6",
                "ALERTMIND_OLLAMA_TOP_P": "0.95",
                "ALERTMIND_OLLAMA_SEED": "42",
                "ALERTMIND_OLLAMA_STRUCTURED_OUTPUTS": "1",
            },
            clear=False,
        ):
            _, meta = llm._ollama("system", "user", "qwen3:8b")

        _, _, payload = post.call_args.args
        self.assertEqual(payload["temperature"], 0.6)
        self.assertEqual(payload["top_p"], 0.95)
        self.assertEqual(payload["seed"], 42)
        self.assertEqual(payload["max_tokens"], 4096)
        self.assertNotIn("reasoning_effort", payload)
        response_format = payload["response_format"]
        self.assertEqual(response_format["type"], "json_schema")
        self.assertTrue(response_format["json_schema"]["strict"])
        provider_schema = response_format["json_schema"]["schema"]
        self.assertNotIn(
            "pattern", provider_schema["properties"]["attack_technique_id"]
        )
        self.assertIn(
            "pattern", JSON_SCHEMA["properties"]["attack_technique_id"]
        )
        self.assertIn("attack_technique_name", provider_schema["required"])
        self.assertNotIn("attack_technique_name", JSON_SCHEMA["required"])

        cfg = meta["request_config"]
        self.assertEqual(cfg["temperature"], 0.6)
        self.assertEqual(cfg["top_p"], 0.95)
        self.assertEqual(cfg["seed"], 42)
        self.assertEqual(cfg["token_budget"], 4096)
        self.assertTrue(cfg["structured_outputs"])
        self.assertEqual(
            cfg["response_format"], "json_schema_ollama_compatible"
        )
        self.assertEqual(
            cfg["provider_schema_omissions"],
            ["attack_technique_id.pattern"],
        )
        self.assertTrue(cfg["runtime_attack_id_validation"])
        self.assertIn("model default", cfg["top_k"])
        self.assertIn("model default", cfg["repeat_penalty"])

    def test_invalid_ollama_environment_values_name_the_setting(self) -> None:
        cases = [
            ("ALERTMIND_OLLAMA_TEMPERATURE", "hot"),
            ("ALERTMIND_OLLAMA_TEMPERATURE", "2.1"),
            ("ALERTMIND_OLLAMA_TOP_P", "0"),
            ("ALERTMIND_OLLAMA_TOP_P", "1.1"),
            ("ALERTMIND_OLLAMA_SEED", "-1"),
            ("ALERTMIND_OLLAMA_STRUCTURED_OUTPUTS", "sometimes"),
        ]
        for name, value in cases:
            with self.subTest(name=name, value=value), patch.dict(
                os.environ,
                {
                    "OLLAMA_BASE_URL": "http://localhost:11434/v1",
                    "ALERTMIND_OLLAMA_TEMPERATURE": "0",
                    "ALERTMIND_OLLAMA_TOP_P": "",
                    "ALERTMIND_OLLAMA_SEED": "",
                    "ALERTMIND_OLLAMA_STRUCTURED_OUTPUTS": "0",
                    name: value,
                },
                clear=False,
            ):
                with self.assertRaisesRegex(ValueError, name):
                    llm._ollama("system", "user", "qwen3:8b")

    @patch.object(llm, "_post")
    def test_token_budget_is_read_for_each_call(self, post: Mock) -> None:
        post.return_value = completion_response()
        with patch.dict(
            os.environ,
            {
                "OLLAMA_BASE_URL": "http://localhost:11434/v1",
                "ALERTMIND_MAX_TOKENS": "2048",
                "ALERTMIND_OLLAMA_STRUCTURED_OUTPUTS": "0",
            },
            clear=False,
        ):
            _, meta = llm._ollama("system", "user", "qwen3:8b")
        self.assertEqual(post.call_args.args[2]["max_tokens"], 2048)
        self.assertEqual(meta["request_config"]["token_budget"], 2048)

    def test_endpoint_suffix_in_base_url_fails_before_request(self) -> None:
        with patch.dict(
            os.environ,
            {
                "OPENAI_BASE_URL": "https://api.openai.com/v1/responses",
                "OPENAI_API_KEY": "test-key",
            },
            clear=False,
        ):
            with self.assertRaisesRegex(
                RuntimeError, "must stop at the API root"
            ):
                llm._openai("system", "user", "gpt-5.5")

    def test_only_a_plain_base_url_is_called_and_no_other_is_quoted(self) -> None:
        for provider, variable in (("ollama", "OLLAMA_BASE_URL"), ("openai", "OPENAI_BASE_URL")):
            for root in UNUSABLE_ROOTS:
                with self.subTest(provider=provider, root=root), \
                        patch.dict(os.environ, {variable: root, "OPENAI_API_KEY": "k"}), \
                        patch.object(llm.requests, "post") as post:
                    with self.assertRaisesRegex(RuntimeError, f"{variable} must be a plain") as caught:
                        llm.call_llm_meta(provider, "system", "user", "m")
                    post.assert_not_called()
                    self.assertNotIn(MARK, f"{caught.exception} {vars(caught.exception)}")
                    self.assertNotIn(MARK, llm.display_endpoint(root))

    def test_no_part_of_a_password_is_shown_as_host_or_port(self) -> None:
        for endpoint in ("http://user:secret", "http://user:12/34@host/v1", "http://user:12?34@host/v1",
                         "http://user:12#34@host/v1"):
            with self.subTest(endpoint=endpoint):
                self.assertEqual(llm.display_endpoint(endpoint), "(invalid endpoint)")

    def test_a_key_is_only_found_for_its_own_origin(self) -> None:
        typed = {"openai": "https://c.example/v1", ("openai", "https://b.example:8443"): "key-b",
                 ("openai", None): "typed-for-no-address", ("ollama", "https://c.example:443"): "other-provider"}
        self.addCleanup(llm.TYPED.reset, llm.TYPED.set(typed))
        environment = {"OPENAI_BASE_URL": " https://a.example/v1 ", "OPENAI_API_KEY": "start-key"}
        for url, key in (
                ("https://a.example/v1", "start-key"), ("HTTPS://A.EXAMPLE:443/other/path", "start-key"),
                ("https://a.example:0443", "start-key"), ("https://a.example:0/v1", "start-key"),
                ("http://a.example/v1", None), ("https://a.example:444/v1", None), ("https://a.example.org/v1", None),
                ("https://b.example:8443/v1", "key-b"), ("https://b.example/v1", None), ("https://c.example/v1", None),
                ("https://user@a.example/v1", None), ("https://a.example/v1?x", None), ("a.example", None), ("", None)):
            with self.subTest(url=url), patch.dict(os.environ, environment):
                self.assertEqual(llm.api_key("openai", url), key)
        with patch.dict(os.environ, environment), patch.object(llm.requests, "post") as post, \
                self.assertRaisesRegex(RuntimeError, "not set for https://c.example:443"):
            llm.call_llm_meta("openai", "system", "user", "m")
        post.assert_not_called()

    def test_an_older_configuration_moves_a_batch_run_but_no_ollama_key(self) -> None:
        """Without OLLAMA_BASE_URL, OPENAI_BASE_URL may name the Ollama server. No Ollama key belongs to it."""
        older, own, local = "https://older.example/v1", "https://own.example/v1", "http://localhost:11434/v1"
        for value, address, key in ((None, older, None), (own, own, "start-ollama"),
                                    ("", local, "start-ollama"), (" ", local, "start-ollama")):
            with self.subTest(OLLAMA_BASE_URL=value), \
                    patch.dict(os.environ, {"OPENAI_BASE_URL": f" {older} ", "OLLAMA_API_KEY": "start-ollama"}), \
                    patch.object(sys, "argv", ["preflight.py", "--provider", "ollama", "--model", "m"]), \
                    patch.object(llm.requests, "get", return_value=Mock(status_code=404, text="")) as get, \
                    patch.object(llm.requests, "post", side_effect=OSError) as post, \
                    contextlib.redirect_stdout(io.StringIO()) as printed:
                os.environ.pop("OLLAMA_BASE_URL", None)
                if value is not None:
                    os.environ["OLLAMA_BASE_URL"] = value
                preflight.main()
                self.assertEqual([get.call_args.args[0], post.call_args.args[0]],
                                 [address + "/models", address + "/chat/completions"])
                self.assertEqual([call.call_args.kwargs["headers"].get("Authorization") for call in (get, post)],
                                 [key and f"Bearer {key}", f"Bearer {key or 'ollama'}"])
                self.assertIn("OLLAMA_API_KEY: " + ("set" if key else "not required"), printed.getvalue())

    def test_an_empty_openai_address_counts_as_not_set(self) -> None:
        for value in ("", " "):
            with self.subTest(value=value), patch.dict(os.environ, {"OPENAI_BASE_URL": value}):
                self.assertEqual(llm.provider_request_info("openai", "m")["base"], "https://api.openai.com/v1")

    def test_errors_of_the_http_library_are_recorded_by_name_only(self) -> None:
        """Their texts quote addresses, headers and proxy settings."""
        library = llm.requests.exceptions
        keys = {"OPENAI_API_KEY": "k", "ANTHROPIC_API_KEY": "k", "ALERTMIND_LLM_RETRIES": "0"}
        for error in (library.ConnectionError, library.SSLError, library.ProxyError, library.InvalidURL,
                      library.InvalidHeader, library.ChunkedEncodingError, ValueError):
            for provider in ("ollama", "openai", "anthropic"):
                with self.subTest(error=error.__name__, provider=provider), patch.dict(os.environ, keys), \
                        patch.object(llm.requests, "post", side_effect=error(f"quotes {MARK}")):
                    with self.assertRaisesRegex(llm.ProviderError, error.__name__) as caught:
                        llm.call_llm_meta(provider, "system", "user", "m")
                    self.assertNotIn(MARK, f"{caught.exception} {caught.exception.meta}")

    def test_a_refused_connection_names_the_address_and_the_cause(self) -> None:
        with socket.socket() as closed:  # Bound, but not listening.
            closed.bind(("127.0.0.1", 0))
            base = f"http://127.0.0.1:{closed.getsockname()[1]}/v1"
            with patch.dict(os.environ, {"OLLAMA_BASE_URL": base, "ALERTMIND_LLM_RETRIES": "0",
                                         "no_proxy": "127.0.0.1"}), \
                    self.assertRaises(llm.ProviderError) as caught:
                llm.call_llm_meta("ollama", "system", "user", "m")
        self.assertIn(f"Could not connect to {base}/chat/completions "
                      "(ConnectionError: ConnectionRefusedError)", str(caught.exception))

    def test_batch_files_hold_no_secret_of_a_failed_call(self) -> None:
        """The audit log and the outputs of a batch run are committed."""
        corpus, timing = (str(ROOT.parent / "measurement" / name)
                          for name in ("alert-corpus.json", "timing-log.csv"))
        for root, error in ((f"http://127.0.0.1:9/v1?filter=(demo)&key={MARK}", None),
                            (f"user:{MARK}@example.invalid/v1", None),
                            ("http://127.0.0.1:9/v1", OSError(f"quotes {MARK}"))):
            with self.subTest(root=root), tempfile.TemporaryDirectory() as out, \
                    patch.dict(os.environ, {"OLLAMA_BASE_URL": root}), \
                    patch.object(llm.requests, "post", side_effect=error), \
                    patch.object(sys, "argv", ["runner.py", "--provider", "ollama", "--model", "m", "--limit", "1",
                                               "--corpus", corpus, "--timing-log", timing, "--outdir", out]), \
                    contextlib.redirect_stdout(io.StringIO()) as printed:
                runner.main()
                files = [path for path in Path(out).rglob("*") if path.is_file()]
                written = "".join(path.read_text(encoding="utf-8") for path in files)
                self.assertIn('"parse_status": "error"', written)
                self.assertNotIn(MARK, written + printed.getvalue())

    def test_an_unusable_api_key_is_not_quoted_in_the_error(self) -> None:
        for provider in ("ollama", "openai", "anthropic"):
            # Only Anthropic sends the key alone, so only there a space comes first.
            for key in ("KEY-MARKER\r\n", "KEY-MARKER\n", "KEY-MARKER\nx",
                        " KEY-MARKER" if provider == "anthropic" else "\nKEY-MARKER"):
                with self.subTest(provider=provider, key=key):
                    with patch.dict(os.environ, {f"{provider.upper()}_API_KEY": key}), \
                            self.assertRaises(llm.ProviderError) as caught:
                        llm.call_llm_meta(provider, "system", "user", "m")
                    self.assertIn("API key contains a line break", str(caught.exception))
                    self.assertNotIn("KEY-MARKER", str(caught.exception) + str(caught.exception.meta))

    def test_preflight_does_not_print_an_unusable_api_key(self) -> None:
        with patch.dict(os.environ, {"OLLAMA_API_KEY": "KEY-MARKER\n", "OLLAMA_BASE_URL": "http://127.0.0.1:9/v1"}), \
                patch.object(sys, "argv", ["preflight.py", "--provider", "ollama", "--model", "m"]), \
                contextlib.redirect_stdout(io.StringIO()) as printed:
            self.assertEqual(preflight.main(), 1)
        self.assertIn("CONNECTION ERROR", printed.getvalue())
        self.assertNotIn("KEY-MARKER", printed.getvalue())

    def test_an_ordinary_endpoint_is_recorded_exactly(self) -> None:
        for base in ("http://localhost:11434/v1", "http://[::1]:11434/v1", "HTTP://my_host/openai/v1"):
            with self.subTest(base=base), patch.dict(os.environ, {"OLLAMA_BASE_URL": base}), \
                    patch.object(llm, "_post", return_value=completion_response()):
                _, meta = llm.call_llm_meta("ollama", "system", "user", "m")
                self.assertEqual(meta["request_config"]["endpoint"], base + "/chat/completions")
                self.assertEqual(llm.display_endpoint(base), base)
        self.assertEqual(llm.display_endpoint("local://mock"), "local://mock")

    def test_http_error_preserves_provider_message(self) -> None:
        response = Mock()
        response.ok = False
        response.status_code = 400
        response.json.return_value = {
            "error": {
                "message": "Unsupported parameter: max_tokens",
                "param": "max_tokens",
                "code": "unsupported_parameter",
            }
        }
        fake_requests = SimpleNamespace(
            post=Mock(return_value=response),
            exceptions=SimpleNamespace(
                Timeout=TimeoutError,
                ConnectionError=ConnectionError,
            ),
        )
        with patch.object(llm, "requests", fake_requests):
            with self.assertRaisesRegex(
                RuntimeError,
                r"Unsupported parameter: max_tokens.*parameter=max_tokens",
            ):
                llm._post(
                    "https://api.openai.com/v1/chat/completions",
                    {},
                    {"model": "gpt-5.5"},
                )


class ReasoningEffortTests(unittest.TestCase):
    @patch.object(llm, "_post")
    def test_reasoning_effort_sent_only_when_explicitly_configured(
        self, post: Mock
    ) -> None:
        post.return_value = completion_response()
        with patch.dict(
            os.environ,
            {
                "OPENAI_BASE_URL": "https://api.openai.com/v1",
                "OPENAI_API_KEY": "test-key",
            },
            clear=False,
        ), patch.object(llm, "_OPENAI_REASONING_EFFORT", "low"):
            llm._openai("system", "user", "gpt-5.5")
        self.assertEqual(post.call_args.args[2]["reasoning_effort"], "low")

    @patch.object(llm, "_post")
    def test_non_reasoning_model_never_gets_reasoning_effort(
        self, post: Mock
    ) -> None:
        post.return_value = completion_response()
        with patch.dict(
            os.environ,
            {
                "OPENAI_BASE_URL": "https://api.openai.com/v1",
                "OPENAI_API_KEY": "test-key",
            },
            clear=False,
        ), patch.object(llm, "_OPENAI_REASONING_EFFORT", "high"):
            _, meta = llm._openai("system", "user", "gpt-4o")
        payload = post.call_args.args[2]
        self.assertNotIn("reasoning_effort", payload)
        # gpt-4o is NOT a reasoning model: temperature IS supported, so pin it to 0
        # and record it accurately (it used to claim "unsupported ... reasoning models").
        self.assertEqual(payload["temperature"], 0)
        cfg = meta["request_config"]
        self.assertEqual(cfg["temperature"], 0)
        self.assertFalse(cfg["reasoning_model"])
        self.assertNotIn("unsupported", str(cfg["temperature"]))


class EmptyCompletionTests(unittest.TestCase):
    @patch.object(llm, "_post")
    def test_empty_content_raises_actionable_error(self, post: Mock) -> None:
        response = Mock()
        response.json.return_value = {
            "choices": [
                {"finish_reason": "length", "message": {"content": ""}}
            ]
        }
        post.return_value = response
        with patch.dict(
            os.environ,
            {
                "OPENAI_BASE_URL": "https://api.openai.com/v1",
                "OPENAI_API_KEY": "test-key",
            },
            clear=False,
        ):
            with self.assertRaisesRegex(
                RuntimeError, "ALERTMIND_MAX_TOKENS"
            ):
                llm._openai("system", "user", "gpt-5.5")


class TimeoutOverrideTests(unittest.TestCase):
    """P1 regression: preflight's --timeout must govern the completion request,
    not just GET /models. Previously _post always used the global 300s value."""

    def test_timeout_override_is_passed_to_post_and_restored(self) -> None:
        captured = {}

        def fake_post(url, headers=None, json=None, timeout=None):
            captured["timeout"] = timeout
            return completion_response()

        fake_requests = SimpleNamespace(
            post=fake_post,
            exceptions=SimpleNamespace(
                Timeout=TimeoutError, ConnectionError=ConnectionError
            ),
        )
        original = llm._TIMEOUT
        with patch.object(llm, "requests", fake_requests):
            with llm.timeout_override(7):
                llm._post("https://example.test/v1/chat/completions", {}, {"model": "m"})
        self.assertEqual(captured["timeout"], 7)
        self.assertEqual(llm._TIMEOUT, original)  # restored

    def test_timeout_override_restores_on_exception(self) -> None:
        original = llm._TIMEOUT
        with self.assertRaises(ValueError):
            with llm.timeout_override(5):
                raise ValueError("boom")
        self.assertEqual(llm._TIMEOUT, original)

    def test_timeout_environment_is_read_for_each_call(self) -> None:
        captured = []

        def fake_post(url, headers=None, json=None, timeout=None):
            captured.append(timeout)
            return completion_response()

        fake_requests = SimpleNamespace(
            post=fake_post,
            exceptions=SimpleNamespace(
                Timeout=TimeoutError, ConnectionError=ConnectionError
            ),
        )
        with patch.object(llm, "requests", fake_requests), patch.dict(
            os.environ, {"ALERTMIND_LLM_TIMEOUT": "11"}, clear=False
        ):
            llm._post("https://example.test/v1/chat/completions", {}, {"model": "m"})
            os.environ["ALERTMIND_LLM_TIMEOUT"] = "12"
            llm._post("https://example.test/v1/chat/completions", {}, {"model": "m"})
        self.assertEqual(captured, [11, 12])


class ResponseMetadataTests(unittest.TestCase):
    @patch.object(llm, "_post")
    def test_openai_metadata_captures_model_usage_and_config(self, post: Mock) -> None:
        response = Mock()
        response.json.return_value = {
            "id": "chatcmpl-abc",
            "model": "gpt-5.5-2026-04-23",
            "system_fingerprint": "fp_test",
            "choices": [{"finish_reason": "stop", "message": {"content": "pong"}}],
            "usage": {
                "prompt_tokens": 11,
                "completion_tokens": 22,
                "total_tokens": 33,
                "completion_tokens_details": {"reasoning_tokens": 9},
            },
        }
        post.return_value = response
        with patch.dict(
            os.environ,
            {
                "OPENAI_BASE_URL": "https://api.openai.com/v1",
                "OPENAI_API_KEY": "test-key",
            },
            clear=False,
        ):
            _, meta = llm._openai("system", "user", "gpt-5.5-2026-04-23")

        self.assertEqual(meta["model_actual"], "gpt-5.5-2026-04-23")
        self.assertEqual(meta["response_id"], "chatcmpl-abc")
        self.assertEqual(meta["system_fingerprint"], "fp_test")
        self.assertEqual(meta["usage"]["reasoning_tokens"], 9)
        cfg = meta["request_config"]
        self.assertEqual(cfg["token_parameter"], "max_completion_tokens")
        self.assertEqual(cfg["token_budget"], llm._MAX_TOKENS)
        self.assertEqual(cfg["reasoning_effort"], "unset (vendor default)")
        self.assertIn("omitted", cfg["temperature"])


class FailurePathMetadataTests(unittest.TestCase):
    """P2: the empty-content failure (reasoning ate the output budget) is exactly
    when usage/reasoning_tokens/finish_reason are needed — they must survive."""

    @patch.object(llm, "_post")
    def test_empty_content_error_carries_usage_and_config(self, post: Mock) -> None:
        response = Mock()
        response.json.return_value = {
            "id": "chatcmpl-empty",
            "model": "gpt-5.5-2026-04-23",
            "choices": [{"finish_reason": "length", "message": {"content": ""}}],
            "usage": {
                "prompt_tokens": 900,
                "completion_tokens": 1024,
                "total_tokens": 1924,
                "completion_tokens_details": {"reasoning_tokens": 1024},
            },
        }
        post.return_value = response
        with patch.dict(
            os.environ,
            {
                "OPENAI_BASE_URL": "https://api.openai.com/v1",
                "OPENAI_API_KEY": "test-key",
            },
            clear=False,
        ):
            with self.assertRaises(llm.ProviderError) as ctx:
                llm._openai("system", "user", "gpt-5.5-2026-04-23")

        meta = ctx.exception.meta
        self.assertEqual(meta["usage"]["reasoning_tokens"], 1024)
        self.assertEqual(meta["finish_reason"], "length")
        self.assertEqual(meta["model_actual"], "gpt-5.5-2026-04-23")
        self.assertEqual(
            meta["request_config"]["token_parameter"], "max_completion_tokens"
        )
        self.assertIn("ALERTMIND_MAX_TOKENS", str(ctx.exception))

    def test_transport_failure_still_reports_request_config(self) -> None:
        fake_requests = SimpleNamespace(
            post=Mock(side_effect=TimeoutError()),
            exceptions=SimpleNamespace(
                Timeout=TimeoutError, ConnectionError=ConnectionError
            ),
        )
        with patch.object(llm, "requests", fake_requests), patch.dict(
            os.environ,
            {
                "OPENAI_BASE_URL": "https://api.openai.com/v1",
                "OPENAI_API_KEY": "test-key",
            },
            clear=False,
        ):
            with self.assertRaises(llm.ProviderError) as ctx:
                llm._openai("system", "user", "gpt-5.5-2026-04-23")
        cfg = ctx.exception.meta["request_config"]
        self.assertEqual(cfg["model_requested"], "gpt-5.5-2026-04-23")
        self.assertEqual(cfg["token_budget"], llm._MAX_TOKENS)


class BudgetExhaustionTests(unittest.TestCase):
    """P3: reasoning tokens alone must not be diagnosed as budget exhaustion."""

    def test_reasoning_tokens_without_exhaustion_is_not_flagged(self) -> None:
        meta = {
            "finish_reason": "stop",
            "usage": {"completion_tokens": 300, "reasoning_tokens": 250},
            "request_config": {"token_budget": 25000},
        }
        self.assertFalse(llm.budget_exhausted(meta))

    def test_length_finish_at_budget_is_flagged(self) -> None:
        meta = {
            "finish_reason": "length",
            "usage": {"completion_tokens": 1024, "reasoning_tokens": 1024},
            "request_config": {"token_budget": 1024},
        }
        self.assertTrue(llm.budget_exhausted(meta))

    def test_length_finish_below_budget_is_not_flagged(self) -> None:
        meta = {
            "finish_reason": "length",
            "usage": {"completion_tokens": 10, "reasoning_tokens": 0},
            "request_config": {"token_budget": 25000},
        }
        self.assertFalse(llm.budget_exhausted(meta))

    def test_missing_metadata_is_not_flagged(self) -> None:
        self.assertFalse(llm.budget_exhausted({}))


if __name__ == "__main__":
    unittest.main(verbosity=2)
