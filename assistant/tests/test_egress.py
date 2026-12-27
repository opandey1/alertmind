#!/usr/bin/env python3
"""Where an alert really goes: seen at the HTTP library's adapter, after its redirects, proxies and .netrc."""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import llm  # noqa: E402
import paste_core  # noqa: E402
import preflight  # noqa: E402
import runner  # noqa: E402
from prompts import build_user_prompt  # noqa: E402
from redact import redact_alert  # noqa: E402
from views import apply_view  # noqa: E402

LOCAL, OWN, HOSTED = "http://localhost:11434/v1", "https://ollama.example/v1", "https://hosted.example/v1"
PROXY = "http://proxy.example:8080"
ENDPOINTS = {"ollama": f"{LOCAL}/chat/completions", "openai": "https://api.openai.com/v1/chat/completions",
             "anthropic": "https://api.anthropic.com/v1/messages"}


@contextlib.contextmanager
def wire(status=200, location=""):
    """No network. Yields what would leave the computer, and answers with this status and Location."""
    sent = []

    def send(adapter, request, proxies=None, **options):
        sent.append(SimpleNamespace(
            method=request.method, url=request.url, body=json.loads(request.body or "{}"),
            credentials=(request.headers.get("Authorization"), request.headers.get("x-api-key")),
            proxy=requests.utils.select_proxy(request.url, proxies)))
        response = requests.Response()
        response.status_code, response.url, response.request = status, request.url, request
        response.raw, response._content = io.BytesIO(), b"{}"
        if location:
            response.headers["Location"] = location
        return response

    with patch("requests.adapters.HTTPAdapter.send", send):
        yield sent


def run(script, *arguments):
    """Run runner.py or preflight.py and return what it prints."""
    with patch.object(sys, "argv", [script.__name__, *arguments]), \
            contextlib.redirect_stdout(io.StringIO()) as printed:
        script.main()
    return printed.getvalue()


def proxy_sources():
    """Every way in which this computer can name a proxy."""
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        yield name, patch.dict(os.environ, {name: PROXY, "HTTPS_PROXY": PROXY})
    yield "system settings", patch("requests.utils.getproxies", return_value={"http": PROXY, "https": PROXY})


class EgressTests(unittest.TestCase):
    def setUp(self):
        keys = {f"{name}_API_KEY": f"{name.lower()}-key" for name in ("OLLAMA", "OPENAI", "ANTHROPIC")}
        environment = patch.dict(os.environ, {**keys, "ALERTMIND_LLM_RETRIES": "0"})
        environment.start()
        self.addCleanup(environment.stop)
        for name in list(os.environ):
            if name.lower().endswith("_proxy") or name.endswith("_BASE_URL") or name == "NETRC":
                del os.environ[name]

    def failure(self, provider="ollama"):
        with self.assertRaises(llm.ProviderError) as caught:
            llm.call_llm_meta(provider, "system", "alert text", "m")
        return str(caught.exception)

    def test_no_redirect_is_followed(self):
        """307 and 308 would pass the alert on, for Anthropic with the key. All five would accept a foreign answer."""
        for provider, endpoint in ENDPOINTS.items():
            for status in (301, 302, 303, 307, 308):
                with self.subTest(provider=provider, status=status), wire(status, "https://other.example/x") as sent:
                    self.assertIn(f"HTTP {status} for {endpoint}: the server redirects to https://other.example:443.",
                                  self.failure(provider))
                    self.assertEqual([request.url for request in sent], [endpoint])

    def test_a_redirect_target_is_named_without_anything_secret(self):
        for location, name in (("https://other.example/path/SECRET", "https://other.example:443"),
                               ("https://other.example/?key=SECRET", "another address"),
                               ("https://user:SECRET@other.example/", "another address"),
                               ("/v1/SECRET", "another address"), ("", "another address")):
            with self.subTest(location=location), wire(307, location):
                text = self.failure()
                self.assertIn(f"redirects to {name}.", text)
                self.assertNotIn("SECRET", text)
        with wire(307, "http://[SECRET") as sent:  # Here the library itself raises an error.
            self.assertNotIn("SECRET", self.failure())
            self.assertEqual(len(sent), 1)

    def test_only_an_address_that_needs_consent_can_go_through_a_proxy(self):
        for address, external in (
                (LOCAL, False), ("https://LOCALHOST/v1", False), ("http://127.0.0.1:11434/v1", False),
                ("http://127.8.9.10/v1", False), ("http://[::1]:11434/v1", False),
                # DNS or the system decides where these lead, whatever they look like.
                ("http://localhost.:11434/v1", True), ("http://127.0.0.1.:11434/v1", True),
                ("http://127.0.0.09:11434/v1", True), ("http://127.1:11434/v1", True),
                ("http://localhost.example/v1", True), ("http://not-localhost/v1", True), ("http://0.0.0.0/v1", True),
                ("http://192.168.1.5:11434/v1", True), (HOSTED, True)):
            self.assertEqual(paste_core.requires_egress_consent("ollama", address), external, address)
            for source, setting in proxy_sources():
                with self.subTest(address=address, source=source), setting, wire() as sent, \
                        patch.dict(os.environ, {"OLLAMA_BASE_URL": address}):
                    self.failure()  # The empty answer.
                    self.assertEqual([request.proxy for request in sent], [PROXY if external else None])

    def test_a_netrc_file_does_not_replace_the_key(self):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder, "credentials")
            file.write_text("default login someone password something\n", encoding="utf-8")
            os.environ["NETRC"] = str(file)
            with wire() as sent:
                requests.get(HOSTED)
                self.assertIn("Basic", sent[0].credentials[0])  # The library does use this file.
            for provider, credentials in (("ollama", ("Bearer ollama-key", None)),
                                          ("openai", ("Bearer openai-key", None)),
                                          ("anthropic", (None, "anthropic-key"))):
                with self.subTest(provider=provider), wire() as sent:
                    self.failure(provider)
                    self.assertEqual([request.credentials for request in sent], [credentials])

    def test_preflight_follows_the_same_rules(self):
        with patch.dict(os.environ, {"HTTP_PROXY": PROXY, "ALL_PROXY": PROXY}), wire(307, HOSTED) as sent:
            printed = run(preflight, "--provider", "ollama", "--model", "m")
        self.assertEqual([(request.method, request.url, request.proxy) for request in sent],
                         [("GET", f"{LOCAL}/models", None), ("POST", f"{LOCAL}/chat/completions", None)])
        self.assertIn("HTTP 307", printed)
        self.assertIn("the server redirects to https://hosted.example:443.", printed)

    def test_a_paste_without_consent_reaches_only_this_computer(self):
        with patch.dict(os.environ, {"HTTP_PROXY": PROXY}), wire(308, HOSTED) as sent:
            result = paste_core.run_paste_pipeline('{"cmd": "x"}', provider="ollama", model="m", consent=False)
        self.assertEqual([(request.url, request.proxy) for request in sent], [(ENDPOINTS["ollama"], None)])
        self.assertEqual(result["call_status"], "error")
        self.assertIn("the server redirects to", result["schema_errors"][0])

    def test_a_hosted_setup_does_not_move_ollama(self):
        """The examples of the main README in one shell: first the hosted model, then Ollama."""
        corpus, timing = (str(ROOT.parent / "measurement" / name) for name in ("alert-corpus.json", "timing-log.csv"))
        alerts = json.loads(Path(corpus).read_text(encoding="utf-8"))["alerts"]
        prompts = [build_user_prompt(apply_view(redact_alert(alert), "operational")) for alert in alerts]
        for own, address in ((None, LOCAL), ("", LOCAL), (" ", LOCAL), (OWN, OWN)):
            setup = {"OPENAI_BASE_URL": HOSTED, **({} if own is None else {"OLLAMA_BASE_URL": own})}
            with self.subTest(OLLAMA_BASE_URL=own), patch.dict(os.environ, setup), \
                    tempfile.TemporaryDirectory() as out:
                with wire() as sent:
                    printed = run(runner, "--provider", "ollama", "--model", "m", "--corpus", corpus,
                                  "--timing-log", timing, "--outdir", out)
                self.assertEqual([(request.url, request.credentials) for request in sent],
                                 [(f"{address}/chat/completions", ("Bearer ollama-key", None))] * 20)
                self.assertEqual([request.body["messages"][1]["content"] for request in sent], prompts)
                self.assertIn(f"base URL: {address}\n", printed)
                with wire() as sent:
                    run(preflight, "--provider", "ollama", "--model", "m")
                self.assertEqual([(request.method, request.url, request.credentials[0]) for request in sent],
                                 [("GET", f"{address}/models", "Bearer ollama-key"),
                                  ("POST", f"{address}/chat/completions", "Bearer ollama-key")])


if __name__ == "__main__":
    unittest.main()
