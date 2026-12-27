#!/usr/bin/env python3
"""Where an alert really goes, after the HTTP library has applied its redirects, proxies and .netrc."""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlsplit

import requests
import urllib3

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
PROXY = "proxy.example:8080"
ENDPOINTS = {"ollama": f"{LOCAL}/chat/completions", "openai": "https://api.openai.com/v1/chat/completions",
             "anthropic": "https://api.anthropic.com/v1/messages"}
PONG = json.dumps({"choices": [{"finish_reason": "stop", "message": {"content": "pong"}}], "data": []}).encode()
PREFLIGHT = "--provider", "ollama", "--model", "m"


@contextlib.contextmanager
def wire(status=200, location="", page=b"{}", only=None):
    """No network. Yields every request, and the computer to which the HTTP library would connect.

    The answer is for every method, or only for one. Then the others get a good answer."""
    sent, real_send = [], requests.adapters.HTTPAdapter.send

    def send(adapter, request, **options):
        sent.append(SimpleNamespace(
            method=request.method, url=request.url, body=json.loads(request.body or "{}"), verify=options["verify"],
            credentials=(request.headers.get("Authorization"), request.headers.get("x-api-key"))))
        return real_send(adapter, request, **options)

    def urlopen(pool, method, url, **options):
        peer = pool.proxy or pool  # Here the library has chosen a proxy, or none.
        sent[-1].peer = f"{peer.host}:{peer.port}"
        code, target, body = (status, location, page) if only in (None, method) else (200, "", PONG)
        return urllib3.HTTPResponse(io.BytesIO(body), {"Location": target} if target else {}, code,
                                    preload_content=False)

    with patch("requests.adapters.HTTPAdapter.send", send), \
            patch("urllib3.connectionpool.HTTPConnectionPool.urlopen", urlopen):
        yield sent


def run(script, *arguments):
    """Run runner.py or preflight.py. Returns its exit code and what it prints."""
    with patch.object(sys, "argv", [script.__name__, *arguments]), \
            contextlib.redirect_stdout(io.StringIO()) as printed:
        code = script.main()
    return code, printed.getvalue()


def proxy_settings(address):
    """Every way to name a proxy for this address: for all servers or its host only, in variables or in the system."""
    parts = urlsplit(address)
    for key in (parts.scheme, "all", f"{parts.scheme}://{parts.hostname}", f"all://{parts.hostname}"):
        for name in (f"{key}_proxy", f"{key}_proxy".upper()):
            yield name, patch.dict(os.environ, {name: f"http://{PROXY}"})
        yield f"system settings, {key}", patch("requests.utils.getproxies", return_value={key: f"http://{PROXY}"})


class Listener(ThreadingHTTPServer):
    """A real server on this computer that notes every request."""

    def __init__(self, name, got):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                got.append((name, self.command))
                self.send_response(200)
                self.send_header("Content-Length", str(len(PONG)))
                self.end_headers()
                self.wfile.write(PONG)

            do_POST = do_GET

            def log_message(self, *arguments):
                pass

        super().__init__(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.serve_forever, args=(0.01,), daemon=True).start()


class EgressTests(unittest.TestCase):
    def setUp(self):
        keys = {f"{name}_API_KEY": f"{name.lower()}-key" for name in ("OLLAMA", "OPENAI", "ANTHROPIC")}
        environment = patch.dict(os.environ, {**keys, "ALERTMIND_LLM_RETRIES": "0"})
        environment.start()
        self.addCleanup(environment.stop)
        for name in list(os.environ):
            if name.lower().endswith("_proxy") or name.endswith(("_BASE_URL", "_CA_BUNDLE")) or name == "NETRC":
                del os.environ[name]

    def failure(self, provider="ollama"):
        with self.assertRaises(llm.ProviderError) as caught:
            llm.call_llm_meta(provider, "system", "alert text", "m")
        return str(caught.exception)

    def test_no_redirect_is_followed(self):
        """307 and 308 would pass the alert on, for Anthropic with the key. All five would accept a foreign answer."""
        for provider, endpoint in ENDPOINTS.items():
            for status in (301, 302, 303, 307, 308):
                with self.subTest(provider=provider, status=status), wire(status, "https://other.example/x") as sent, \
                        patch.dict(os.environ, {"ALERTMIND_LLM_RETRIES": "1"}):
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
        for address, own in (
                (LOCAL, "localhost:11434"), ("https://LOCALHOST/v1", "localhost:443"),
                ("http://127.0.0.1:11434/v1", "127.0.0.1:11434"), ("http://127.8.9.10/v1", "127.8.9.10:80"),
                ("http://[::1]:11434/v1", "::1:11434"),
                # DNS or the system decides where these lead, whatever they look like.
                ("http://localhost.:11434/v1", None), ("http://127.0.0.1.:11434/v1", None),
                ("http://127.0.0.09:11434/v1", None), ("http://127.1:11434/v1", None),
                ("http://localhost.example/v1", None), ("http://not-localhost/v1", None), ("http://0.0.0.0/v1", None),
                ("http://192.168.1.5:11434/v1", None), (HOSTED, None)):
            self.assertEqual(paste_core.requires_egress_consent("ollama", address), own is None, address)
            for source, setting in proxy_settings(address):
                with self.subTest(address=address, source=source), setting, wire(page=PONG) as sent, \
                        patch.dict(os.environ, {"OLLAMA_BASE_URL": address}):
                    self.assertEqual(run(preflight, *PREFLIGHT)[0], 0)
                    self.assertEqual([(request.method, request.peer) for request in sent],
                                     [("GET", own or PROXY), ("POST", own or PROXY)])

    def test_a_real_proxy_gets_nothing_that_is_meant_for_this_computer(self):
        got = []
        model, proxy = (Listener(name, got) for name in ("model", "proxy"))
        for server in (model, proxy):
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
        for key in ("http", "all", "http://127.0.0.1", "all://127.0.0.1"):
            os.environ[f"{key}_proxy"] = f"http://127.0.0.1:{proxy.server_port}"
        os.environ["OLLAMA_BASE_URL"] = f"http://127.0.0.1:{model.server_port}/v1"
        requests.get("http://hosted.invalid/")
        self.assertEqual(got, [("proxy", "GET")])  # The library does use this proxy.
        self.assertEqual(run(preflight, *PREFLIGHT)[0], 0)
        self.assertEqual(got[1:], [("model", "GET"), ("model", "POST")])

    def test_the_ca_bundle_of_the_environment_counts_for_every_address(self):
        """A session that ignores proxies would ignore it too. Until it connects, any existing file will do."""
        file = __file__
        for setting, verify in (({}, True), ({"REQUESTS_CA_BUNDLE": file}, file), ({"CURL_CA_BUNDLE": file}, file),
                                ({"REQUESTS_CA_BUNDLE": file, "CURL_CA_BUNDLE": "other"}, file)):
            for address in ("https://localhost/v1", HOSTED):
                with self.subTest(address=address, setting=list(setting)), wire() as sent, \
                        patch.dict(os.environ, {"OLLAMA_BASE_URL": address, **setting}):
                    self.failure()
                    self.assertEqual([request.verify for request in sent], [verify])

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

    def test_preflight_stops_at_a_redirect_and_shows_nothing_of_it(self):
        """The page of a redirect often repeats its target. A good answer to the other request is no pass."""
        target = "https://other.example/private/MARK?token=MARK"
        for method, requested in (("GET", ["GET"]), ("POST", ["GET", "POST"])):
            with self.subTest(method=method), \
                    wire(302, target, f"<a href='{target}'>moved</a>".encode(), only=method) as sent:
                code, printed = run(preflight, *PREFLIGHT)
                self.assertEqual((code, [request.method for request in sent]), (1, requested))
                self.assertIn("the server redirects to another address.", printed)
                for text in ("MARK", "PASSED"):
                    self.assertNotIn(text, printed)

    def test_a_paste_without_consent_reaches_only_this_computer(self):
        with patch.dict(os.environ, {"http://localhost_proxy": f"http://{PROXY}"}), wire(308, HOSTED) as sent:
            result = paste_core.run_paste_pipeline('{"cmd": "x"}', provider="ollama", model="m", consent=False)
        self.assertEqual([(request.url, request.peer) for request in sent], [(ENDPOINTS["ollama"], "localhost:11434")])
        self.assertEqual(result["call_status"], "error")
        self.assertIn("the server redirects to https://hosted.example:443.", result["schema_errors"][0])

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
                    _, printed = run(runner, "--provider", "ollama", "--model", "m", "--corpus", corpus,
                                     "--timing-log", timing, "--outdir", out)
                self.assertEqual([(request.url, request.credentials) for request in sent],
                                 [(f"{address}/chat/completions", ("Bearer ollama-key", None))] * 20)
                self.assertEqual([request.body["messages"][1]["content"] for request in sent], prompts)
                self.assertIn(f"base URL: {address}\n", printed)
                with wire() as sent:
                    run(preflight, *PREFLIGHT)
                self.assertEqual([(request.method, request.url, request.credentials[0]) for request in sent],
                                 [("GET", f"{address}/models", "Bearer ollama-key"),
                                  ("POST", f"{address}/chat/completions", "Bearer ollama-key")])


if __name__ == "__main__":
    unittest.main()
