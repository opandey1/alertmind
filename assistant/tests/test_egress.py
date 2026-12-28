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
QUESTION = "http://localhost:11434/api/status"  # Are the cloud functions off?
CONFIRMED = {"cloud": {"disabled": True, "source": "env"}}
# A good answer to every request: a completion, the model list and the question.
PONG = json.dumps({"choices": [{"finish_reason": "stop", "message": {"content": "pong"}}], "data": [],
                   **CONFIRMED}).encode()
PREFLIGHT = "--provider", "ollama", "--model", "m"
CORPUS, TIMING = (str(ROOT.parent / "measurement" / name) for name in ("alert-corpus.json", "timing-log.csv"))
BATCH = "--model", "m", "--corpus", CORPUS, "--timing-log", TIMING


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


def records(folder):
    """The audit log of the batch run in this folder."""
    log = next(Path(folder).rglob("audit-log.jsonl")).read_text(encoding="utf-8")
    return [json.loads(line) for line in log.splitlines()]


def proxy_settings(address):
    """Every way to name a proxy for this address: for all servers or its host only, in variables or in the system."""
    parts = urlsplit(address)
    for key in (parts.scheme, "all", f"{parts.scheme}://{parts.hostname}", f"all://{parts.hostname}"):
        for name in (f"{key}_proxy", f"{key}_proxy".upper()):
            yield name, patch.dict(os.environ, {name: f"http://{PROXY}"})
        yield f"system settings, {key}", patch("requests.utils.getproxies", return_value={key: f"http://{PROXY}"})


class Listener(ThreadingHTTPServer):
    """A real server on this computer that notes every request and the client's port, one for each connection."""

    def __init__(self, name, got):
        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"  # As Ollama: the connection stays open.

            def do_GET(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                got.append((name, self.command, self.client_address[1]))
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

    def failure(self, provider="ollama", consent=True):
        with self.assertRaises(llm.ProviderError) as caught:
            llm.call_llm_meta(provider, "system", "alert text", "m", consent=consent)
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
            with wire(page=PONG) as sent:
                self.assertEqual(paste_core.requires_egress_consent("ollama", address), own is None, address)
            self.assertEqual([request.peer for request in sent], [own] if own else [])  # No other server is asked.
            for source, setting in proxy_settings(address):
                with self.subTest(address=address, source=source), setting, wire(page=PONG) as sent, \
                        patch.dict(os.environ, {"OLLAMA_BASE_URL": address}):
                    self.assertEqual(run(preflight, *PREFLIGHT)[0], 0)
                    self.assertEqual([(request.method, request.peer) for request in sent],
                                     [("GET", own or PROXY), ("POST", own or PROXY)] + [("GET", own)] * bool(own))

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
        self.assertEqual([entry[:2] for entry in got], [("proxy", "GET")])  # The library does use this proxy.
        self.assertEqual(run(preflight, *PREFLIGHT)[0], 0)
        self.assertEqual([entry[:2] for entry in got[1:]], [("model", "GET"), ("model", "POST"), ("model", "GET")])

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
        with patch.dict(os.environ, {"http://localhost_proxy": f"http://{PROXY}"}), \
                wire(308, HOSTED, only="POST") as sent:
            result = paste_core.run_paste_pipeline('{"cmd": "x"}', provider="ollama", model="m", consent=False)
        self.assertEqual([request.url for request in sent], [QUESTION, QUESTION, ENDPOINTS["ollama"]])
        self.assertEqual({request.peer for request in sent}, {"localhost:11434"})
        self.assertEqual(result["call_status"], "error")
        self.assertIn("the server redirects to https://hosted.example:443.", result["schema_errors"][0])

    def test_a_hosted_setup_does_not_move_ollama(self):
        """The examples of the main README in one shell: first the hosted model, then Ollama."""
        alerts = json.loads(Path(CORPUS).read_text(encoding="utf-8"))["alerts"]
        prompts = [build_user_prompt(apply_view(redact_alert(alert), "operational")) for alert in alerts]
        for own, address in ((None, LOCAL), ("", LOCAL), (" ", LOCAL), (OWN, OWN)):
            setup = {"OPENAI_BASE_URL": HOSTED, **({} if own is None else {"OLLAMA_BASE_URL": own})}
            with self.subTest(OLLAMA_BASE_URL=own), patch.dict(os.environ, setup), \
                    tempfile.TemporaryDirectory() as out:
                consent = ("--consent", OWN) if address == OWN else ()
                question = [("GET", QUESTION, None)] * (address == LOCAL)
                with wire(page=PONG) as sent:
                    _, printed = run(runner, "--provider", "ollama", *BATCH, "--outdir", out, *consent)
                alerts = [request for request in sent if request.method == "POST"]
                self.assertEqual([(request.url, request.credentials) for request in alerts],
                                 [(f"{address}/chat/completions", ("Bearer ollama-key", None))] * 20)
                self.assertEqual([request.body["messages"][1]["content"] for request in alerts], prompts)
                self.assertEqual(len(sent) - len(alerts), 21 * len(question))  # Before the batch and each alert.
                self.assertIn(f"base URL: {address}\n", printed)
                with wire(page=PONG) as sent:
                    run(preflight, *PREFLIGHT)
                self.assertEqual([(request.method, request.url, request.credentials[0]) for request in sent],
                                 [("GET", f"{address}/models", "Bearer ollama-key"),
                                  ("POST", f"{address}/chat/completions", "Bearer ollama-key"), *question])

    def test_without_consent_only_a_literal_true_lets_an_alert_out(self):
        """A local Ollama runs its cloud models at ollama.com. The model's name does not always show it."""
        others = [{"cloud": {"disabled": value}} for value in (False, "true", 1, None, [True])]
        others += [{"cloud": True}, {"cloud": []}, {"cloud": None}, {"disabled": True}, {}, [], True, None]
        yes = json.dumps(CONFIRMED).encode()
        cases = [(200, yes, True), *((200, json.dumps(other).encode(), False) for other in others),
                 *((200, page, False) for page in (b"", b"404 page not found", yes[:-1], b"\xff")),
                 *((status, yes, False) for status in (201, 302, 403, 404, 500, 503))]
        for provider in ("ollama", "openai"):  # Both can name a server on this computer.
            os.environ[f"{provider.upper()}_BASE_URL"] = LOCAL
            for status, page, confirmed in cases:
                with self.subTest(provider=provider, status=status, page=page), \
                        wire(status, HOSTED, page, only="GET") as sent:
                    if confirmed:
                        llm.call_llm_meta(provider, "system", "alert text", "m")
                    else:
                        text = self.failure(provider, consent=False)
                        self.assertIn(f"Nothing was sent to {ENDPOINTS['ollama']}, because", text)
                        self.assertIn("This server does not confirm that its cloud functions are off.", text)
                    self.assertEqual([request.url for request in sent],
                                     [QUESTION] + [ENDPOINTS["ollama"]] * confirmed)
                    self.assertEqual((sent[0].method, sent[0].body, sent[0].credentials), ("GET", {}, (None, None)))
                    llm.call_llm_meta(provider, "system", "alert text", "m", consent=True)
                    self.assertEqual(sent[-1].method, "POST")
                    self.assertEqual(len(sent), 2 + confirmed)  # With consent, nobody is asked.

    def test_no_answer_is_no_confirmation(self):
        library = requests.exceptions
        for error in (library.ConnectionError, library.ReadTimeout, library.SSLError, OSError, ValueError):
            with self.subTest(error=error.__name__), \
                    patch("requests.adapters.HTTPAdapter.send", side_effect=error("quotes MARK")) as send:
                text = self.failure(consent=False)
                self.assertEqual([call.args[0].url for call in send.call_args_list], [QUESTION])
                self.assertEqual(send.call_args.kwargs["timeout"], 5)
                self.assertNotIn("MARK", text)

    def test_another_computer_is_never_asked_and_gets_nothing_without_consent(self):
        os.environ["OLLAMA_BASE_URL"] = OWN
        endpoints = {**ENDPOINTS, "ollama": f"{OWN}/chat/completions"}
        for provider, endpoint in endpoints.items():
            with self.subTest(provider=provider), wire(page=PONG) as sent:
                text = self.failure(provider, consent=False)
                self.assertIn(f"Nothing was sent to {endpoint}, because", text)
                self.assertIn("This address can lead away from your computer.", text)
                self.assertEqual(sent, [])

    def test_the_record_of_a_call_says_whether_consent_was_given(self):
        for provider in ENDPOINTS:
            for consent in (True, False):
                with self.subTest(provider=provider, consent=consent), wire(500), \
                        self.assertRaises(llm.ProviderError) as caught:
                    llm.call_llm_meta(provider, "system", "alert text", "m", consent=consent)
                self.assertIs(caught.exception.meta["request_config"]["egress_consent"], consent)

    def test_the_server_is_asked_again_before_every_attempt(self):
        with wire(503, only="POST") as sent, patch("time.sleep"), \
                patch.dict(os.environ, {"ALERTMIND_LLM_RETRIES": "2"}):
            self.failure(consent=False)
        self.assertEqual([request.method for request in sent], ["GET", "POST"] * 3)

    def test_a_refused_repetition_does_not_claim_that_nothing_was_sent(self):
        """The server confirms and gets the alert, the attempt fails, and then the server no longer confirms."""
        busy = requests.Response()
        busy.status_code = 503
        for failure in (busy, requests.exceptions.ConnectionError("quotes MARK")):
            for confirmed in (1, 2):
                with self.subTest(failure=type(failure).__name__, confirmed=confirmed), patch("time.sleep"), \
                        patch.dict(os.environ, {"ALERTMIND_LLM_RETRIES": "5"}), \
                        patch.object(llm, "stays_local", side_effect=[True] * confirmed + [False]), \
                        patch("requests.adapters.HTTPAdapter.send", side_effect=[failure] * 9) as send:
                    text = self.failure(consent=False)
                    self.assertEqual([call.args[0].method for call in send.call_args_list], ["POST"] * confirmed)
                    self.assertIn(f"The alert was not sent again to {ENDPOINTS['ollama']}, because", text)
                    self.assertIn("An earlier attempt may have reached this server.", text)
                    self.assertIn("This server does not confirm that its cloud functions are off.", text)
                    self.assertNotIn("Nothing was sent", text)
                    self.assertNotIn("MARK", text)

    def test_the_alert_takes_the_connection_on_which_the_server_confirmed(self):
        got = []
        model = Listener("model", got)
        self.addCleanup(model.server_close)
        self.addCleanup(model.shutdown)
        os.environ["OLLAMA_BASE_URL"] = f"http://127.0.0.1:{model.server_port}/v1"
        llm.call_llm_meta("ollama", "system", "alert text", "m")
        (_, first, question), (_, second, alert) = got
        self.assertEqual((first, second, question), ("GET", "POST", alert))

    def test_a_batch_needs_consent_for_exactly_its_address(self):
        os.environ["OPENAI_BASE_URL"] = HOSTED
        for provider, address, consent, sends in (
                ("ollama", LOCAL, (), 0), ("ollama", LOCAL, ("--consent", HOSTED), 0),
                ("ollama", LOCAL, ("--consent", LOCAL), 20), ("openai", HOSTED, (), 0),
                ("openai", HOSTED, ("--consent", "https://hosted.example"), 0),
                ("openai", HOSTED, ("--consent", f"{HOSTED}/"), 20), ("mock", "local://mock", (), 0)):
            with self.subTest(provider=provider, consent=consent), tempfile.TemporaryDirectory() as out, \
                    wire(page=PONG.replace(b"true", b"false")) as sent, \
                    contextlib.redirect_stderr(io.StringIO()) as errors:
                arguments = "--provider", provider, *BATCH, "--outdir", out, *consent
                if sends or provider == "mock":
                    run(runner, *arguments)
                    self.assertEqual({row["request_config"].get("egress_consent") for row in records(out)},
                                     {True if sends else None})
                else:
                    with self.assertRaises(SystemExit) as stopped:
                        run(runner, *arguments)
                    self.assertEqual(stopped.exception.code, 2)
                    self.assertIn(f"--consent {address}\n", errors.getvalue())
                    self.assertEqual(os.listdir(out), [])  # A refused run leaves no run directory.
                self.assertEqual([request.url for request in sent if request.method == "POST"],
                                 [f"{address}/chat/completions"] * sends)

    def test_a_server_that_stops_confirming_gets_no_further_alert(self):
        """For example if Ollama is restarted without the setting in the middle of a batch."""
        with wire(page=PONG) as sent, patch.object(llm, "stays_local", side_effect=[True, True, False]), \
                tempfile.TemporaryDirectory() as out:
            run(runner, "--provider", "ollama", *BATCH, "--outdir", out, "--limit", "3")
            rows = records(out)
        self.assertEqual([request.method for request in sent], ["GET", "POST", "POST"])
        self.assertEqual([row["parse_status"] == "error" for row in rows], [False, False, True])
        self.assertEqual([row["request_config"]["egress_consent"] for row in rows], [False] * 3)
        self.assertIn("Nothing was sent", rows[2]["raw_response"])

    def test_preflight_says_which_consent_a_batch_needs(self):
        os.environ["OPENAI_BASE_URL"] = HOSTED
        for provider, address, confirms in (("ollama", LOCAL, True), ("ollama", LOCAL, False),
                                            ("openai", HOSTED, True)):
            page = PONG if confirms else PONG.replace(b"true", b"false")
            with self.subTest(provider=provider, confirms=confirms), wire(page=page):
                code, printed = run(preflight, "--provider", provider, "--model", "m")
                self.assertEqual(code, 0)
                self.assertIn("Preflight PASSED", printed)
                self.assertEqual(f"--consent {address}" in printed, (provider, confirms) != ("ollama", True))


if __name__ == "__main__":
    unittest.main()
