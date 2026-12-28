"""
llm.py — provider-agnostic LLM client for the AlertMind assistant.

Providers:
  mock       - offline, deterministic; no API key or network.
  anthropic  - Anthropic Messages API (needs ANTHROPIC_API_KEY).
  openai     - OpenAI or a third-party OpenAI-compatible endpoint.
  ollama     - local OpenAI-compatible Ollama server.

Reliability (feedback #12): configurable timeout + max tokens, retry with backoff
on transient errors, and clear messages for the two failures that actually bite —
a wrong model name (404) and a too-slow local model (timeout).

Env knobs:
  ALERTMIND_LLM_TIMEOUT   per-call timeout seconds (default 300)
  ALERTMIND_MAX_TOKENS    max response tokens      (default 1024)
  ALERTMIND_LLM_RETRIES   retries on transient err (default 2)
  ALERTMIND_OLLAMA_TEMPERATURE
                          Ollama request temperature (default 0, preserving the
                          submitted llama3.1 configuration)
  ALERTMIND_OLLAMA_TOP_P  optional Ollama nucleus-sampling value
  ALERTMIND_OLLAMA_SEED   optional Ollama seed (improves repeatability but does
                          not guarantee byte-identical output)
  ALERTMIND_OLLAMA_STRUCTURED_OUTPUTS
                          1/true/yes/on enables provider-side JSON Schema output
  ALERTMIND_OPENAI_REASONING_EFFORT
                          GPT-5/o-series reasoning effort. UNSET by default, so the
                          model's own vendor default applies (gpt-5.5 defaults to
                          medium and supports none|low|medium|high|xhigh; the valid
                          set is model-dependent). Set it only as a deliberate,
                          disclosed choice: it changes the inference configuration
                          and may reduce quality on multi-step triage. Reasoning
                          tokens consume ALERTMIND_MAX_TOKENS.
"""
import contextvars
import ipaddress
import os
import json
import math
import re
import time
from contextlib import contextmanager, nullcontext
from urllib.parse import urlparse

from schema import ollama_json_schema

try:
    import requests
except ImportError:
    requests = None


def load_env_file(path=None):
    """
    Minimal .env loader (no python-dotenv dependency).

    Reads KEY=VALUE lines from `.env` next to this module (or `path`) and puts them
    in os.environ WITHOUT overwriting variables already set in the shell — so an
    explicit `$env:OPENAI_API_KEY=...` always wins over the file.
    Called automatically on import, so runner.py and app.py both pick it up.
    """
    path = path or os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    if not os.path.exists(path):
        return {}
    loaded = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k, v = k.strip(), v.strip().strip('"').strip("'")
            if k and k not in os.environ:      # shell env wins
                os.environ[k] = v
                loaded[k] = v
    return loaded


load_env_file()

_TIMEOUT = 300
_MAX_TOKENS = 1024
_RETRIES = 2
_TIMEOUT_OVERRIDE = None
# Unset by default: send no reasoning_effort so the model's vendor default applies.
# Overriding it silently would change measured accuracy without disclosure.
_OPENAI_REASONING_EFFORT = os.environ.get(
    "ALERTMIND_OPENAI_REASONING_EFFORT", ""
).strip()
_RETRYABLE = {429, 500, 502, 503, 504}


def _number_env(
    name,
    cast,
    *,
    default=None,
    minimum=None,
    maximum=None,
    minimum_exclusive=False,
):
    """Read a numeric environment setting with actionable validation."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    kind = "an integer" if cast is int else "a number"
    try:
        value = cast(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be {kind}; got {raw!r}") from exc
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError(f"{name} must be finite; got {raw!r}")
    if minimum is not None:
        below = value <= minimum if minimum_exclusive else value < minimum
        if below:
            comparator = ">" if minimum_exclusive else ">="
            raise ValueError(
                f"{name} must be {comparator} {minimum}; got {raw!r}"
            )
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be <= {maximum}; got {raw!r}")
    return value


def _timeout_seconds():
    if _TIMEOUT_OVERRIDE is not None:
        return _TIMEOUT_OVERRIDE
    return _number_env(
        "ALERTMIND_LLM_TIMEOUT", int, default=_TIMEOUT, minimum=1
    )


def _max_tokens():
    return _number_env(
        "ALERTMIND_MAX_TOKENS", int, default=_MAX_TOKENS, minimum=1
    )


def _retries():
    return _number_env(
        "ALERTMIND_LLM_RETRIES", int, default=_RETRIES, minimum=0
    )


def _env_flag(name, default=False):
    """Parse an explicit boolean environment flag or fail on a typo."""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    normalized = raw.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ValueError(
        f"{name} must be one of 1/0, true/false, yes/no, or on/off; got {raw!r}"
    )


class ProviderError(RuntimeError):
    """
    A provider call failed. Carries whatever metadata was available at failure
    time — always the request config, plus response metadata (usage, reasoning
    tokens, finish_reason) when a response was actually received.

    Without this, the empty-content failure (reasoning consumed the whole output
    budget) raised an actionable message but discarded the very fields needed to
    diagnose it. runner.py reads `.meta`; preflight prints it.
    """

    def __init__(self, message, meta=None):
        super().__init__(message)
        self.meta = meta or {}


@contextmanager
def timeout_override(seconds):
    """
    Temporarily override the per-call timeout (used by preflight.py so that its
    --timeout applies to the completion request too, not just GET /models).
    Restores the previous value on exit, including on exception.
    """
    global _TIMEOUT_OVERRIDE
    previous = _TIMEOUT_OVERRIDE
    if seconds is not None:
        try:
            candidate = int(seconds)
        except (TypeError, ValueError) as exc:
            raise ValueError(
                f"timeout override must be a positive integer; got {seconds!r}"
            ) from exc
        if candidate < 1:
            raise ValueError(
                f"timeout override must be a positive integer; got {seconds!r}"
            )
        _TIMEOUT_OVERRIDE = candidate
    try:
        yield _timeout_seconds()
    finally:
        _TIMEOUT_OVERRIDE = previous


# scheme://host[:port][/path], perhaps with a user name and password before the host and a
# query or fragment at the end. No "@" may follow later: what precedes it can be a password.
_ENDPOINT = re.compile(
    r"(https?)://(?:[^/?#]*@)?"
    r"(([\w.-]+|\[[\da-f:.]+\])(?::(\d{1,5}))?(?:/[\w.~!$&'()*+,;=:%/-]*)?)"
    r"(?:[?#][^@]*)?", re.ASCII | re.IGNORECASE)

# The connection settings of the app's sidebar, for one browser session: {provider: Base URL} and
# {(provider, origin): typed API key}. Batch runs and preflight.py use only the environment.
TYPED = contextvars.ContextVar("typed connection settings", default={})


def display_endpoint(endpoint: str) -> str:
    """The parts of an endpoint that may be shown and recorded: scheme, host, port and path."""
    if endpoint == "local://mock":
        return endpoint
    match = _ENDPOINT.fullmatch(endpoint)
    return f"{match[1]}://{match[2]}" if match else "(invalid endpoint)"


def origin(url: str):
    """Scheme, host and port of a plain address, or None if it has any other part."""
    match = _ENDPOINT.fullmatch(url)
    if not match or f"{match[1]}://{match[2]}" != url:
        return None
    scheme = match[1].lower()
    port = int(match[4] or 0) or {"http": 80, "https": 443}[scheme]  # The HTTP library reads :0 like this.
    return f"{scheme}://{match[3].lower()}:{port}"


def environment_url(provider: str) -> str:
    """The provider's own Base URL from the shell or .env, else its default."""
    own = os.environ.get(f"{provider.upper()}_BASE_URL", "") if provider in ("openai", "ollama") else ""
    return own.strip() or {
        "mock": "local://mock",
        "openai": "https://api.openai.com/v1",
        "ollama": "http://localhost:11434/v1",
        "anthropic": "https://api.anthropic.com/v1",
    }.get(provider, "")


def base_url(provider: str) -> str:
    """The Base URL in use. The app always sets one, the others use the environment."""
    return TYPED.get().get(provider) or environment_url(provider)


def is_loopback(url: str) -> bool:
    """True only for localhost and loopback IP addresses (127.x.x.x, ::1). Other names may lead elsewhere."""
    try:
        host = urlparse(url).hostname or ""
        return host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class RedirectRefused(RuntimeError):
    """The server redirects. Nobody chose the new address, so nothing is sent there."""


class ConsentRequired(RuntimeError):
    """The alert could leave this computer, and nobody agreed to that. This attempt sent nothing."""

    def __init__(self, url: str, earlier: bool = False):
        self.earlier = earlier  # The server confirmed before, and an attempt may have reached it.
        if earlier:
            what = (f"The alert was not sent again to {url}, because the consent is missing. "
                    "An earlier attempt may have reached this server.")
        else:
            what = f"Nothing was sent to {url}, because the consent is missing."
        super().__init__(f"{what} {why_consent(url)}")


def _session(url: str):
    session = requests.Session()
    if is_loopback(url):
        # No search for a proxy, neither in the environment nor in the system settings. This
        # also ignores the CA bundle of the environment, so it is set here.
        session.trust_env = False
        session.verify = os.environ.get("REQUESTS_CA_BUNDLE") or os.environ.get("CURL_CA_BUNDLE") or True
    return session


def stays_local(url: str, session=None) -> bool:
    """True only if a server on this computer confirms that its cloud functions are off.

    Ollama runs its cloud models at ollama.com, also under a name of your own. Since version 0.16.2
    it can switch that off and says so. Only a literal true counts: an older Ollama, another program,
    an error or a redirect confirms nothing. It is no proof. Any program can give this answer, for
    example a gateway, or a tunnel to an Ollama on another computer.
    """
    here = origin(url)
    if not here or not is_loopback(here):
        return False
    try:
        with nullcontext(session) if session else _session(here) as session:
            r = session.get(f"{here}/api/status", allow_redirects=False, timeout=5)
        return r.status_code == 200 and r.json()["cloud"]["disabled"] is True
    except Exception:
        return False


def why_consent(url: str) -> str:
    """The reason to show when alerts for this address need consent."""
    if not is_loopback(url):
        return "This address can lead away from your computer."
    return ("This server does not confirm that its cloud functions are off. It may not be running, or it "
            "may pass alerts on, as Ollama does for its cloud models. For Ollama 0.16.2 or later, set "
            "OLLAMA_NO_CLOUD=1 and restart it.")


def send(method: str, url: str, *, consent: bool = False, **options):
    """The only way out: one request, to this address, with no other credential than the given one.

    A POST carries an alert. Without consent, the server first has to confirm that the alert stays
    on this computer. The alert then takes the same connection, if the server keeps it open.
    """
    with _session(url) as session:
        if method != "GET" and not consent and not stays_local(url, session):
            raise ConsentRequired(url)
        # Without an auth of its own, a .netrc file can replace the API key.
        r = session.request(method, url, allow_redirects=False, auth=lambda request: request, **options)
    if r.status_code in range(300, 400):
        # The path, the query and the page can hold secrets. Only scheme, host and port are named.
        target = origin(r.headers.get("location", "")) or "another address"
        raise RedirectRefused(
            f"HTTP {r.status_code} for {url}: the server redirects to {target}. Redirects are not "
            "followed, because nobody chose that address for the alerts. If it is right, set it "
            "as the Base URL.")
    return r


def api_key(provider: str, url: str):
    """The API key for this address, or None. No key goes to another origin than its own."""
    here = origin(url)
    if here is None:
        return None
    typed = TYPED.get().get((provider, here))
    if not typed and here == origin(environment_url(provider)):
        return os.environ.get(f"{provider.upper()}_API_KEY")
    return typed


def error_names(exc) -> str:
    """Name an error of the HTTP library and its cause. Their texts can quote credentials."""
    cause = exc
    for _ in range(10):
        cause = cause.__cause__ or cause.__context__ or cause
    return ": ".join(dict.fromkeys((type(exc).__name__, type(cause).__name__)))


def _server_error(response) -> str:
    """Return useful provider error text without exposing request headers."""
    try:
        body = response.json()
        error = body.get("error", body)
        if isinstance(error, dict):
            message = error.get("message")
            param = error.get("param")
            code = error.get("code")
            details = [str(message)] if message else []
            if param:
                details.append(f"parameter={param}")
            if code:
                details.append(f"code={code}")
            if details:
                return "; ".join(details)
        return json.dumps(error, ensure_ascii=False)[:500]
    except Exception:
        return (response.text or response.reason or "no response body")[:500]


def _post(url, headers, payload, consent=False):
    """POST with retry/backoff and actionable errors. Returns the response object."""
    if any(re.search(r"^\s|[\r\n]", value) for value in headers.values()):
        # The HTTP library's own error quotes the whole key, and errors reach audit logs.
        raise RuntimeError("The API key contains a line break or starts with a space. Set it again.")
    delay = 1.0
    retries = _retries()
    timeout = _timeout_seconds()
    for attempt in range(retries + 1):
        try:
            r = send("POST", url, consent=consent, headers=headers, json=payload, timeout=timeout)
        except ConsentRequired:
            if attempt:
                raise ConsentRequired(url, earlier=True) from None
            raise
        except RedirectRefused:
            raise
        except requests.exceptions.Timeout:
            raise RuntimeError(
                f"LLM call timed out after {timeout}s. The model is likely too large/slow "
                f"for local inference. Use a smaller model (e.g. 'llama3.1:8b') or raise "
                f"ALERTMIND_LLM_TIMEOUT.")
        except requests.exceptions.ConnectionError as e:
            if attempt < retries:
                time.sleep(delay); delay *= 2; continue
            raise RuntimeError(f"Could not connect to {url} ({error_names(e)}). Is the server running?")
        except Exception as e:
            raise RuntimeError(f"The request to {url} failed ({error_names(e)}).")
        if r.status_code in _RETRYABLE and attempt < retries:
            time.sleep(delay); delay *= 2; continue
        if not r.ok:
            model = payload.get("model", "(unknown)")
            raise RuntimeError(
                f"HTTP {r.status_code} for {url} using model '{model}': "
                f"{_server_error(r)}"
            )
        return r
    raise RuntimeError("unreachable")


def _mock(system: str, user: str, model: str, consent: bool = False) -> tuple[str, dict]:
    """
    Deterministic offline response derived from the alert's own fields. NOT a real
    inference. It copies the ATT&CK id from the alert and always answers
    'needs_investigation', so in the OPERATIONAL view it gets attacks "right" but
    fails all benign alerts (~14/20); in the EVALUATION view the metadata is
    stripped, so it cannot tag at all. Use a real provider for measurement.
    """
    m = re.search(r'"mitre":\s*{[^}]*"id":\s*\[\s*"([^"]+)"', user)
    tid = m.group(1) if m else None
    dm = re.search(r'"rule_description":\s*"([^"]+)"', user)
    desc = dm.group(1) if dm else ""
    rm = re.search(r'"rule_id":\s*"?(\d+)', user)
    rid = rm.group(1) if rm else ""
    return json.dumps({
        "summary": [
            f"[MOCK] Wazuh rule {rid} fired: {desc[:80]}",
            "Source, target and key fields are present in the alert.",
            "Review the redacted alert for the acting user/process and path.",
            "Confirm whether the activity is expected on this host.",
            "This is a mock inference — run a real model for measurement.",
        ],
        "attack_technique_id": tid,
        "attack_technique_name": "(from alert)",
        "disposition_suggestion": "needs_investigation",
        "confidence": "low",
        "investigation_queries": [
            f"rule.id:{rid}" if rid else "rule.id:*",
            "agent.name:\"<host>\" AND rule.mitre.id:*",
            "agent.name:\"<host>\" (widen the time window around the event)",
        ],
        "draft_user_message": "Draft: we observed activity on your host that our "
                              "monitoring flagged for review; please confirm if this was you.",
        "caveats": "Mock output; not a real model inference.",
    }), {"model_actual": "mock", "request_config": {"provider": "mock"}}


def _anthropic(system: str, user: str, model: str, consent: bool = False) -> tuple[str, dict]:
    url = "https://api.anthropic.com/v1/messages"
    key = api_key("anthropic", url)
    if not key:
        raise RuntimeError("ANTHROPIC_API_KEY not set")
    max_tokens = _max_tokens()
    payload = {"model": model, "max_tokens": max_tokens, "temperature": 0, "system": system,
               "messages": [{"role": "user", "content": user}]}
    request_config = {"provider": "anthropic", "model_requested": model,
                      "endpoint": url,
                      "token_parameter": "max_tokens", "token_budget": max_tokens,
                      "temperature": 0, "egress_consent": consent}
    try:
        r = _post(url,
                  {"x-api-key": key, "anthropic-version": "2023-06-01",
                   "content-type": "application/json"},
                  payload, consent=consent)
    except Exception as exc:
        raise ProviderError(str(exc), meta={"request_config": request_config}) from exc
    body = r.json()
    meta = _anthropic_meta(body)
    meta["request_config"] = request_config
    try:
        text = body["content"][0]["text"]
    except (KeyError, IndexError, TypeError) as exc:
        raise ProviderError("Anthropic returned an unexpected response shape.",
                            meta=meta) from exc
    return text, meta


def _api_root(base: str, variable: str) -> str:
    """Accept only a plain API root, so that no address with a password or key is ever called."""
    root = base.rstrip("/")
    if origin(root) is None:
        raise RuntimeError(
            f"{variable} must be a plain http(s) address such as http://localhost:11434/v1, "
            "without user name, password, query or fragment. Its value is not repeated here."
        )
    if root.endswith(("/chat/completions", "/responses")):
        raise RuntimeError(
            f"{variable} must stop at the API root (normally .../v1), not at "
            f"an endpoint. Current value: {root}"
        )
    return root


def _is_official_openai(base: str) -> bool:
    return (urlparse(base).hostname or "").lower() == "api.openai.com"


def _uses_reasoning_effort(model: str) -> bool:
    lowered = model.lower()
    return lowered.startswith(("gpt-5", "o1", "o3", "o4"))


def _completion_text(response) -> str:
    """Extract text from Chat Completions with a useful empty-output error."""
    body = response.json()
    try:
        choice = body["choices"][0]
        content = choice["message"]["content"]
    except (KeyError, IndexError, TypeError) as exc:
        raise RuntimeError(
            "Provider returned an unexpected Chat Completions response shape."
        ) from exc
    if not content:
        raise RuntimeError(
            "Provider returned no text content "
            f"(finish_reason={choice.get('finish_reason')!r}). Increase "
            "ALERTMIND_MAX_TOKENS or lower reasoning effort."
        )
    return content


def _completion_meta(response) -> dict:
    """
    Response metadata the experiment's interpretation depends on: which model
    actually served the request, its id/fingerprint, and token usage including
    reasoning tokens (which consume the output budget).
    """
    try:
        body = response.json()
    except Exception:
        return {}
    if not isinstance(body, dict):
        return {}
    usage = body.get("usage") or {}
    details = usage.get("completion_tokens_details") or {}
    choices = body.get("choices") or [{}]
    meta = {
        "response_id": body.get("id"),
        "model_actual": body.get("model"),
        "system_fingerprint": body.get("system_fingerprint"),
        "finish_reason": (choices[0] or {}).get("finish_reason"),
        "usage": {
            "prompt_tokens": usage.get("prompt_tokens"),
            "completion_tokens": usage.get("completion_tokens"),
            "total_tokens": usage.get("total_tokens"),
            "reasoning_tokens": details.get("reasoning_tokens"),
        },
    }
    return {k: v for k, v in meta.items() if v is not None}


def budget_exhausted(meta: dict) -> bool:
    """
    True only when the output budget was actually exhausted: the provider stopped
    because it hit the cap AND completion tokens reached the configured budget.

    Nonzero `reasoning_tokens` alone does NOT mean exhaustion — a reasoning model
    emits them on every successful call. Diagnosing on that signal alone would
    misreport an ordinary response as a budget failure.
    """
    usage = meta.get("usage") or {}
    budget = (meta.get("request_config") or {}).get("token_budget")
    completion = usage.get("completion_tokens")
    return (
        meta.get("finish_reason") == "length"
        and isinstance(completion, int)
        and isinstance(budget, int)
        and completion >= budget
    )


def _anthropic_meta(body: dict) -> dict:
    usage = body.get("usage") or {}
    return {k: v for k, v in {
        "response_id": body.get("id"),
        "model_actual": body.get("model"),
        "finish_reason": body.get("stop_reason"),
        "usage": {
            "prompt_tokens": usage.get("input_tokens"),
            "completion_tokens": usage.get("output_tokens"),
        },
    }.items() if v is not None}


def provider_request_info(provider: str, model: str) -> dict:
    """Resolve the endpoint and request family used by a provider."""
    if provider == "openai":
        base = _api_root(base_url(provider), "OPENAI_BASE_URL")
        official = _is_official_openai(base)
        return {
            "url": base + "/chat/completions",
            "base": base,
            "official_openai": official,
            "token_parameter": (
                "max_completion_tokens" if official else "max_tokens"
            ),
            "model": model,
        }
    if provider == "ollama":
        base = _api_root(base_url(provider), "OLLAMA_BASE_URL")
        return {
            "url": base + "/chat/completions",
            "base": base,
            "official_openai": False,
            "token_parameter": "max_tokens",
            "model": model,
        }
    raise ValueError(f"provider request info is unavailable for {provider!r}")


def _openai(system: str, user: str, model: str, consent: bool = False) -> tuple[str, dict]:
    info = provider_request_info("openai", model)
    key = api_key("openai", info["url"])
    if not key:
        raise RuntimeError(f"OPENAI_API_KEY is not set for {origin(info['url'])}. "
                           "A key is only sent to the address it was given for.")

    max_tokens = _max_tokens()
    reasoning_effort = os.environ.get(
        "ALERTMIND_OPENAI_REASONING_EFFORT", _OPENAI_REASONING_EFFORT
    ).strip()
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
    }
    reasoning_model = info["official_openai"] and _uses_reasoning_effort(model)
    if info["official_openai"]:
        # Official OpenAI rejects legacy max_tokens.
        payload["max_completion_tokens"] = max_tokens
        if reasoning_model:
            # Reasoning models reject temperature; leave it unset (stochastic).
            if reasoning_effort:
                payload["reasoning_effort"] = reasoning_effort
        else:
            # Non-reasoning official models (e.g. gpt-4o) DO support temperature —
            # pin it to 0 to align the sampling configuration with the Ollama path.
            payload["temperature"] = 0
    else:
        # Preserve compatibility with NVIDIA and other Chat Completions APIs.
        payload.update({"temperature": 0, "max_tokens": max_tokens})

    # Built BEFORE the request so it survives a timeout, a connection failure, or
    # an empty-content response.
    request_config = {
        "provider": "openai",
        "model_requested": model,
        "endpoint": info["url"],
        "official_openai": info["official_openai"],
        "reasoning_model": reasoning_model,
        "token_parameter": info["token_parameter"],
        "token_budget": max_tokens,
        "reasoning_effort": (
            payload.get("reasoning_effort", "unset (vendor default)")
            if reasoning_model
            else "n/a (non-reasoning model or third-party endpoint)"
        ),
        "temperature": payload.get(
            "temperature",
            "omitted (unsupported on official OpenAI reasoning models)",
        ),
        "egress_consent": consent,
    }

    try:
        response = _post(
            info["url"],
            {"Authorization": f"Bearer {key}", "content-type": "application/json"},
            payload,
            consent=consent,
        )
    except Exception as exc:  # timeout / connection / HTTP error
        raise ProviderError(str(exc), meta={"request_config": request_config}) from exc

    # Extract metadata BEFORE validating content, so an empty-content failure
    # still reports usage/reasoning_tokens/finish_reason.
    meta = _completion_meta(response)
    meta["request_config"] = request_config
    try:
        text = _completion_text(response)
    except RuntimeError as exc:
        raise ProviderError(str(exc), meta=meta) from exc
    return text, meta


def _ollama(system: str, user: str, model: str, consent: bool = False) -> tuple[str, dict]:
    info = provider_request_info("ollama", model)
    key = api_key("ollama", info["url"]) or "ollama"  # Ollama ignores it.
    # Keep the historical local default at temperature=0 unless a run opts in
    # to another disclosed configuration (for example Qwen3 thinking at 0.6).
    max_tokens = _max_tokens()
    temperature = _number_env(
        "ALERTMIND_OLLAMA_TEMPERATURE",
        float,
        default=0.0,
        minimum=0.0,
        maximum=2.0,
    )
    top_p = _number_env(
        "ALERTMIND_OLLAMA_TOP_P",
        float,
        minimum=0.0,
        maximum=1.0,
        minimum_exclusive=True,
    )
    seed = _number_env("ALERTMIND_OLLAMA_SEED", int, minimum=0)
    structured_outputs = _env_flag("ALERTMIND_OLLAMA_STRUCTURED_OUTPUTS")

    payload = {
        "model": model,
        "temperature": temperature,
        "max_tokens": max_tokens,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
    }
    if top_p is not None:
        payload["top_p"] = top_p
    if seed is not None:
        payload["seed"] = seed
    if structured_outputs:
        payload["response_format"] = {
            "type": "json_schema",
            "json_schema": {
                "name": "alertmind_triage",
                "strict": True,
                "schema": ollama_json_schema(),
            },
        }

    request_config = {
        "provider": "ollama",
        "model_requested": model,
        "endpoint": info["url"],
        "token_parameter": info["token_parameter"],
        "token_budget": max_tokens,
        "temperature": temperature,
        "top_p": top_p if top_p is not None else "omitted (model default)",
        "seed": seed if seed is not None else "omitted",
        # The OpenAI-compatible Ollama endpoint does not expose top_k or
        # repeat_penalty as request fields. Preserve and evidence those as
        # model defaults (`ollama show <tag>`) instead of claiming they were sent.
        "top_k": "not sent (model default)",
        "repeat_penalty": "not sent (model default)",
        "reasoning_control": "omitted (model default)",
        "structured_outputs": structured_outputs,
        "response_format": (
            "json_schema_ollama_compatible" if structured_outputs else "none"
        ),
        "provider_schema_omissions": (
            ["attack_technique_id.pattern"] if structured_outputs else []
        ),
        "runtime_attack_id_validation": True,
        "egress_consent": consent,  # False: the server had to confirm before every attempt.
    }
    try:
        response = _post(
            info["url"],
            {"Authorization": f"Bearer {key}", "content-type": "application/json"},
            payload,
            consent=consent,
        )
    except Exception as exc:
        raise ProviderError(str(exc), meta={"request_config": request_config}) from exc

    meta = _completion_meta(response)
    meta["request_config"] = request_config
    try:
        text = _completion_text(response)
    except RuntimeError as exc:
        raise ProviderError(str(exc), meta=meta) from exc
    return text, meta


_PROVIDERS = {
    "mock": _mock,
    "anthropic": _anthropic,
    "openai": _openai,
    "ollama": _ollama,
}


def call_llm_meta(provider: str, system: str, user: str, model: str, *, consent: bool = False):
    """Return (text, metadata). Metadata carries the effective request config and
    the provider's response metadata (actual model, id, fingerprint, token usage
    including reasoning tokens) — needed to interpret and reproduce a run.

    consent: somebody agreed that this text goes to this model at this address."""
    if provider not in _PROVIDERS:
        raise ValueError(f"unknown provider {provider}; choose from {list(_PROVIDERS)}")
    if provider != "mock" and requests is None:
        raise RuntimeError("`requests` is required for non-mock providers (pip install requests)")
    result = _PROVIDERS[provider](system, user, model, consent)
    if isinstance(result, tuple):
        return result
    return result, {}


def call_llm(provider: str, system: str, user: str, model: str, *, consent: bool = False) -> str:
    """Text-only convenience wrapper (UI, tests, preflight)."""
    return call_llm_meta(provider, system, user, model, consent=consent)[0]


def parse_response(raw: str) -> dict:
    """Extract the JSON object from the model response; tolerate ```json fences."""
    text = raw.strip()
    text = re.sub(r"^```(?:json)?", "", text).strip()
    text = re.sub(r"```$", "", text).strip()
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return {"_parse_error": True, "_raw": raw}
    try:
        return json.loads(m.group(0))
    except json.JSONDecodeError:
        return {"_parse_error": True, "_raw": raw}
