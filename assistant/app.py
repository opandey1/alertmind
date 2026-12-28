#!/usr/bin/env python3
"""
app.py — AlertMind assistant, analyst-friendly Streamlit UI.

Run:  streamlit run app.py

Two modes (feedback #9 — experimental integrity):
  Analyst mode   (default) no ground truth, no correctness scores. This is what
                 you use during an ASSISTED triage timing run.
  Evaluator mode reveals ground truth + scoring. Use it only AFTER the assisted
                 run, never during it.

For a chosen alert it shows the RAW alert and the REDACTED + view-applied alert
side by side (redaction is visible), then the assistant's four deliverables with
a persistent DRAFT / no-action / no-secrets banner and the output schema status.
"""
import csv
import json
import os
from uuid import uuid4

import streamlit as st

from redact import redact_alert
from views import apply_view
from prompts import get_system_prompt, build_user_prompt
from llm import TYPED, api_key, base_url, call_llm, display_endpoint, environment_url, origin, parse_response
from schema import validate_output
from scoring import score_alert, aggregate

CORPUS = os.environ.get("ALERTMIND_CORPUS", "../measurement/alert-corpus.json")
TIMING = os.environ.get("ALERTMIND_TIMING", "../measurement/timing-log.csv")

st.set_page_config(page_title="AlertMind — SOC Assistant", page_icon="🛡️", layout="wide")
# Streamlit always writes a primary button's label in white. On the theme's primary
# colour, chosen for the selected tab, that is 4.1:1. This shade gives 5.9:1.
st.html("<style>button[kind='primary'] {background-color: #0369a1; border-color: #0369a1}</style>")


@st.cache_data
def load_corpus(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return data["alerts"] if isinstance(data, dict) else data


def load_ground_truth(path):
    gt = {}
    if path and os.path.exists(path):
        with open(path, newline="", encoding="utf-8-sig") as f:
            for row in csv.DictReader(f):
                gt[row["alert_id"].strip()] = row.get("ground_truth", "").strip()
    return gt


def show_scores(title, rows, labels):
    st.markdown(f"#### {title}")
    counts = aggregate(rows)
    for column, (label, key) in zip(st.columns(5), labels.items()):
        column.metric(label, f"{counts[key]}/{len(rows)}")


def typed_origins(provider):
    """The origin of the Base URL in the last run of this script, and of the one in the field now."""
    before = st.session_state["connection"].get(provider, "")
    now = st.session_state.get(f"base_url_{provider}", before)
    return [origin(url.strip() or environment_url(provider)) for url in (before, now)]


def keep_typed_key(provider, field):
    """Keep a typed API key for the address that was already set when it was typed."""
    before, now = typed_origins(provider)
    key = st.session_state[field].strip()
    # If the address changed in the same step, nobody knows which one the key was meant for.
    if before == now or not key:
        st.session_state["connection"][provider, before] = key


from paste_core import provider_endpoint
from ui_helpers import ask_consent, show_alert_header, show_answer, without_broken_unicode


import paste_tab

# ----- sidebar -----
st.sidebar.title("🛡️ AlertMind")
st.sidebar.caption("Tier-1 SOC triage assistant")
mode = st.sidebar.radio("Mode", ["Analyst", "Evaluator"],
                        help="Analyst hides ground truth (use during assisted timing). "
                             "Evaluator reveals scoring (use only after the run).")
provider = st.sidebar.selectbox("Provider", ["mock", "ollama", "openai", "anthropic"])
default_model = {"mock": "mock", "ollama": "llama3.1:8b", "openai": "gpt-5.5",
                  "anthropic": "claude-sonnet-5"}[provider]
model = st.sidebar.text_input("Model", value=default_model)

# --- connection settings (API key / base URL) ---
# Precedence: what you type here > shell env var > .env file (loaded by llm.py).
# What is typed counts for this browser session only.
typed = st.session_state.setdefault("connection", {})
if provider != "mock":
    with st.sidebar.expander("🔑 Connection", expanded=False):
        key_var = {
            "anthropic": "ANTHROPIC_API_KEY",
            "openai": "OPENAI_API_KEY",
            "ollama": "OLLAMA_API_KEY",
        }[provider]
        # Both fields need a key. Their defaults follow what is typed, and without a key
        # Streamlit would treat them as new fields and drop every second edit.
        key_field = f"api_key_{provider}"
        before, now = typed_origins(provider)
        if before != now and st.session_state.get(key_field):
            st.session_state[key_field] = ""  # The key in this field was for the old address.
        if provider != "anthropic":
            start = environment_url(provider)
            base = st.text_input("Base URL", value=typed.get(provider) or start,
                                 key=f"base_url_{provider}", placeholder=start,
                                 help="Ollama: http://localhost:11434/v1 · "
                                      "NVIDIA: https://integrate.api.nvidia.com/v1 · "
                                      "OpenAI: https://api.openai.com/v1 · "
                                      "A new address needs its own API key.")
            typed[provider] = base.strip() or start
        # A copy, because an edit starts a new run while a slow call of this one still goes on.
        TYPED.set(dict(typed))
        key = api_key(provider, base_url(provider))
        st.text_input(f"{key_var}", value="", type="password", key=key_field,
                      placeholder="already set" if key else "paste key",
                      on_change=keep_typed_key, args=(provider, key_field))
        src = "NOT SET for this address" if not key else "typed here" if typed.get((provider, now)) else "env/.env"
        if provider == "ollama" and not key:
            st.caption("Ollama needs no key.")
        else:
            st.caption(f"Key source: **{src}**")
view = st.sidebar.selectbox("View", ["operational", "evaluation"],
                            help="operational = full alert (metadata consistency). "
                                 "evaluation = ATT&CK metadata stripped (true classification).")
prompt_name = st.sidebar.selectbox("Prompt", ["baseline", "benign_aware"],
                                   help="benign_aware adds disposition discipline to reduce over-confirmation.")
system = get_system_prompt(prompt_name)
st.sidebar.divider()
st.sidebar.info("Every output is a **DRAFT**. The assistant takes **no action** and "
                "receives **no secrets** (redacted first).")

try:
    alerts = load_corpus(CORPUS)
except Exception as e:
    st.error("Could not load the alert corpus.")
    st.code(f"{CORPUS}\n{type(e).__name__}: {e}", language="text", wrap_lines=True)
    st.stop()
by_id = {a["alert_id"]: a for a in alerts}

tabs = ["🔎 Triage one alert", "🧪 Paste & inspect"] + (["📊 Evaluator scoring"] if mode == "Evaluator" else [])
rendered = st.tabs(tabs)

# ================= single-alert triage =================
with rendered[0]:
    ids = [f"{a['alert_id']} · rule {a.get('rule_id')} · {str(a.get('rule_description',''))[:55]}"
           for a in alerts]
    choice = st.selectbox("Alert", ids)
    aid = choice.split(" ")[0]
    alert = by_id[aid]
    viewed = apply_view(redact_alert(alert), view)
    show_alert_header(alert)

    c1, c2 = st.columns(2)
    with c1:
        st.subheader("Raw alert")
        st.json(alert, expanded=False)
    with c2:
        st.subheader(f"Redacted · {view} view (what the model receives)")
        st.json(viewed, expanded=False)

    config = {"provider": provider, "model_requested": model, "view": view, "prompt_name": prompt_name,
              "endpoint": display_endpoint(provider_endpoint(provider))}
    prompt = build_user_prompt(viewed)
    place = st.container()  # Above the button, but filled when the click is known.
    clicked = st.button("🤖 Triage with assistant", type="primary")
    consent, send = ask_consent(place, clicked, "triage", "this alert is", json.dumps([view, prompt]),
                                provider, model)
    if send:
        with st.spinner("Calling the model …"):
            try:
                raw = call_llm(provider, system, prompt, model, consent=consent)
                ok, errors, out = validate_output(parse_response(raw))
            except Exception as e:
                ok, errors, out = None, [f"{type(e).__name__}: {e}"], {}
        st.session_state["triage_result"] = without_broken_unicode({
            "result_id": uuid4().hex, "alert_id": aid, "config": config,
            "schema_valid": ok, "schema_errors": errors, "output": out})

    # The answer lives in session state and is drawn outside the button, so that a
    # rerun (an edited draft, a sidebar change) does not throw it away.
    result = st.session_state.get("triage_result")
    if result and result["alert_id"] != aid:
        result = None
        del st.session_state["triage_result"]
    if result:
        if result["config"] != config:
            st.warning("The sidebar settings changed after this answer was created. "
                       "Run it again to update it.")
        show_answer(result["output"], result["schema_valid"], result["schema_errors"],
                    result["config"], f"triage_draft_{result['result_id']}")
        if result["schema_valid"]:
            with st.expander("Raw assistant JSON"):
                st.json(result["output"])

# ================= paste & inspect =================
with rendered[1]:
    paste_tab.render(provider=provider, model=model, view=view, prompt_name=prompt_name)

# ================= evaluator scoring (hidden in Analyst mode) =================
if mode == "Evaluator":
    with rendered[2]:
        st.error("⚠️ Evaluator mode reveals ground truth. Do NOT use during an assisted-triage timing run.")
        st.caption("Runs the whole corpus and scores each output vs ground truth with separated "
                   "technique / disposition / consistency metrics.")
        place = st.container()
        clicked = st.button("Run batch over corpus")
        consent, send = ask_consent(place, clicked, "batch", f"these {len(alerts)} alerts are",
                                    json.dumps([view, alerts]), provider, model)
        if send:
            ground = load_ground_truth(TIMING)
            rows, prog = [], st.progress(0.0)
            for i, a in enumerate(alerts):
                viewed_a = apply_view(redact_alert(a), view)
                try:
                    out = parse_response(call_llm(provider, system, build_user_prompt(viewed_a), model,
                                                  consent=consent))
                    _, _, out = validate_output(out)
                except Exception as e:
                    out = {"_error": str(e)}
                gt = ground.get(a["alert_id"], "")
                sc = score_alert(gt, out)
                rows.append({"alert_id": a["alert_id"], "ground_truth": gt, **sc})
                prog.progress((i + 1) / len(alerts))
            # As in the report: one total over both kinds of alert would hide each of them.
            benign = [r for r in rows if r["ground_truth"].lower() == "benign"]
            attacks = [r for r in rows if r["ground_truth"] and r not in benign]
            common = {"Disposition": "disposition_correct", "Consistent": "response_consistent",
                      "Overall": "overall_correct"}
            show_scores("Attack alerts", attacks, {"Technique exact": "technique_exact_correct",
                                                   "Technique relaxed": "technique_relaxed_correct",
                                                   **common})
            show_scores("Benign alerts", benign, {"No technique given": "technique_exact_correct",
                                                  **common})
            unknown = len(rows) - len(attacks) - len(benign)
            if unknown:
                st.caption(f"{unknown} alerts have no ground truth and are not counted.")
            st.dataframe(rows, width="stretch")
