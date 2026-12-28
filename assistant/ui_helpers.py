"""ui_helpers.py — presentation helpers shared by app.py and paste_tab.py.

Importing this module draws nothing (importing app.py would run the whole app).

Model, provider and alert text goes only through st.text and st.code. Streamlit's
other text elements render Markdown, and a Markdown image in a model answer makes
the analyst's browser fetch an address that the model chose.
"""
import json

import streamlit as st

from llm import is_loopback, why_consent
from paste_core import consent_context_hash, display_endpoint, provider_endpoint, requires_egress_consent

# Lowest level, name, colour. The bands are those of the Wazuh 4.14 Dashboard.
SEVERITIES = ((15, "Critical", "red"), (12, "High", "red"),
              (7, "Medium", "orange"), (0, "Low", "gray"))
DISPOSITIONS = {
    "likely_true_positive": ("Likely true positive", "red"),
    "needs_investigation": ("Needs investigation", "orange"),
    "likely_benign": ("Likely benign", "green"),
}


def without_broken_unicode(result):
    """Clean a result before a tab stores it.

    A cut-off emoji escape in an answer or alert is valid JSON, but it becomes a lone
    surrogate. Streamlit cannot send one, so the page would fail on every rerun.
    """
    text = json.dumps(result, ensure_ascii=False, default=str)
    return json.loads(text.encode("utf-8", "replace"))


def severity(level: int):
    return next((name, color) for lowest, name, color in SEVERITIES if level >= lowest)


def _field(column, label, value, color=None):
    """A small label above its value. A coloured badge is only for our own fixed words."""
    with column.container(gap="xxsmall"):
        st.caption(label)
        if color:
            st.badge(value, color=color)
        else:
            st.text(value or "None")


def show_alert_header(alert: dict):
    """Title, severity, host and time, so that the alert's JSON can stay closed."""
    level = int(alert.get("level") or 0)
    name, color = severity(level)
    with st.container(border=True):
        st.text(alert.get("rule_description", ""))
        columns = st.columns(4)
        _field(columns[0], "Severity", f"{name} · level {level}", color)
        _field(columns[1], "Host", alert.get("agent"))
        _field(columns[2], "Alert time (UTC)",
               str(alert.get("t2_alert_utc") or "")[:19].replace("T", " "))
        _field(columns[3], "Rule", alert.get("rule_id"))


def ask_consent(place, clicked: bool, tab: str, subject: str, text: str, provider: str, model: str):
    """Say in `place` where the alerts go, and ask for consent if they can leave this computer.

    Returns whether consent is given, and whether this click may send. A tick counts only for this
    text, model and address. Without a tick, a server on this computer is asked at every click.
    """
    if provider == "mock":
        return False, clicked
    endpoint = provider_endpoint(provider)
    box, refused, bound_to = f"{tab}_consent", f"{tab}_refused", f"{tab}_consent_context"
    context = consent_context_hash(text, provider, model)
    if st.session_state.get(bound_to) != context:
        st.session_state.update({box: False, refused: False, bound_to: context})
    consent = st.session_state.get(box, False)
    if clicked or consent:
        st.session_state[refused] = not consent and requires_egress_consent(provider, endpoint)

    here = is_loopback(endpoint)
    with place:
        if here:
            st.caption("Model server on this computer. Alerts go straight to it, without a proxy or a redirect. "
                       "Unless you consent, they go only if it confirms that its cloud functions are off. "
                       "With your consent, it may pass them on to other providers.")
            allowed = "any provider that this server uses"
        else:
            st.markdown("**External endpoint selected:**")
            allowed = "processing by the selected external provider"
        st.text(f"{provider} · model {model} · {display_endpoint(endpoint)}")
        if st.session_state[refused]:
            st.warning(f"Not sent. {why_consent(endpoint)} If alerts may leave your computer, tick the box "
                       "and try again.")
        if consent or st.session_state[refused] or not here:
            st.checkbox(f"I confirm {subject} synthetic or approved for {allowed}.", key=box)
    return consent, clicked and not st.session_state[refused]


def show_answer(output: dict, schema_valid, errors: list, config: dict, draft_key: str):
    """Show a validated draft, or say why there is none.

    schema_valid is True, False, or None when the call failed before validation.
    config is the snapshot the answer was created with, not the current sidebar.
    """
    status = {True: "passed", False: "failed", None: "not run"}[schema_valid]
    where = "" if config["provider"] == "mock" else f"{config['endpoint']} · "
    source = (f"{config['provider']} / {config['model_requested']} · {where}{config['view']} view · "
              f"{config['prompt_name']} prompt · schema check: {status}")

    if not schema_valid:
        if schema_valid is None:
            st.error("No draft: the model call failed. Check the reason, then run it again.")
        else:
            st.error("No draft: the model's answer failed the schema check. "
                     "Run it again, or triage this alert by hand.")
        st.code("\n".join(errors), language="text", wrap_lines=True)
        _field(st, "Settings used", source)
        if output:
            with st.expander("What the model returned"):
                st.code(output.get("_raw") or json.dumps(output, indent=2, ensure_ascii=False),
                        language="text", wrap_lines=True)
        return

    st.warning("⚠️ **DRAFT** — an analyst must review this. The assistant has no tools and "
               "took no action.")
    label, color = DISPOSITIONS[output["disposition_suggestion"]]
    technique = f"{output['attack_technique_id'] or 'None'} {output.get('attack_technique_name') or ''}"
    with st.container(border=True):
        columns = st.columns(3)
        _field(columns[0], "Suggested disposition", label, color)
        _field(columns[1], "ATT&CK technique", technique.strip())
        _field(columns[2], "Confidence", output["confidence"].capitalize())
        _field(st, "Caveats from the model", output["caveats"])
        _field(st, "Settings used", source)

    st.markdown("#### Summary")
    st.text("\n".join(f"• {line}" for line in output["summary"]))
    st.markdown("#### Suggested investigation queries")
    queries = output["investigation_queries"] or []  # The runtime check accepts null here.
    for query in queries:
        st.code(query, language="text", wrap_lines=True)
    if not queries:
        st.caption("The model returned no queries for this alert.")
    st.text_area("Draft user message (editable)", value=output["draft_user_message"],
                 height=100, key=draft_key)
