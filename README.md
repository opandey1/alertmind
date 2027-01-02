# AlertMind — AI-Assisted Mini SOC

[![Offline CI](https://github.com/opandey1/alertmind/actions/workflows/offline-ci.yml/badge.svg?branch=main)](https://github.com/opandey1/alertmind/actions/workflows/offline-ci.yml)

AlertMind pairs a Wazuh lab for Windows and Linux with a Python/Streamlit assistant
for first-line alert triage. I built it to test a question: **when does checking an AI
draft take longer than investigating the alert yourself?**

In a [20-alert study](#what-the-study-found), one analyst worked faster on all 14 attacks
and slower on all six false positives with Llama-generated drafts. The analyst caught
all six mistakes, at a median cost of **1.68 extra minutes per false positive**.

**Try it locally:** the app uses saved alerts or text you supply. It does not fetch live
Wazuh alerts, execute queries or take response actions. The capstone is complete;
[read-only integration is still in progress](docs/project-status.md).

[Quickstart](#quickstart) · [Architecture](architecture/soc-architecture.md) · [Detection engineering](detections/sigma/notes.md) · [Results](#what-the-study-found) · [Project status](docs/project-status.md) · [Technical report](report.md)

![Mock walkthrough of alert A18. The operational draft copies T1059.001. Changing views marks it outdated. Running again without the rule label returns no technique.](docs/media/a18-walkthrough.gif)

*[Follow one alert](#follow-one-alert) in this 12-second walkthrough of the app.
The offline mock illustrates label copying on a saved lab alert. It is not a benchmark.*

## Quickstart

Use Git and Python 3.12. The first install needs access to the Python packages.
The mock needs no Wazuh VM, API key, model download or provider account.

```sh
git clone https://github.com/opandey1/alertmind.git
cd alertmind/assistant
```

Already cloned? Start in the repository root and run `cd assistant`. Choose one shell:

**Windows PowerShell**

If the Windows launcher (`py`) isn't installed, check `python --version`.
If it reports Python 3.12, use `python -m venv .venv` for the first line.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py
```

**Linux or macOS**

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m streamlit run app.py
```

Open the local URL printed by Streamlit (normally [localhost:8501](http://localhost:8501)).
Run from `assistant/` so Streamlit loads the [localhost-only defaults](assistant/.streamlit/config.toml).
There is no application login. Keep the app on your own computer. Stop it with **Ctrl+C**.

## Follow one alert

A Windows process started PowerShell with an encoded command. Is a correct technique
ID in the answer evidence that the assistant understood the event?

1. In **Triage one alert**, leave **Provider** on `mock`, **View** on `operational`
   and **Prompt** on `baseline`. Select **A18**, rule `100201` on `win-victim`.
2. Expand the raw and redacted records. The rule already supplies `T1059.001`.
   Click **Triage with assistant**. The draft says **Needs investigation**,
   **T1059.001 (from alert)** and **Low** confidence.
3. Change **View** to `evaluation`. The app warns that the displayed draft used
   earlier settings. Look at the new redacted input, then click **Triage with assistant**
   again. The technique now reads **None (from alert)**.
4. Choose another alert. The previous answer clears. No disposition was sent to Wazuh.

The [mock](assistant/llm.py#L414) copies the supplied ID and always suggests investigation.
The exercise separates reading a rule label from inferring a technique. An encoded command
alone does not establish malicious intent.

**Trace A18 back to the lab:** [Sigma detection](detections/sigma/windows/win_execution_powershell_encoded.yml)
→ [Wazuh rule](siem/wazuh/local_rules.xml#L214) → [captured alert](evidence/week2/win_100201-powershell-T1059-001.png)
→ [frozen record](measurement/alert-corpus.json#L645). The [tuning notes](detections/sigma/notes.md)
explain why the Wazuh rule requires a longer argument than the portable Sigma rule.
The last step is a saved example, not a live data feed.

## What the study found

### The median hid the extra work

One analyst triaged the [same 20 alerts](measurement/alert-corpus.json) first without
assistance and later with pre-generated `llama3.1:8b` drafts. The clock ran from opening
the alert to reaching a disposition. It excludes model inference.

The [scoring rule](assistant/scoring.py) counts an attack disposition as correct
if the model says **likely true positive** or **needs investigation**. For a benign
alert, only **likely benign** counts. These scores measure triage decisions, not
whether the model identified the exact ATT&CK technique.

| Alerts | Without a draft | With a draft | Paired observation |
|---|---:|---:|---|
| 14 attacks, assistant correct | 11.43 min | 8.00 min | All 14 faster |
| 6 benign false positives, assistant wrong | 5.58 min | 7.70 min | All 6 slower |
| All 20 | 10.50 min | 8.00 min | Median fell 24% |

The two time columns are group medians. The **+1.68 minutes** on a false positive is
the median of the six *individual differences*, not the difference between the two
group medians. Analyst accuracy was **20/20 in both passes**. The analyst also
designed the attacks and knew the ground truth, so that accuracy may not carry
over to unfamiliar incidents.

The analyst saw the same alerts twice, with assistance only on the second pass.
Even after a washout period, familiarity may have contributed
to the speed-up. Alert class and assistant correctness also coincided, so the study
cannot isolate their effects. Only the Llama workflow was timed.
See the [protocol](measurement/assisted-timing-protocol.md) and
[paired observations](measurement/timing-log.csv).

### What changed when the labels came out

Operational prompts retain the rule's ATT&CK label. The strict evaluation view removes
known label-bearing fields. The three strict runs used the same 20 serialized prompts.

| Recorded result | `llama3.1:8b` | `qwen3:8b` | `gpt-5.5-2026-04-23` |
|---|---:|---:|---:|
| Exact attack technique, operational | 14/14 | 14/14 | 11/14 |
| Exact attack technique, strict | 1/14 | 2/14 | 8/14 |
| Correct dispositions, strict | 14/20 | 14/20 | 16/20 |
| Benign alerts correctly cleared, strict | 0/6 | 1/6 | 3/6 |
| Fully supported summaries, operational review | 12/20 | 12/20 | 20/20 |
| Entire query set runnable as written, operational review | 0/20 | 0/20 | 15/20 |

The last two rows come from [manual grounding worksheets](measurement/grounding/README.md),
not strict-view scoring. Llama's worksheet uses an **earlier** operational sample.
For example, a query using a rule decoder's field name instead of the indexed Wazuh
field failed the runnable-as-written test. All three matched pairs produced valid JSON
on 40/40 calls; that check could not catch such mistakes.

In the strict view, GPT-5.5 scored 13/14 on attack dispositions without calling
any attack **likely true positive**. It recommended investigation for 13 and
called [A18](#follow-one-alert) **likely benign** in both views. A18's decoded
PowerShell payload calls itself a test, but the [study](report.md#11-limitations--threats-to-validity)
retains the attack label. Qwen also missed an attack in the strict view: it
called A10 (Word launching a command shell) **likely benign**.

**Decision:** don't delegate alert closure to the assistant. Models missed attacks,
and Llama failed to clear any benign alert. These single lab runs used different
models, settings and hosting. They don't establish a ranking or production accuracy.
Qwen was a post-submission comparison, not a deployment approval.
[Verify the evidence](#verify-the-evidence) using the saved runs.

## How the assistant handles data

- **Inputs:** use the frozen corpus or **Paste & inspect** with synthetic JSON or text.
  Paste adds size limits, a redaction trace and warnings for instruction-like text.
  Reserved boundary markers block the call. Other untrusted text can still influence a model.
- **Before sending:** the app redacts tested credential patterns. Unlabelled or encoded
  secrets can survive. Do not paste real secrets or customer data.
- **Destination:** the mock makes no model request. A local model server must confirm
  its cloud functions are off to receive an alert without consent. The app trusts that
  response, not a model name. Otherwise it asks for consent, including for hosted
  endpoints. Requests do not follow redirects.
- **Afterward:** outputs are drafts for human review. Batch runs retain the redacted prompts,
  responses, hashes, settings and scoring records. Paste does not save the raw input and has a
  separate optional sanitized audit record. A valid schema does not verify advice.

See the [assistant guide](assistant/README.md#4-run-it) for Ollama, hosted providers,
batch consent and scoring. **Analyst** and **Evaluator** are display modes, not
access controls. [Paste](evidence/ui/assistant-ui-paste-2026-12-25.png) and
[Evaluator](evidence/ui/assistant-ui-evaluator-2026-12-25.png) screenshots are dated
examples from before the latest consent changes.

## Inside the lab

The submitted lab used Wazuh **4.14.5** in VirtualBox. Windows 11 with Sysmon and
Ubuntu with auditd sent events through Wazuh agents. Detection and forwarding took a
median **2.32 seconds** from event to alert in the lab. This measures neither model
latency nor analyst time.

The [rebuild guide](docs/rebuild-guide.md) includes manual setup instructions.
The [VM exports](docs/artifacts.md) were for private assessment and are not
included in this repository.

| Area | What was verified | Inspect |
|---|---|---|
| Detection | 25 Sigma detections. All 24 custom Wazuh rules fired in controlled simulations: 17 Linux and 7 Windows. Built-in rule `61138` covers Windows service creation. | [Crosswalk and caveats](detections/sigma/notes.md) · [Lab simulations](attack/runbook.md) · [Evidence](evidence/week2/) |
| Dashboards | Daily SOC Briefing and ATT&CK Heatmap. The briefing severity chart stops below level 13, so rules `100107` and `100110` appear in the alert and rule tables but not that chart. | [Exports](siem/dashboards/) · [Briefing](evidence/week3/dashboards_alertmind-daily%20SOC%20briefing_1.png) |
| Retention | A 90-day deletion policy attached to 21 alert indices. No age-triggered deletion was observed in that check. | [Policy](evidence/week3/wazuh-alert-retention-policy-90d.png) · [Managed indices](evidence/week3/wazuh-alert-retention-managed-indices.png) |
| Response | Three analyst playbooks using the four-phase NIST SP 800-61r2 lifecycle specified by the brief. No automated enforcement. | [Phishing](playbooks/phishing.md) · [Malware](playbooks/malware.md) · [Account compromise](playbooks/account-compromise.md) |

### Access after the capstone

**Implemented and independently reviewed — restricted transport** over SSH with TLS
to the Wazuh Indexer ([PR #16](https://github.com/opandey1/alertmind/pull/16)).
The [rollback/revocation drill](evidence/rbac/phase1c-rollback-revocation-proof.md)
covered the service credential and SSH key.

The [analyst role](siem/rbac/indexer-role_socanalyst_ro.json) and
[service role](siem/rbac/indexer-role_assistant_alerts_ro.json) both restrict
alert reads to agents `001` and `002`. The [published Indexer tests](evidence/rbac/phase1b-indexer-enforcement-proof.md)
show both role mappings and demonstrate allowed reads and denied writes for
`assistant-svc`. They do not establish `socanalyst` Dashboard access.

These lab controls do not connect the app. On the later **4.14.7-1** lab, the corrected
human read-only package is approved but not installed. Analyst acceptance and recovery
are still open. The planned reader targets the Indexer (`:9200`), not the Server
management API (`:55000`). Application sign-in, that reader and live triage are future work.

[Current project status](docs/project-status.md) · [Architecture and trust boundaries](architecture/soc-architecture.md) · [Phase 1 checklist](docs/rbac-phase1-exit-checklist.md)

## Verify the evidence

From `assistant/`, use the environment created above. These checks do not invoke a
model or require the lab.

```powershell
.\.venv\Scripts\python.exe ..\measurement\verify_frozen_evidence.py
.\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py"
```

On Linux or macOS, use `.venv/bin/python` and `../measurement/verify_frozen_evidence.py`.

[Offline CI](.github/workflows/offline-ci.yml) runs the 1557-test regression suite
and re-derives the protected results from committed records. Platform skips vary.
It does not repeat the analyst study or prove live permissions.

<details>
<summary>Which runs count? Corpus identity, scoring and provenance</summary>

Frozen corpus SHA-256: `4E842637F3CBCBB6E0704320824B64BDEB63C7D7EE7E22DB0278E4D96C58B929`.

| Model | Operational run | Strict run |
|---|---|---|
| Llama | [15 July](assistant/outputs/runs/20260715_060542_ollama_oper_baseline/) | [18 July](assistant/outputs/runs/20260718_180713_ollama_eval_baseline/) |
| GPT-5.5 | [17 July](assistant/outputs/runs/20260717_073045_openai_oper_baseline/) | [18 July](assistant/outputs/runs/20260718_183704_openai_eval_baseline/) |
| Qwen | [30 August](assistant/outputs/runs/20260830_054251_ollama_oper_baseline/) | [30 August](assistant/outputs/runs/20260830_070142_ollama_eval_baseline/) |

The [earlier Llama sample](assistant/outputs/runs/20260713T115729Z_ollama_operational/)
keeps its original scoring CSV. Its validator rejected slash-joined IDs on A13 and A19.
Re-scoring that unchanged log gives 13/14 exact, not the matched run's 14/14.
The [superseded GPT evaluation](assistant/outputs/runs/20260717_074112_openai_eval_baseline/)
still exposed labels. It and the Qwen pilots and pre-commit candidates remain historical
records. See the [Qwen manifests](measurement/run-manifests/) for the accepted pair.

</details>

[Analysis notebook](measurement/analysis.ipynb) · [Technical report](report.md) · [Defense slides](docs/AlertMind_Defense.pdf) · [Original build log](WEEKLOG.md)

---

Ojas Pandey · Solo capstone, PG Certificate in AI/GenAI Powered Cybersecurity,
IIT Roorkee × Futurense, Cohort 1 · EC-Council SOC Essentials · `CAP-SCE-3W`.
The summarization starting point came from my [AI-SOC-Assistant](https://github.com/opandey1/AI-SOC-Assistant).
The lab used controlled simulations and historical lab false positives, not customer
data. The hosted comparison used redacted synthetic inputs. The playbooks retain
[SP 800-61r2](https://csrc.nist.gov/pubs/sp/800/61/r2/final) for the original assessment;
migration to [r3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) remains open.
