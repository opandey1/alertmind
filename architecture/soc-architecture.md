# SOC Architecture — AlertMind

**Scope:** submitted Wazuh 4.14.5 lab and recorded post-submission changes on 4.14.7-1.
See [project status](../docs/project-status.md) for the current acceptance boundary.

[Lab topology](diagram.png) · [Topology source](diagram.drawio) · [Trust boundary at submission](architecture-trust-boundary.png) · [Trust-boundary source](architecture-trust-boundary.drawio)

The diagrams are not a live inventory. The trust-boundary figure shows the submission
version. The assistant diagrams predate the cloud check; §9 describes the current rules.

---

## 1. Purpose & scope

This document is the authoritative architecture description of the AlertMind mini-SOC: what telemetry is collected, how it flows from endpoint to alert, how detections are organised, how data is retained, who can access what, and how the LLM tier-1 assistant operates in the measured lab.

It distinguishes three things explicitly:

1. **Implemented SIEM path** — endpoint telemetry through Wazuh to dashboards and retained alerts.
2. **Implemented assistant paths** — batch evaluation and local Streamlit triage of frozen alerts or pasted examples.
3. **Target integration** — read-only retrieval from the Wazuh Indexer using the separately tested service identity.

The assistant is **not connected live to Wazuh**. It consumes the frozen corpus or analyst-pasted JSON or plain text.

### Current vs. target state

| Capability | Recorded lab state | Next step |
|---|---|---|
| Wazuh SIEM (manager, indexer, dashboard) | Verified at the recorded checkpoints, not continuously monitored | Add HA, capacity planning and production hardening |
| Windows telemetry | ✅ Sysmon and System verified; Security EID 4697 configured but verification pending | Complete Security-channel validation |
| Linux auditd ingestion | ✅ Implemented with explicit `audit.log` collection | Tune remaining known noise |
| Custom Wazuh detection pack | ✅ 24 rules (17 Linux + 7 Windows), all verified firing | Validate against larger production-like traffic |
| Sigma source | ✅ 25 YAML rules validated; translation notes retained | Automate more of the Sigma→Wazuh conversion |
| Dashboards and playbooks | ✅ Two dashboards and three IR playbooks | Migrate playbooks from NIST SP 800-61r2 to r3 |
| Cloud telemetry | Static sample demonstrated; no live cloud feed | Optional live third source |
| LLM assistant | ✅ Batch evaluator + Streamlit UI + Paste & inspect | Repeat hosted evaluation and production hardening |
| Live Wazuh→assistant ingestion | ❌ Not implemented | Read-only pull through `assistant-svc` |
| RBAC (`socanalyst`, `assistant-svc`) | Scoped Indexer identities and restricted transport verified | Deploy and verify the corrected human access package; application authorization is separate |
| Alert-retention ISM policy | ✅ Implemented 29 Jul 2026: `wazuh-alert-retention-policy` manages `wazuh-alerts-4.x-*`; 90-day delete configured | Monitor transitions; validate expiry when an index reaches 90 days; define snapshot/legal-hold requirements |
| Dashboard interface restriction | Not enforced; dashboard binds `0.0.0.0:443` | Bind Host-Only or enforce firewall restrictions |

## 2. Design principles

- **High signal over high volume.** Endpoint collection is scoped to the ATT&CK behaviours the detection pack covers; raw high-volume telemetry is not automatically promoted to alerts.
- **Portable detections.** Sigma YAML is the portable source, with deployed Wazuh-native rules and hand-translation notes retained for auditability.
- **Least privilege.** The app has no Wazuh credentials, response tools or message-send path. The tested service role is a prerequisite for a reader, not a control exercised by today’s app.
- **Redaction before model use.** Tested credential classes are removed before prompt construction. Redaction is risk reduction, not a guarantee for unknown or encoded secrets.
- **No inline enforcement.** The assistant produces text-only drafts and never sits in the detection or response enforcement path.
- **Reproducibility.** Configurations, prompts, tests, audit logs and measurement artifacts are retained in the repository.
- **Honest measurement.** Detection latency, inference latency and analyst triage time are separate metrics with different owners.

## 3. Lab environment & network architecture

The lab runs on VirtualBox on a physical Windows 11 host. The physical host is **not a monitored endpoint**; it runs the hypervisor, browser, repository and local assistant UI.

### Network design

The original VirtualBox NAT network (`LabNet`, `10.0.2.0/24`) connects the lab VMs.
The SIEM also has a host-only adapter. The later SSH transport uses it, while
the trusted Dashboard checks used a browser inside the original VM at `https://127.0.0.1`.

The Dashboard listener was recorded on `0.0.0.0:443`, including the NAT interface.
The browser’s use of loopback does not restrict that listener. Interface binding or
a firewall restriction remains a hardening item.

| Role | VM | OS | IP (NAT) | Adapters | Final state |
|---|---|---|---|---|---|
| SIEM host | `wazuh-siem` | Ubuntu | 10.0.2.15 | NAT + Host-Only | ✅ Deployed |
| Windows endpoint | `win-victim` | Windows 11 | 10.0.2.4 | NAT | ✅ Deployed (agent 001) |
| Linux endpoint | `linux-victim` | Ubuntu | 10.0.2.7 | NAT | ✅ Deployed (agent 002) |
| Attacker / validation host | `attacker` | Kali | 10.0.2.x | NAT | ✅ Used for controlled validation |

**Isolation posture.** Outbound internet is enabled for package installation and test-content retrieval. Several validation procedures make real system changes. VMs are snapshotted before attack runs and restored after validation; commands are restricted to the isolated lab.

### Open ports on `wazuh-siem`

| Port | Service | Recorded purpose and exposure |
|---|---|---|
| 22/TCP | SSH (post-submission) | Host-only address; the dedicated key permits a local forward to the VM’s loopback Indexer, not a shell |
| 1514/TCP | `wazuh-remoted` — agent event channel | LabNet |
| 1515/TCP | `wazuh-authd` — agent enrolment | LabNet |
| 55000/TCP | Wazuh Server API | [Recorded on all IPv4 and IPv6 interfaces](../docs/runbooks/rbac-wazuh-read-only-setup.md#6-sanitized-inventory-record). The Dashboard uses verified TLS to `localhost`. The assistant does not use this API. |
| 9200/TCP | `wazuh-indexer` / OpenSearch | Localhost only |
| 443/TCP | Wazuh Dashboard | Recorded on `0.0.0.0`; not host-only |

## 4. Log sources & telemetry

Two endpoint sources are live. A static cloud sample was demonstrated as an optional third-source exercise; there is no live cloud integration.

| Source | Host | Channel / path | Format | Primary ATT&CK relevance | Final state |
|---|---|---|---|---|---|
| Sysmon | `win-victim` | `Microsoft-Windows-Sysmon/Operational` | eventchannel | Execution, persistence, credential access, C2 | ✅ Verified |
| Windows System | `win-victim` | `System` | eventchannel | Service installation (EID 7045) | ✅ Verified |
| Windows Security | `win-victim` | `Security` | eventchannel | EID 4697, logon and account events | 🟡 Configured; verification pending |
| auditd | `linux-victim` | `/var/log/audit/audit.log` | audit | Credential access, persistence, privilege escalation, defense evasion | ✅ Verified |
| Cloud trail sample | manager | sample file → custom decoder | JSON | Cloud identity / API activity | 🟡 Static sample only |

### Endpoint configuration notes

- **Sysmon** uses the SwiftOnSecurity configuration with an added `ProcessAccess` (EID 10) include for `lsass.exe`, enabling the T1003.001 detection.
- **auditd** uses `detections/auditd/alertmind.rules`, with ATT&CK-oriented keys for the paths and actions monitored by the Wazuh child rules.
- **Required Linux onboarding fix:** the Wazuh agent does not read `/var/log/audit/audit.log` by default. An explicit `audit` `localfile` block is required; otherwise only the lower-fidelity journald copy is collected.
- High-volume `execve` telemetry is collected as substrate for targeted rules, not alerted on indiscriminately.

## 5. Implemented SIEM ingestion path

```text
Windows / Linux endpoint
        │ Wazuh agent — TLS :1514
        ▼
wazuh-remoted
        ▼
wazuh-analysisd
  decode → base rules → AlertMind custom rules
        ▼
/var/ossec/logs/alerts/alerts.json
        ▼
Filebeat → Wazuh Indexer / OpenSearch
        ▼
Wazuh Dashboard → analyst
```

1. **Collection.** Endpoint agents read the configured Windows event channels or Linux `audit.log` and ship events over TLS.
2. **Decode and match.** Wazuh decoders normalise the events. Custom rules narrow the relevant base events and attach severity and ATT&CK metadata.
3. **Persist and index.** Matching alerts are written to `alerts.json`, collected by Filebeat and indexed into `wazuh-alerts-4.x-*`.
4. **Present.** Analysts use the Daily SOC Briefing and ATT&CK Heatmap dashboards for triage and coverage review.

The LLM assistant is not part of this path and cannot affect whether an alert is generated. Consequently, it cannot change MTTD.

## 6. Detection architecture

### Authoring and deployment

- **Portable source:** `detections/sigma/` — 25 validated Sigma YAML rules.
- **Deployed custom rules:** `siem/wazuh/local_rules.xml` — 24 custom Wazuh rules.
- **Translation record:** `detections/sigma/notes.md` documents manual translations, broad or tentative mappings and the one child-rule exception.
- **Linux sensor rules:** `detections/auditd/alertmind.rules`.

### Rule organisation

- **Linux — 17 rules, IDs 100100–100116.** Most chain from base auditd rule 80700 and match an ATT&CK-oriented audit key. Rule 100116 is a child of 100113 because overlapping auditd path watches cannot reliably retain two keys for `/root/.ssh/`.
- **Windows — 7 rules, IDs 100200–100206.** These cover Office-parent execution, encoded PowerShell, LOLBin execution, LSASS access, PsExec-style service execution, Run-key persistence and long-label DNS activity.
- The Wazuh built-in service-creation rule for Windows EID 7045 is retained as platform coverage and is not counted among the 24 custom rules.

All 24 custom rules were verified firing end-to-end. The attack runbook distinguishes direct technique behaviour from path-write, heuristic and parent-name simulations; rule firing does not automatically prove full real-world technique execution.

### Severity and tuning

Informational telemetry remains at low Wazuh levels; meaningful persistence and privilege-escalation events are raised to the operational queue; high-confidence credential-access or defense-evasion patterns receive the highest custom levels.

Known and documented tuning findings include:

- Rule 100100 also catches benign `cron` PAM reads of `/etc/shadow`; an `auid>=1000` tune remains planned.
- Rule 100203 required three rounds to separate dump-grade LSASS access from benign query-only and security-tool reads.
- Rule 100205 excludes a `RunNotification` prefix-match false positive.
- Rule 100204 detects the default Sysinternals `PSEXESVC.exe` name; randomly named impacket variants require behavioural coverage.
- Rule 100206 is a long-label heuristic, not evidence of actual DNS tunnelling or exfiltration.

**Dashboard limitation.** The [Daily SOC Briefing export](../siem/dashboards/AlertMind%20%E2%80%94%20Daily%20SOC%20Briefing.ndjson)
ends its severity chart at **12 to below 13**. Level-13 rules `100107` and `100110`
are absent from that chart, not from the alert and rule tables. Use the tables to
check those detections; the chart alone understates high-severity activity.

## 7. Data retention

| Data class | Location | Final lab setting | Production intent |
|---|---|---|---|
| Wazuh alerts | `wazuh-alerts-4.x-*` | ISM policy `wazuh-alert-retention-policy`; delete transition configured after 90 days | Monitor transition history; validate expiry; add snapshot/legal-hold controls if required |
| Full-event archives | `wazuh-archives-*` / `archives.json` | Off by default; enabled around selected validation windows | Retain 7–14 days |
| Raw audit logs | `/var/log/audit/audit.log` | auditd defaults | Size-based rotation and offload |
| Batch assistant audit logs | `assistant/outputs/runs/<run_id>/audit-log*.jsonl` | Retained as measurement evidence; runs never overwrite | Retain per audit policy |
| Paste & inspect audit | `assistant/outputs/adhoc/adhoc-audit.jsonl` | Saved only on explicit request; idempotent | Retain per audit policy |

The alert policy was implemented on **29 Jul 2026**. At evidence capture, the Wazuh Indexer showed **21 policy-managed daily alert indices** in `retention_state`; the action was `Transition`, the job status was `Running`, and the UI reported that transition conditions were being evaluated. Daily indices dated 30 and 31 Jul were also attached, showing that post-update daily indices were covered by the policy. This validates policy presence, attachment and scheduling. It does **not** demonstrate actual deletion after 90 days, because the lab had not existed long enough for any managed index to reach the threshold. Evidence: `EVID-WAZUH-RET-001` and `EVID-WAZUH-RET-002` in `evidence/week3/`.

Full-event archives stay off by default because `execve` collection is volume-heavy on the constrained single-node SIEM. Their proposed 7–14-day window remains production intent, not an implemented archive policy.

Paste & inspect does not persist raw pasted input. Its optional audit record contains a correlation hash and sanitised metadata; tested secret values and unsalted secret hashes are excluded.

## 8. RBAC & access control

### Recorded access, not a single shared login

At submission the administrator ran the lab. The post-submission work separates
Indexer access, Dashboard-to-Server access and the planned AlertMind login.

| Identity | Scope and evidence | Limitation |
|---|---|---|
| Administrator | Setup and continuity checks, including both saved dashboards | Indexer and Server API credentials are distinct. An administrator read is not an analyst test. |
| `socanalyst` | Indexer alert reads for agents 001 and 002. The human design also uses the built-in Server `readonly` role. | Server system and agent reads are broader than the alert filter. Corrected saved-object access, denials and recovery still require live acceptance. |
| `assistant-svc` | Indexer search/get on `wazuh-alerts-4.x-*`, agents 001 and 002 only. No Server API identity or configured Dashboard tenant. | Tested separately from the application. No alert has traversed a live application reader. |

The [Indexer checks](../evidence/rbac/phase1b-indexer-enforcement-proof.md) include
removal of inherited `own_index` write access. The registered agent IDs exclude
the manager (000). Analyst alert totals are not comparable with administrator totals.

The Dashboard broker passed scoped TLS and administrator continuity checks.
The October human configuration was rejected in review. The
[corrected package](../docs/runbooks/rbac-human-readonly-deployment.md) changes
a Server rule and the analyst's Indexer access to `.kibana`. It is approved, not
deployed. See [P1-04 through P1-06](../docs/rbac-phase1-exit-checklist.md) for
the missing analyst, rollback and restoration evidence.

## 9. LLM tier-1 assistant architecture

### 9.1 Implemented batch path

```text
measurement/alert-corpus.json
        ▼
redact tested secret classes
        ▼
apply operational or strict label-reduced view
        ▼
build untrusted-data prompt
        ▼
mock / confirmed local server / explicitly consented destination
        ▼
parse → schema validate → audit → score
```

The frozen 20-alert corpus is the measured input. Batch outputs are generated before the timed analyst pass, so model inference latency is measured separately from analyst triage time.

### 9.2 Implemented Paste & inspect path

```text
analyst-pasted JSON or plain text
        ▼
parse → size/depth/node limits
        ▼
redact with trace → apply view
        ▼
scan instruction-shaped keys and values
        ▼
reserved-delimiter boundary gate
        ▼
mock / confirmed local server / explicitly consented destination
        ▼
model request (transient errors may trigger retries) → schema validation
        ▼
DRAFT result + optional sanitised audit save
```

Paste & inspect shares the batch path's redaction implementation and model boundary but is not the same pipeline. It adds input limits, a trace, injection visibility, delimiter blocking and explicit one-shot audit persistence. It is operational functionality and is excluded from the frozen benchmark.

### 9.3 Shared guardrails

- **Redaction first:** tested credential classes are removed before model-bound text is built; 0/7 planted secrets survived the regression proof.
- **No tools or action path:** providers return text only.
- **Prompt boundary:** alert content is placed inside an `ALERT_DATA` untrusted-data block.
- **Paste only:** instruction markers are warnings, not a general injection filter. The separate delimiter gate blocks literal reserved delimiters. Batch uses the prevalidated corpus, not these Paste checks.
- **Egress consent:** mock needs no network. Without consent, a real provider must be on loopback and answer an alert-free, keyless status check with literal `cloud.disabled=true` before each send attempt. This trusts the chosen server; the response cannot identify a gateway or tunnel.
- **Output validation:** required fields, types, dispositions, confidence values, ATT&CK syntax and summary length are checked.
- **Auditability:** batch calls write 25-field, non-overwriting records; ad hoc audit saving is explicit and sanitised.
- **Human decision:** all model output remains a DRAFT for analyst review.

### 9.4 Planned Wazuh integration

```text
Wazuh Indexer API :9200  (wazuh-alerts-4.x-*)
        │ target: alert-scoped read-only search/get
        │ identity: assistant-svc  (DLS: agent.id 001, 002)
        ▼
the same redaction and model boundary
```

This connection is a target state only. No report result, live demonstration or no-action claim depends on it being implemented.

**Correction to the submitted baseline.** The `v1.0` report and diagrams named the Wazuh Server API on `:55000` as this planned path. That was wrong in one respect: Wazuh stores alerts in `wazuh-alerts-*` on the Indexer, so alert retrieval belongs to the Indexer API on `:9200`. Port `:55000` is a management plane used for administration and validation, and the assistant is deliberately given no Server API identity at all. The submitted `v1.0` artifacts are preserved unedited; this section records the corrected target.

**Transport versus application.** The host-only [SSH forward](../evidence/rbac/phase1c-ssh-transport-proof.md)
(PR #16) connected Windows loopback `:19200` to VM loopback `:9200`. The
[rollback/revocation drill](../evidence/rbac/phase1c-rollback-revocation-proof.md)
(PR #21) covered the service credential and client key. Neither is an OIDC
login, a constrained reader or an in-app live alert workflow.

## 10. Security & operational considerations

- **Snapshots and cleanup:** clean snapshots are taken before controlled validation; the attack runbook includes teardown procedures and distinguishes thin simulations from direct behaviour.
- **Secrets:** generated credentials and certificates are not committed. Redaction covers tested patterns but cannot guarantee removal of unknown, encoded or unlabelled secrets.
- **Management access:** using `localhost` does not restrict the Server API listener. Restricting access to TCP 55000 by interface or firewall remains open, as it does for the Dashboard on TCP 443.
- **Model requests:** the [assistant client](../assistant/llm.py) follows no redirects. It bypasses proxies for `localhost` and loopback IP addresses. Hosted endpoints retain normal proxy settings.
- **Prompt injection:** detection and containment reduce risk but do not prove semantic resistance. No-tools architecture and analyst review limit machine-level impact.
- **Indexer deletion risk:** [recorded settings](../evidence/rbac/phase0-owner-checklist.md) show `action.destructive_requires_name=false`. An administrator with delete privileges can target indices by wildcard. The [test matrix](../siem/rbac/negative-test-matrix.md) prohibits the optional index-delete probe. No setting was changed.
- **Resource management:** VMs are staggered on the constrained host; the SIEM plus one endpoint is the normal operating set.
- **Recovery:** the Wazuh recovery procedure is documented in `docs/runbooks/wazuh-recovery.md`.

## 11. Assumptions & limitations

- Single-node Wazuh with no clustering or HA.
- Two live endpoint sources; cloud telemetry is a static sample, not production ingestion.
- Synthetic controlled simulations and historical lab false positives, not production base rates.
- Some triggers validate a monitored path or heuristic rather than complete technique execution.
- Known `/etc/shadow` false-positive tuning remains planned.
- Human Dashboard acceptance, application authorization and live ingestion are outstanding.
- Paste & inspect is localhost-oriented and single-user; it is not a multi-tenant SOC service.
- Redaction, injection scanning and schema validation reduce risk but do not prove semantic correctness or universal secret removal.
- Measurement uses one analyst, a small frozen corpus and one stochastic hosted run per view; full threats to validity are reported in `report.md`.

