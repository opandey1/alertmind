# AlertMind project status

**1 January 2027 · [Overview](../README.md) · [Architecture](../architecture/soc-architecture.md) · [Phase 1 checklist](rbac-phase1-exit-checklist.md)**

The **capstone is complete**. The **live connection between the assistant and Wazuh is not**.
The lab has collected real endpoint telemetry. The Streamlit app reads a frozen corpus or
an alert supplied by the user. It has no Wazuh credentials, login gate or response tools.

This page summarizes the latest recorded checkpoints, not a fresh inspection of the VMs.
It does not authorize a deployment, a test with credentials or a change to the lab.

## What you can use

| Surface | Available now | Boundary |
|---|---|---|
| [Local assistant](../assistant/README.md) | Triage, Paste & inspect, evaluator and batch scoring. Mock needs no provider. | Single-user, localhost only. Analyst and Evaluator are display modes, not security roles. |
| [Alert handling](../assistant/DESIGN_AND_CHANGELOG.md) | Tested redaction, schema checks and destination consent. Paste also checks input limits, instruction markers and reserved delimiters. | Drafts only. Redaction can miss secrets, and a valid answer can still be wrong. A local server’s cloud-off response is trusted, not independently attested. |
| [SOC lab](../architecture/soc-architecture.md) | Windows and Linux collection, 24 custom detections, two dashboard exports and three playbooks. | The submitted lab used Wazuh 4.14.5. The later access-control work is recorded on 4.14.7-1, not a fresh rebuild of the benchmark. |
| [Evaluation](../report.md) | Frozen 20-alert study, retained runs, human timing and operational grounding worksheets. | One analyst. Only the Llama-assisted workflow was timed. The Qwen extension is post-submission. No live alert contributes to these results. |

## Access controls: where the proof stops

**Phase 1 is open.** The first four rows below describe accepted checkpoints.
The last three need separate evidence. The [exit checklist](rbac-phase1-exit-checklist.md)
defines the acceptance criteria; use the [evidence index](../evidence/rbac/README.md)
to distinguish results from blank worksheets.

| Gate | Recorded result | Evidence or next requirement |
|---|---|---|
| P1-00 · Indexer and transport | Accepted. Both roles filter alerts to agents 001 and 002. The inherited private-index write grant was removed. | [Both role mappings and service-account read/write checks](../evidence/rbac/phase1b-indexer-enforcement-proof.md), [restricted SSH and TLS](../evidence/rbac/phase1c-ssh-transport-proof.md), [boot ordering](../evidence/rbac/phase1c-ssh-boot-order-proof.md) and [credential and key drill](../evidence/rbac/phase1c-rollback-revocation-proof.md). This was not application rollback. |
| P1-01 · Dashboard broker | Compact TLS package reviewed for the recorded lab version. | [Selected deployment design](runbooks/rbac-broker-tls-compact-deployment.md). The larger experimental attestation framework is not deployed or approved for use. |
| P1-02 · Rehearsal | Interruption, refusal, rollback and secure restoration exercised on an isolated clone. | [Clone result](../evidence/rbac/compact-broker-clone-proof-2026-10-03.md). It does not prove service behavior on the original VM. |
| P1-03 · Original Dashboard | Scoped acceptance: the owner reported trusted browser login, Server reads, refresh, sign-out and fresh login, and both saved dashboards working as administrator. | [Recorded disposition](rbac-phase1-exit-checklist.md). Synthetic retry plus reauthentication was accepted. Actual issued-token HTTP 401 retry was **not tested**. Administrator access does not prove analyst access. |
| P1-04 · Human configuration | **Open.** The October configuration was installed but rejected in review. The correction through `8cb6af9` was approved and merged in [PR #117](https://github.com/opandey1/alertmind/pull/117), not installed. | [Account observation](../evidence/rbac/dashboard-context-result-2026-10-06.md) and [corrected package](runbooks/rbac-human-readonly-deployment.md). A separately authorized window is required to replace the October setup and verify it. |
| P1-05 · Analyst acceptance | **Open.** The analyst browser checks (M6) have not run. | Prove scoped reads, both dashboards, safe denials and continued administrator access. The three deliberate write probes remain **not tested**; [conditional evidence rules](runbooks/rbac-human-readonly-deployment.md) are not passed results. |
| P1-06 · Recovery and closure | **Open.** | Exercise rollback and secure restoration of the corrected human access, publish outstanding sanitized evidence and obtain independent acceptance of the record. |

The machine identity `assistant-svc` has Indexer search/get permissions, **not** a
Wazuh Server API identity. The human `socanalyst` has a different boundary: the
approved design allows the built-in Server `readonly` role to read broader system
and agent information. The Indexer filter on alert documents does not constrain those
Server reads. The saved-object change is a read grant for `.kibana`, not a write grant.

## What remains after Phase 1

The [implementation plan](rbac-wazuh-read-only-implementation-plan.md) separates
these future changes from controls already tested in the lab:

1. **Phase 2:** Keycloak sign-in and server-side application permissions.
2. **Phase 3:** An authorized, bounded Indexer reader. A tested tunnel does not supply this reader.
3. **Phase 4:** Live list and detail, consent-bound triage and multi-session audit records.
4. **Phase 5:** Integrated acceptance, application recovery and publication.

## Reading the evidence

The [offline CI workflow](../.github/workflows/offline-ci.yml) runs application and
contract tests and checks [frozen evidence](../measurement/verify_frozen_evidence.py).
The current suite contains **1557 tests**. Platform skips vary. A green run is not
live access evidence, verification of a screenshot or a repeat of the human study.

Use the [technical report](../report.md) for methods, the [defense deck](AlertMind_Defense.pdf)
for the submitted presentation and the [week log](../WEEKLOG.md) for the original build.
Dated reviews and worksheets describe their state at capture. Later acceptance is
recorded separately; the submitted `v1.0` release and historical run files remain intact.
