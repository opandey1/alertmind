# Wazuh RBAC artifacts

This directory is the secret-free source location for the post-v1 human and
machine read-only Wazuh role templates.

**Recorded scope:** Indexer identity and enforcement passed review in PR #10.
The restricted SSH transport (PR #16), OpenSSH `.3.6` boot-order correction
(PR #20) and service credential/key rollback/revocation drill (PR #21) are
accepted. This is not application integration or human Dashboard acceptance.
See the [project status](../../docs/project-status.md) and
[evidence index](../../evidence/rbac/README.md).

Indexer identities and intended use:

- `socanalyst`: human alert reads. Usable read-only Dashboard access and
  administration, write and active-response denials still need live acceptance;
- `assistant-svc`: machine-only Indexer search/get access to the approved alert
  scope, with no Dashboard tenant and no Wazuh Server API identity. Its initial
  scope is `wazuh-alerts-4.x-*` with DLS on `agent.id` 001/002.

The machine-checked [`scope-contract.json`](scope-contract.json) pins the
approved index namespace, DLS query, canonical principal/role names and the
non-secret enrollment fingerprints current when agent IDs `001` and `002`
were approved. Re-enrollment invalidates that binding until reviewed again.

### Analyst read-only access — current package, 26 December 2026

[`human_readonly_operator.py`](human_readonly_operator.py) installs, checks and
removes two changes: one Wazuh Server rule linked to the built-in `readonly`
role, and one read-only block for `.kibana` in `alertmind_socanalyst_ro`. It
stores nothing on disk and does not change a Dashboard file or service.
[`build_human_readonly_packet.py`](build_human_readonly_packet.py) and
[`stage_human_readonly.py`](stage_human_readonly.py) build and stage the public
packet. Follow the [runbook](../../docs/runbooks/rbac-human-readonly-deployment.md).
The correction through `8cb6af9` passed focused review and merged in PR #117.
It has not replaced the October installation on the original VM. The old
package also added the analyst role to the Dashboard read-only list, hiding
the Wazuh pages in rehearsal. Replacing it requires a separate owner release.

### Human-access baseline and context (October 2026)

The complete owner-executed H3 permission baseline is accepted; do not replay it.
[`observe_dashboard_context.py`](observe_dashboard_context.py),
[`dashboard_context_observation.js`](dashboard_context_observation.js) and their
[`public builder`](build_dashboard_context_packet.py) prepare one read-only
Dashboard-scoped account/all-current-rule observation. The
[6 October result](../../evidence/rbac/dashboard-context-result-2026-10-06.md)
is owner-attested: neither existing administrator rule matched. This is not a
capture of the outgoing run-as body or proof of human Server permissions.
The [observation procedure](../../docs/runbooks/rbac-dashboard-context-observation.md)
is historical, not a request to repeat the check.

### 2026-09-24 offline human-access preview

[`plan_socanalyst_readonly.py`](plan_socanalyst_readonly.py) is a pure,
import-only review aid for the future human Dashboard/Server change. It checks
the sanitized inventory contract and previews that the Dashboard read-only role
list stays unchanged, and refuses a list that contains `alertmind_socanalyst_ro`. It
deliberately produces no Server rule payload or live authorization. Its
blockers remain open regardless of a passing preview; see the
[Server/Dashboard gate](../../docs/runbooks/rbac-server-dashboard-readonly.md).
It is not a VM staging artifact and has no transfer manifest. Historical
staging/drill descriptions below must not be treated as current VM liveness;
the accepted checkpoint status is in `HANDOFF.md`.

Committed Phase 1A artifacts and the Phase 1B correction package:

- `scope-contract.json` — non-executable source of approved names and scope;
- `indexer-role_socanalyst_ro.json` — exact OpenSearch role API payload, live
  since Phase 1B;
- `indexer-role_socanalyst_ro_saved_objects.json` — the same role plus one read
  block for `.kibana`; proposed on 25 December 2026, not applied live;
- `indexer-role_assistant_alerts_ro.json` — exact OpenSearch role API payload;
- `indexer-role-mapping_socanalyst_ro.json` — direct-user mapping;
- `indexer-role-mapping_assistant_alerts_ro.json` — direct-user mapping;
- `indexer-role-mapping_own_index_scoped.patch.json` — normal-path JSON Patch
  that replaces the inherited wildcard with the seven pre-existing users;
- `indexer-role-mapping_own_index_rollback.patch.json` — rollback-only JSON
  Patch that restores the wildcard after both new identities are revoked;
- `SHA256SUMS` — LF-stable transfer hashes for all six executable payloads;
  and
- `negative-test-matrix.md` — executed and reusable zero-state-change proof.

Executed and independently reviewed Phase 1C transport inputs:

- `sshd-alertmind.conf` — host-only, public-key-only server drop-in with a
  source-scoped `notroot` match, local forwarding only, server-side
  `PermitOpen`, no shell sessions and no alternate facilities;
- `ssh-authorized-key-options.txt` — exact prefix for the dedicated public key;
  it contains no key material; and
- `SSH-SHA256SUMS` — LF-stable transfer hashes for those two public inputs.

The original execution and immediate fail-safe rollback sequence is in
`docs/runbooks/rbac-wazuh-ssh-transport.md`. The live transport proof is in
`evidence/rbac/phase1c-ssh-transport-proof.md`.

Executed OpenSSH `.3.6` boot-order recovery inputs:

- `ssh-service-network-online.conf` — adds only `Wants=` and `After=` for
  `network-online.target` to `ssh.service`; and
- `SSH-BOOT-ORDER-SHA256SUMS` — LF-stable transfer hash for that drop-in.

The [controlled-reboot proof](../../evidence/rbac/phase1c-ssh-boot-order-proof.md)
records recovery without changing the original `.3.5` manifest or evidence.

Completed Phase 1C rollback/revocation drill inputs:

- `build_assistant_svc_rotation_payload.py` — interactively requires a
  confirmed password distinct from the current one and emits the replacement
  user payload only to standard output for an anonymous pipe; and
- `ROLLBACK-SHA256SUMS` — LF-stable transfer hash for that helper.

The [drill evidence](../../evidence/rbac/phase1c-rollback-revocation-proof.md)
records revocation, rotation, interrupted attempts and restoration. The
[procedure](../../docs/runbooks/rbac-phase1c-rollback-revocation-drill.md)
is not a request to repeat it. The helper contains no credential; never
redirect or log its live payload.

## Inherited `own_index` correction

Before correction, the live `own_index` role was reserved/static and granted
`cluster_composite_ops` plus `indices_all` on `${user_name}`. Its separate role
mapping was editable (`reserved: false`) and matched every user through
`users: ["*"]`. OpenSearch permissions are additive, so applying the narrower
AlertMind mappings would not have removed that write path.

The applied normal-path patch changed only the mapping's `users` selector. It
now preserves
`own_index` for the seven internal users that existed before this feature—
`admin`, `anomalyadmin`, `kibanaro`, `kibanaserver`, `logstash`, `readall` and
`snapshotrestore`—while excluding `socanalyst` and `assistant-svc`. It also
deliberately stops future internal users from receiving an automatic private
write index. The pre-apply gate must prove that all other selectors are empty,
only basic internal HTTP authentication is enabled and both new user records
carry no backend or direct security roles.

The rollback patch is not part of normal application. Restoring `users: ["*"]`
while either new identity can authenticate recreates the vulnerability. First
remove the AlertMind mappings, revoke or delete both new identities and prove
both credentials fail authentication; only then may a separately reviewed
rollback restore the historical wildcard behavior.

Security-plugin authinfo may still report private-tenant metadata. That does
not mitigate Indexer permissions, and the live Wazuh Dashboard configuration
currently has multitenancy disabled. Later evidence must still prove that
`assistant-svc` cannot use Dashboard.

The human design uses the built-in `readonly` Server role. The owner accepted
its broader system and agent read scope for this lab. Its effective access
and safe denials remain to be verified. `assistant-svc` must not receive any
Wazuh Server API identity or Dashboard tenant.

The Indexer filter applies to human **alert documents**, not to Server API
reads. It excludes agent 000 and permits agents 001/002. Label analyst
dashboard captures **DLS-scoped**; do not compare their alert totals with an
administrator screenshot as though the two should match.

No disposable alert/probe index or sentinel may be created. The completed live
denial proof follows the fail-safe matrix in `negative-test-matrix.md`; the
optional index-level DELETE test remains prohibited in this lab.

Passwords, password hashes, tokens, private keys, authorization headers and
raw alert documents must never be committed. Internal-user passwords are
entered only by the human operator through an approved interactive path; no
password-bearing user payload belongs in this directory.
