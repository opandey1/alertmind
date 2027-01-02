# RBAC and read-only integration evidence

These records cover the post-v1 Wazuh lab. For the latest dispositions see
[project status](../../docs/project-status.md). Individual records retain the
review status at capture. Templates and proposed procedures are not results.

The [PID 1 Current-State clone preflight](pid1-current-clone-preflight-2026-09-28.md)
is an owner-reported image/dpkg candidate only. It is not an authenticated
package reference or permission to run a native observer on either VM.

The [Dashboard broker provenance record](dashboard-broker-code-review-2026-09-09.json)
supports the independently approved [static installed-byte TLS review](../../docs/reviews/dashboard-broker-control-flow-tls-2026-09-09.md)
(PR #29). It is not live broker or handshake proof. The subsequent
[TLS design](../../docs/hardening/broker-tls/hardening.md) is a proposal only;
no remediation or exception has been deployed or approved by that document.

**Current status:** The sanitized Phase 0 owner checklist and enrollment
fingerprints in [`phase0-owner-checklist.md`](phase0-owner-checklist.md) were
independently approved and merged. The pre-mapping check in
[`phase1b-inherited-access-check.md`](phase1b-inherited-access-check.md)
identified an inherited `own_index` write grant. The owner subsequently
applied the reviewed correction and both direct-user mappings, then completed
the declarative, read-scope and fail-safe write-denial checks recorded in
[`phase1b-indexer-enforcement-proof.md`](phase1b-indexer-enforcement-proof.md).
That live proof is independently approved and merged through PR #10. It closes
only the Indexer gate. The sanitized SSH package prerequisite is recorded in
[`phase1c-ssh-prerequisite-check.md`](phase1c-ssh-prerequisite-check.md). The
owner subsequently installed the reviewed restricted SSH configuration and
completed the live transport, paired TLS/read and same-key denial checks now
recorded in
[`phase1c-ssh-transport-proof.md`](phase1c-ssh-transport-proof.md). Commits
`af571b1` and `0767a89` were independently approved and merged through PR #16,
closing the original `.3.5` transport evidence gate. After a later Ubuntu
update installed OpenSSH `.3.6`, the reboot chronology strongly supported a
bind-before-host-only-address race. The owner completed the additive ordering
install, one controlled reboot and the refreshed TLS/read/SSH denial matrix.
The [boot-order evidence](phase1c-ssh-boot-order-proof.md) was accepted in
PR #20. The [rollback/revocation drill](phase1c-rollback-revocation-proof.md)
was then reviewed and accepted in PR #21. It covers the service credential
and client key, not application rollback. Its
[worksheet](phase1c-rollback-revocation-proof-template.md) remains blank by design.

## Dashboard and analyst access

- [Isolated clone result](compact-broker-clone-proof-2026-10-03.md): rehearsal only.
- [Phase 1 checklist](../../docs/rbac-phase1-exit-checklist.md): the scoped
  original Dashboard TLS and administrator continuity disposition (P1-03).
  Actual issued-token HTTP 401 retry remains **not tested**.
- [Account observation](dashboard-context-result-2026-10-06.md): owner-attested
  Dashboard account and comparison with the then-current rules, not a capture
  of the broker payload or proof of effective Server permissions.
- [Human rework verification](human-readonly-rework-verification-2026-12-25.json):
  rehearsal and test results, not live installation, M6 or recovery acceptance.

## What an evidence package may contain

This is a collection policy, not a list of completed checks:

- snapshot identifier/time and service-health summary;
- hashes of committed secret-free templates;
- OIDC allow/deny results with a pseudonymized subject;
- `socanalyst` positive reads and negative administration/action tests;
- non-secret enrollment fingerprints tying DLS agent IDs 001/002 to the
  reviewed enrollment state;
- `assistant-svc` declarative `authinfo`/role readback and search/get success
  in the approved `wazuh-alerts-4.x-*` scope;
- complete inherited-role/mapping readback proving that `own_index` and every
  unexpected effective role are absent before and after project mappings;
- read-only `403` results for both username-named indices, without creating a
  probe index or issuing a write request;
- fail-safe `_create`, `_update` and DELETE denials using one positively read
  existing document and random nonexistent literal IDs, plus hashes/lookups
  proving zero state change;
- proof that no disposable alert/probe index or sentinel was created;
- verified-TLS SSH-tunnel connectivity, host-only listener scope and denial of
  interactive shell or unapproved forwarding for the dedicated key;
- one sanitized live alert reaching a schema-valid DRAFT through the shared
  guarded path; and
- rollback/revocation, restoration and service health before, during and after
  the disabled state.

Dashboard evidence captured as `socanalyst` must be labelled **DLS-scoped**:
the approved `agent.id` 001/002 filter excludes agent 000, so those totals are
not expected to match administrator screenshots.

Do not commit credentials, enrollment keys, client secrets, HMAC keys, SSH or
Indexer private keys,
authorization headers, unrestricted error bodies, unredacted alert `_source`,
raw pasted input or screenshots containing those values. Evidence filenames
must not imply implementation success until the complete acceptance matrix has
passed independent review.
