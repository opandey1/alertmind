# Focused review submission — human readonly transaction

**Superseded on 25 December 2026** by the
[rework](human-readonly-rework-2026-12-25.md). The 24 December review rejected
this package: its Dashboard label hides the Wazuh pages and Discover from the
analyst. The text below is kept as the October record.

Status: **awaiting-review**. Codex author implementation, not independent approval,
live release or Phase1 closure. Base main3496790; branch `feat/rbac-human-readonly-package`.

**24 November follow-up:** Claude's focused pre-M6 review found that the
original helper used a filtered rules list as a denial probe and expected a
numeric Server error hidden by the Dashboard adapter. The corrected M6
contract below requires separate focused re-review and a fresh owner release.
The historical source pins and recorded October results remain tied to
`9a1c241` and the existing VM stage.

## Review scope

- [Operator](../../siem/rbac/human_readonly_operator.py): fixed Server route writer,
  full graph-delta checks, exact YAML role-list edit, private recovery journal,
  persistent inhibition and explicit secure restart/rollback/restoration.
- [Browser acceptance](../../siem/rbac/human_readonly_acceptance.js): actual scoped
  account + actual issued human policy, bounded Server read, safe duplicate-create
  and security-admin read denial; no invented run-as or exposed sessions.
- [Builder](../../siem/rbac/build_human_readonly_packet.py),
  [staging aid](../../siem/rbac/stage_human_readonly.py),
  [runbook](../runbooks/rbac-human-readonly-deployment.md),
  [tests](../../assistant/tests/test_human_readonly_package.py) and retained result.
- Reused unchanged Server reader SHA25696e64194... and compact TLS operator
  SHA2562200ccbe... are pinned as complete LF bytes. Reuse is not release of the
  earlier experimental guard/lifecycle framework. No application/Indexer change.

## Matching/context argument to approve explicitly

The [6 October result](../../evidence/rbac/dashboard-context-result-2026-10-06.md)
observes top-level string `user_name=socanalyst` through actual Dashboard-scoped
account reads. Owner confirms normal logout/no extra changes. Both current
versioned administrator FIND predicates failed; neither existing rule is changed.
The new `MATCH` examines the named field at the current object level, unlike
recursive FIND. v4.14.7 literal matching also accepts strings inside a list: the
accepted account-shape/factory boundary requires this field to be a string and
the browser acceptance rechecks it. Do not claim a general scalar-only predicate
validator for arbitrary future contexts or OIDC identities.
([v4.14.7 matcher](https://github.com/wazuh/wazuh/blob/v4.14.7/framework/wazuh/rbac/auth_context.py))

This remains owner-attested account/factory equivalence, not exact run-as wire
capture, loaded-code proof, atomic observation or cryptographic provenance. The
initial whole sanitized Server-summary digest is pinned to the observed result.
Readonly is resolved by name, its 13 policy definitions verified, existing two
admin predicates and brokerID2 checked. New IDs are returned/current, not guessed.
Policy after installation is tested through Dashboard's actual current user.

## Mutation/HTTP and duplicate-probe argument

The only writer routes are POST `/security/rules`, POST/DELETE one numeric
`/security/roles/{readonly_id}/rules?rule_ids={owned_id}`, and DELETE
`/security/rules?rule_ids={owned_id}`. No PUT, users/policies mutation, empty/all
selectors or reserved rule deletion. The creation body contains only the fixed
name and predicate. Success must be HTTP200 with one affected item, no failures;
actual graph readback is authoritative, not a returned ID blindly trusted.
TLS peer/name verification precedes bearer transmission; no redirect/proxy/DNS
fallback. The existing reader's response framing/limits and failure-body policy
remain unchanged. ([v4.14.7 API specification](https://github.com/wazuh/wazuh/blob/v4.14.7/api/api/spec/spec.yaml))

The safe write probe uses the **existing owned rule's unique name**, not a new
throwaway resource or an actual agent. `RulesManager.add_rule` commits through a
unique-name constraint; IntegrityError rolls the transaction back and returns
ALREADY_EXIST. Framework add_rule reports error4005 in an HTTP 200 response.
It and other unexpected responses stop the helper. No concurrent writers and
a fresh pre-probe operator check are mandatory. The post-probe graph/UI check
must remain identical.
([versioned ORM](https://github.com/wazuh/wazuh/blob/v4.14.7/framework/wazuh/rbac/orm.py),
[security functions](https://github.com/wazuh/wazuh/blob/v4.14.7/framework/wazuh/security.py))

`/api/request` calls the scoped current-user client. The corrected read probe is
`GET /security/config` (`security:read_config` on the resourceless resource).
The implicit list `GET /security/rules?limit=1` can return a filtered HTTP 200.
Only after the read is denied may the helper send the unchanged duplicate POST.
`devTools` carries upstream HTTP status and detail through the controller.
On error the packaged OpenSearch Dashboards response adapter converts the body
to the Boom envelope. Both legs must return wire HTTP 403 and exactly
`{statusCode: 403, error: "Forbidden", message: "Permission denied: Resource type: *:*"}`.
The numeric Server error is not observable in the browser and schema 2 does not
report it. Claude's offline review used the official .deb (SHA25683f472d9...),
the pinned controller (6e9618c5...) and packaged
`src/core/server/http/router/response_adapter.js` (bb7e031c...).
These references identify the reviewed package, without a loaded-code claim.
([versioned security function](https://github.com/wazuh/wazuh/blob/v4.14.7/framework/wazuh/security.py#L1230-L1239),
[versioned authorization decorator](https://github.com/wazuh/wazuh/blob/v4.14.7/framework/wazuh/rbac/decorators.py#L429-L473))
([versioned Dashboard route](https://github.com/wazuh/wazuh-dashboard-plugins/blob/v4.14.7/plugins/main/server/routes/wazuh-api.ts),
[controller](https://github.com/wazuh/wazuh-dashboard-plugins/blob/v4.14.7/plugins/main/server/controllers/wazuh-api.ts))

## Recovery/metadata argument

Private backups/journal are root:root0400 under0700, durable and never exported.
UI list is the only changed span, retaining unrelated YAML bytes/comments, labels,
multitenancyfalse and original UID/GID/mode. Reject aliases/duplicates/unknown
ACL/xattrs rather than losing them. The conventional trusted-administrator boundary
does not claim safety against a concurrent compromised service/root writer.

The existing inhibitor is durable before grant/UI mutation. Intents precede each
change; lost create/link/delete responses are reconciled by exact owned name,
predicate, numeric custom ID and graph projection. Unknown extra edges, admin or
policy/UI drift refuse, not a broad rollback overwrite. Rollback leaves Dashboard
stopped, keeps private backups and the secure broker patch/guard. Resume-baseline
and deliberate feature restore are separate actions; failures re-inhibit.
Existing human tokens may retain scope until normal token/session expiry; no
global revocation or instantaneous-revocation assertion is added.

## Acceptance disposition required

Approve this predicate/equivalence boundary and the duplicate-probe safety before
any live release. Separately settle P1-05's agent-action/write rows: this package
offers exact **actual human effective readonly policy**, real read positive
control, security-admin read and create denial, existing preserved Indexer proofs
and fresh manual DLS/UI/admin/two-dashboard checks. It intentionally sends no real
agent action, saved-object write or unsafe deny request. Those HTTP rows remain
NOT TESTED unless explicitly accepted by a scoped evidence decision or replaced
by a reviewed fail-safe probe. No implicit waiver or Phase1-complete output.

## Verification and unproven behavior

See [verification record](../../evidence/rbac/human-readonly-verification-2026-10-06.json)
for exact source digests/test results. New tests cover the active transaction and
documented recovery/refusal boundaries; full existing suite/evidence retained.
No root observer, real Server/Indexer/browser request, VM mutation or live review
was performed. Linux native PTY/staging, real service stop/start, permission/UI
activation, actual policy response compatibility, analyst behavior and rollback
still require the normal reviewed release/CI/owner observations. Unknown package
or changed pins refuse; future upgrades need reviewed compact-package refresh,
not suppression of security updates or automatic pin learning.
