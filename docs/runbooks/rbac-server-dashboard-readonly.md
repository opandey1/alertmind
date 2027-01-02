# Server/Dashboard read-only implementation gate

> **Recorded status:** The October human configuration was installed but
> rejected in review. The [corrected package](rbac-human-readonly-deployment.md)
> was approved through `8cb6af9` and merged in PR #117, not installed.
> [P1-04 to P1-06](../project-status.md#access-controls-where-the-proof-stops)
> remain open. This design history does not authorize any VM or browser action.

**Correction, 25 December 2026:** this page used to say that adding the
analyst's role to the Dashboard read-only list only suppresses editing controls.
That is wrong on Wazuh Dashboard 4.14.7. A listed role loses every app except
Home and Dashboards, and the Edit and Clone buttons stay visible. The list must
stay as it is. The analyst's Indexer role also needs read access to `.kibana`.
The [reworked package](rbac-human-readonly-deployment.md) and its
[review notes](../reviews/human-readonly-rework-2026-12-25.md) give the evidence.
The affected lines below are corrected. Dated status text is left as history.

**Historical work order, 6 October 2026 (before installation):** use the [finite Phase 1 exit checklist](../rbac-phase1-exit-checklist.md).
The compact package and clone rehearsal are complete recorded checkpoints;
original-VM deployment/start and trusted-profile L6 reads/continuity now have
owner-reported PASS. Complete owner-executed H3 permission baseline is now
accepted. The [6 October Dashboard-scoped account/current-rule observation](../../evidence/rbac/dashboard-context-result-2026-10-06.md)
completed; owner confirms normal logout/no extra changes. Next is focused review
and separate release of the [exact mapping/UI, recovery and safe-acceptance package](rbac-human-readonly-deployment.md).
No original-VM mapping/UI installation or human acceptance is claimed yet.
Expanded OS/runtime attestation is deferred; the actual-context, permission,
safe-denial and broader-Server-scope requirements in this runbook remain.

**Status at that checkpoint:** Local configuration and corrected Server-admin inventory completed
from owner-reported output. Broker TLS remediation is deployed, with trusted
actual administrator Server reads, ordinary refresh, logout/login and both saved
dashboards reported PASS on 3 October. Issued-token refresh/HTTP-401 retry remains
NOT TESTED; the owner confirmed focused reviewer acceptance of synthetic retry
tests plus trusted L6 reauthentication for the scoped P1-03 criterion. The offline
`socanalyst` preview below remains preview-only; the new separately reviewed
package above supplies actual implementation. No live mutation is
authorized by this package. No application runtime change is included. The
authenticated analyst profile is still absent.

**Baseline:** PR #21 (`41105a9`) merged the independently approved transport and
service-credential rollback record (`32557ae`, `1850093`). Do not repeat that
drill. Its [reported results](../../evidence/rbac/phase1c-rollback-revocation-proof.md)
remain checkpoint-scoped, not proof of current availability.

## 1. Exact boundary and target

This gate covers human `socanalyst` access to Wazuh before the separate
OIDC/reader/UI implementation. The three authorization planes stay distinct:

| Plane | Target | Preserve / prohibit |
|---|---|---|
| Indexer | Existing `socanalyst` -> `alertmind_socanalyst_ro` | Existing alert namespace, agent-ID 001/002 DLS and global read-only tenant; one added read-only block for `.kibana`, after explicit owner approval |
| Dashboard | Existing internal-user login | Leave the read-only UI role list unchanged. The analyst's role must not be in it, because that hides the Wazuh pages and Discover |
| Wazuh Server | Dashboard authorization context for `socanalyst` -> built-in `readonly` | Separate Server mapping; no guessed numeric IDs, password duplication or direct Server user creation |
| Assistant | Existing `assistant-svc` on Indexer only | No Server identity, Dashboard grant, broker credential or new tunnel destination |

The Dashboard's Server API broker is not an Indexer identity. The existing
broker account and its run-as capability must be inventoried independently;
the Indexer `admin` password must not be assumed to authenticate to the Server.
Do not place broker credentials in the assistant or browser. Do not fabricate a
human authorization context from a browser parameter in application code.

Wazuh's documented Dashboard mapping uses `readonly` and requires `run_as` in
its Wazuh connection configuration. That does not replace Indexer enforcement.
([Wazuh mapping guide](https://documentation.wazuh.com/current/user-manual/user-administration/rbac.html))

The versioned Server role is broader than alert-only access. It can expose
system and agent information beyond the Indexer agent-001/002 alert scope;
Indexer DLS does not constrain Server responses. Record that accepted
compatibility trade-off before activation, or stop for a custom-role redesign.
The owner explicitly accepted the built-in scope for this lab on 3 October 2026;
this settles the scope choice, not actual permissions, review or execution release.
Do not advertise the entire Dashboard as agent-001/002 isolated.
([4.14.7 role definitions](https://github.com/wazuh/wazuh/blob/v4.14.7/framework/wazuh/rbac/default/roles.yaml))

## 2. Implemented now: local inventory collector

[`collect_dashboard_inventory.py`](../../siem/rbac/collect_dashboard_inventory.py)
reads only the three fixed local configuration files. It emits a small set of
booleans/classifications and host ordinals, not connection URLs, usernames,
passwords, keys, raw YAML or exception bodies. Reads are size-limited; duplicate
YAML keys and unsafe tags are rejected. No HTTP, token creation, filesystem
write, package installation or service control occurs in the helper.

This is an inventory of **explicit settings**, not resolved defaults or runtime
behavior. Missing/invalid values must not be interpreted as a pass. Multiple
hosts require individual review; no "first host wins" selection is permitted.
The helper does not prove that a broker has run-as authority, that a Server role
exists or that the application is read-only.

The output contract is **inventory_version: 2**. Dashboard settings may use
flat dotted keys, nested mappings or a combination of dotted parent keys and
nested children. The collector resolves those forms equivalently. If two forms
define the same setting, it stops even when the values agree; it never guesses
which value the running Dashboard would choose. Malformed parent structures
also stop with a static message, not a configuration dump.

For `readonly_role_list_valid`, JSON `null` means unknown (the explicit setting
was not found), `false` means a present value is not a list of strings, and
`true` means a valid list, including an empty list. Both `readonly_ui_matches_*`
fields are `null` when the list is missing or invalid; only a valid list can
produce a confirmed `true` or `false` membership result. Do not infer an absent
grant from `null`, coerce it to false, or use these local settings as effective
authorization proof. Review missing/invalid settings before any live change.

After independent package review, stage only this public helper on the VM at
`/home/notroot/alertmind-server-dashboard-inventory/`. Compare its SHA-256 with
the committed manifest, using a console transfer; do not enable an SSH shell
or change the restricted tunnel to transfer it. No private configuration file
should leave the VM. A separate owner packet will provide the exact staging
bytes and verified digest after review.

Run the following **entire block**, not individual lines after an error:

```bash
(
set -euo pipefail
cd /home/notroot/alertmind-server-dashboard-inventory
sha256sum -c SERVER-DASHBOARD-SHA256SUMS
for svc in wazuh-indexer wazuh-manager filebeat wazuh-dashboard; do
  state=$(systemctl is-active "$svc")
  test "$state" = active || { echo "STOP service: $svc"; exit 1; }
  printf 'PASS service health: %s=active\n' "$svc"
done
dpkg-query -W -f='${Package} ${Status} ${Version}\n' \
  wazuh-manager wazuh-indexer wazuh-dashboard
PY=/var/ossec/framework/python/bin/python3
sudo -v
sudo test -f "$PY" && sudo test -x "$PY" || {
  echo 'STOP: packaged Python unavailable to root'
  exit 1
}
sudo "$PY" -B collect_dashboard_inventory.py
printf '%s\n' 'STOP POINT: return sanitized output; no configuration or permission change.'
)
```

An import/access/shape error prints a generic STOP and returns nonzero. Do not
paste the raw files or switch to a generic YAML dump to diagnose it. Resolve
the missing dependency/access at the console without installing packages in
this gate. The fresh package versions must still support the reviewed design.

## 3. Read-only follow-up inventory before mutation

The owner completed the [combined permission baseline](rbac-human-permission-baseline.md)
(H3) before the Dashboard observation. It reused the corrected Server reader
and added Indexer checks. It did not establish Dashboard context, deploy
the broker or repeat the transport drills.

The [authenticated Server inventory package](rbac-server-authenticated-inventory.md)
implements the Server-admin slice below. The reviewed reader correction passed
in the owner's 8 September execution. It does not replace actual Dashboard-context
or separate Indexer baseline proof. The earlier [broker code inventory](rbac-dashboard-broker-preflight.md)
found that versioned upstream constructed an HTTPS agent with certificate
verification disabled. That finding led to the now-deployed remediation;
it is not a statement that the current patched broker remains unverified.
Separate curl/Python proofs still cannot substitute for actual broker acceptance.
The old inventory package is not a release for new broker tests or TLS exceptions.
The owner-observed Server certificate names `localhost`, not `127.0.0.1`:
use localhost as the verified TLS identity with explicit loopback resolution.
Trust-file fingerprint checking alone is not exact peer-certificate pinning;
the new client additionally checks the presented DER digest before HTTP.

The original local inventory stopped at an unprivileged interpreter check.
The owner proved root could access the packaged Python while notroot could not
traverse root:wazuh 0750 parents. The corrected privileged guard above succeeded
without installing Python, changing permissions or altering group membership.
Preserve the earlier outside-Git packet and failure as historical evidence.

The local summary is the first packet, not the full preflight. From its output,
prepare and independently review a VM-local authenticated collector that:

1. Establishes Server API TLS separately from Indexer TLS: inspect only the
   configured public certificate/CA, SAN, issuer, validity and fingerprint.
   Do not assume the Indexer CA or its IP SAN applies to port 55000. Resolve
   missing trust/hostname coverage before sending credentials. No insecure
   bypass, listener rebind or certificate replacement is authorized here.
2. Uses a verified existing Server administrator only for inventory. JWTs and
   broker passwords stay in process memory, never command arguments, files,
   console output, shell tracing or the assistant. Error bodies are suppressed.
   Token issuance is an authentication operation, not a pure local read, and
   belongs to this later reviewed packet, not the current helper.
3. Reads all pages of Server users, roles, policies, mapping rules and their
   relationships, plus RBAC mode. Bind the unique `readonly` name to its live
   ID and resolve its policies/actions/resources; reject extra write grants,
   unexpected inheritance, ambiguous names or incomplete pagination. Require
   allowlist/default-deny mode; do not switch the global mode as a shortcut.
4. Examines the trusted Dashboard broker's existing run-as capability and all
   rules which could match `socanalyst`, not just the proposed new rule.
   Confirm the actual Dashboard auth-context shape rather than assume it.
   Reserve mapping name `alertmind_socanalyst_server_ro`; stop on collision.
5. Rechecks exact existing Indexer roles, mappings, DLS and scoped `own_index`.
   Preserve `assistant-svc` and `socanalyst` secrets. Confirm no Server user
   named `assistant-svc`; absence alone is not a tested authentication denial.
6. Captures administrator Dashboard baseline health and required saved-object
   availability, without exporting sessions, raw alert bodies or secret config.

Wazuh 4.14.7 provides run-as token issuance and a processed-current-policy read
endpoint. The future proof must inspect the policy of the **actual Dashboard
human context**, not infer it from the broker's direct administrator token.
([4.14.7 API specification](https://github.com/wazuh/wazuh/blob/v4.14.7/api/api/spec/spec.yaml))

### Offline-only human read-only preview

[`plan_socanalyst_readonly.py`](../../siem/rbac/plan_socanalyst_readonly.py)
is an import-only, pure-Python preview for reviewed, sanitized inventory
summaries and an in-memory Dashboard read-only-role list. It has no CLI, HTTP,
filesystem, service-control or credential path. The output preserves the role
list exactly and refuses a list that contains `alertmind_socanalyst_ro`. It names the
intended built-in Server role and mapping but emits **no Server rule payload**:
the Dashboard's actual authorization-context key and all overlapping rules
remain unproven. A numeric role ID in an older Server inventory is never used
as a durable target. The preview always reports `mutation_authorized: false`.

It rejects a changed Server inventory contract, unexpected RBAC mode/policies,
missing broker `run_as`, existing target-rule name, extra Server service user,
multiple Dashboard hosts, absent/invalid role list, disabled broker loopback,
changed multitenancy or disagreement between the inventory membership flags
and the supplied role list. A passing synthetic test or preview means only that
the *proposal* is internally consistent. It cannot prove freshness, broker TLS,
real Dashboard context, effective analyst permissions, or live rollback safety.
Do not transfer or run this preview on the VM as an operator packet.

Before any executable package, record and independently review all of these
distinct gates:

1. Broker TLS remediation installed and accepted on the actual Dashboard path;
   no credential-bearing run-as request before this gate.
2. Fresh, bounded observation of the Dashboard's actual human auth context and
   every Server rule that can match it. Confirm the exact field/value predicate,
   unique built-in `readonly` role and its current ID/policies. Do not derive a
   predicate from a browser parameter or assume `username` and `user_name`
   are interchangeable.
3. Fresh Indexer `socanalyst`/`assistant-svc` role and mapping readbacks, agent
   001/002 DLS, scoped `own_index`, and agent enrollment fingerprints. Preserve
   all existing privileges and the assistant service credential.
4. Fresh administrator continuity, both required saved dashboards and Wazuh
   service-health baselines. Agree an interruption-safe private backup and
   exact compare-before-edit/rollback plan before a write.
5. Explicit owner acceptance that Wazuh's built-in Server `readonly` exposes
   broader read information than the Indexer alert DLS. If not accepted,
   redesign the Server role rather than representing it as agent-scoped.
6. Independent review and separate approval of the exact version-bound
   mutation and safe positive/negative acceptance tests. Until then there is
   no rule payload, Dashboard edit or service restart to execute.

## 4. Planned minimal change set — not executable yet

After inventory, review an exact before/after package with these boundaries:

- Link one exact `socanalyst` authorization-context rule to the observed
  built-in `readonly` role. Preserve existing rules and relationships. Do not
  add wildcard users/backend selectors or grant the broker's own role to humans.
- If already true, preserve `run_as`; otherwise change only the selected,
  verified Dashboard connection after confirming existing administrator access
  will survive. Multiple connections need an explicit selection and scope.
- Leave the Dashboard read-only UI role list unchanged. `alertmind_socanalyst_ro`
  must not be in it. The Indexer and Server enforce read-only access.
- Preserve disabled multitenancy unless a separate reviewed need is established.
  Do not grant `kibana_user`, `all_access` or a write tenant. The reviewed need
  for saved objects is three read actions on the `.kibana` alias only:
  `indices:data/read/get`, `indices:data/read/mget*`, `indices:data/read/search`.
- No monitoring-index grant is authorized. A necessary read returning 403 must
  be documented and reviewed before any additional index permission.
- Snapshot availability, console access, private root-only backups, exact
  compare-before-edit guards and a narrowly scoped rollback must precede changes.
  Restart only Dashboard if its file changes require it; no SSH/Indexer rebind.

## 5. Acceptance matrix and safe denial design

| Check | Required evidence / stop condition |
|---|---|
| Administrator continuity | Existing admin can still reach required dashboards and Server management; all four services healthy |
| Analyst login | Fresh isolated `socanalyst` session; no recycled admin cookie; authenticated positive read precedes denials |
| Alert scope | Alert views/aggregates exclude agent 000 and are labelled DLS-scoped; do not compare totals as equal to admin |
| Saved dashboards | Required two operational dashboards open without edits or broad fallback grants |
| Effective permissions | Complete Indexer and actual Server-context policy readbacks agree with the minimal change set |
| Editing controls | Edit and Clone may be visible and are not used; the Indexer refuses the write. What is visible is not behavioral write-denial proof |
| Server security read | A protected read requiring security-administration access is denied to the authenticated human context; check exact request against installed API version |
| Index writes | Use only the previously reviewed fail-safe document strategy, with fresh same-principal positive read and pre/post checks; never reuse stale targets |
| Server writes/actions | Must have a version-checked, zero-state-change fallback before any request is issued; otherwise remain NOT TESTED and block the corresponding claim |
| Machine separation | No Server identity; controlled direct service-credential authentication denial plus unusable Dashboard data path, without copying the password into an agent chat |
| Existing transport | Restricted listener and existing assistant read scope unchanged; no new tunnel destination |

No active-response command, agent restart/removal, rule update, manager restart,
RBAC edit or global token revocation may be used as a "negative test" on a real
target. A non-existent ID or malformed body is not automatically safe or proof
of authorization denial: validation may precede authorization and bulk endpoints
can have partial effects. The exact later denial packet must distinguish HTTP
401, authorization 403, validation/not-found and partial results. UI-hidden and
policy-only evidence must be labelled as such, never a passing live write matrix.
If a safe behavioral probe cannot be demonstrated, report that gap for a scoped
review decision; do not fabricate success or quietly remove the criterion.

## 6. Rollback, evidence and next handoff

**Historical recovery scope only.** The December package has separate Server
and Indexer rollback steps. For that package, see [Going back](rbac-human-readonly-deployment.md#going-back);
do not apply the earlier instructions below.

On a failed acceptance check, stop new analyst sessions. Revert only the newly
added Server mapping relationship/rule and exact Dashboard lines from the
private before-state; restore Dashboard and recheck administrator access and
Indexer -> Manager -> Filebeat -> Dashboard health. Do not delete either
Indexer user, reset passwords, restore the `own_index` wildcard or undo the
accepted transport. Previously issued Server tokens may remain valid: block
continued analyst use and account for token expiry/revocation using a separately
reviewed session plan rather than claiming mapping removal instantly revokes
all sessions. No global revocation is authorized by this package.

Record execution commit, installed versions, sanitized before/after, real
identity/context, exact requests/status/error classification, positive controls,
denials, broader Server-read disclosure, failures and rollback results. Unrun
rows remain NOT TESTED. Do not add a "proof" file before execution.

**Historical handoff:** The [context observation](../../evidence/rbac/dashboard-context-result-2026-10-06.md)
preceded the October installation. It did not prove effective Server permissions.
The owner accepted broader Server read access for the lab; Indexer DLS does
not constrain those reads. Do not replay H3, the broker deployment, PID 1
diagnostics or drills.

The [current runbook](rbac-human-readonly-deployment.md) replaces the October
instructions. The maintenance window and M6 need separate owner releases.
Application sign-in, the Indexer reader, live triage and audit work follow
Phase 1.
