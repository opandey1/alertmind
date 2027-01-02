# Read-only Dashboard access for the analyst

**Package approved through `8cb6af9` (26 December 2026), merged in
[PR #117](https://github.com/opandey1/alertmind/pull/117). Not yet deployed.**
This page releases no VM action. The maintenance window and M6 require
separate owner releases. See [project status](../project-status.md).

It replaces the October package, which was rejected on 24 December. The reasons,
the review of 26 December and the evidence are in the
[review notes](../reviews/human-readonly-rework-2026-12-25.md). The October
version of this page is in Git at `9a1c241`.

## What it changes

| Plane | Change | Who enforces it |
|---|---|---|
| Wazuh Server | One rule, `alertmind_socanalyst_server_ro`, matching `user_name=socanalyst` and linked to the built-in `readonly` role | Wazuh Server API |
| Wazuh Indexer | One added block in the existing role `alertmind_socanalyst_ro`: read `.kibana` | OpenSearch security |
| Dashboard | Nothing. `opensearch_security.readonly_mode.roles` must stay exactly `["kibana_read_only"]`, without the analyst's role, and multitenancy must stay off | |

Two facts decide this design:

- **A role in `readonly_mode.roles` loses every app except Home and
  Dashboards.** Wazuh pages and Discover then show "Application Not Found". The
  Edit and Clone buttons stay visible, because that part of read-only mode works
  only with multitenancy, which is off here.
- **The Dashboard reads index patterns and dashboards with the analyst's own
  login.** They are stored in `.kibana`. Tenant permission alone does not allow
  that read.

The buttons Edit, Save and Clone are therefore visible to the analyst. Saving is
refused by the Indexer, because the role has no write action.

Nothing else changes: no service, file, user, password, policy, tunnel or TLS
setting. The assistant account is not affected. The built-in Server role reads
more than alerts, as the owner accepted for this lab. The Indexer still limits
alerts to agents 001 and 002.

## How the operator behaves

`human_readonly_operator.py <server|indexer> <preflight|install|check|rollback>`

- It asks for the release phrase, proves the pinned TLS identity, and only then
  asks for credentials. It stores nothing on disk.
- Every action reads the complete live state first. It stops before a write if a
  rule's condition, a link, a role, a user or a policy differs from the reviewed
  baseline, or if an ID list is malformed. It does not compare the names of other
  roles, policies and rules, because a name gives no access. It also does not check
  how long Server tokens live, see [Going back](#going-back).
- Before it gives access, it also checks the Dashboard file: the read-only list
  must be exactly `["kibana_read_only"]` and multitenancy `false`, each set once.
  It cannot see what the running Dashboard has loaded. The restart in step 3 and
  the login in step 7 cover that.
- `install` and `rollback` write only what is still missing. A repeated action
  continues from what is really there. Whether a repeat is allowed is decided in
  [If something stops](#if-something-stops).
- `rollback` needs its stage, the pinned TLS identity, the login and the complete
  state check of the plane that it changes. A problem with the Dashboard, its
  settings, another service or the TLS patch does not stop it. Removing access must
  not depend on them.
- There is no Dashboard stop or restart. A new rule gives no access until it is
  linked. From the link on, the analyst's next login has access, even if `install`
  stops right after it.

**The operator knows its own rule and role by exact content, not by who made
them.** The rule name `alertmind_socanalyst_server_ro` is therefore reserved for
this package. If someone else made an identical rule, `install` would use it and
`rollback` would delete it. Two conditions protect against that: the first
`preflight` after step 3 must pass, and nobody else may work on the access rules
until the window ends.

## Conditions for a live window

The owner releases the window and confirms on the day:

- the original `wazuh-siem` VM and not the clone, a stable host and private
  console, Snapshot 1 and a recoverable current state;
- AlertMind apps stopped, and no updates or other maintenance;
- **every Dashboard user logged out, administrators included.** Until the window
  ends, there are only the sessions that step 7 asks for. Linking and unlinking a
  rule both mark the Server tokens of all Dashboard logins as invalid, not only the
  analyst's;
- the VM, its console and both administrator accounts in the owner's hands
  without a break until the window ends.

Stop on any changed condition, an unexplained timeout or a guest freeze. If
someone else had access in between, do not finish an `install` or `rollback` that
was already started. Ask for diagnosis.

## 1. Build the public packet on the workstation

From the repository root:

```powershell
$HumanReadonlyPacket = Join-Path ([IO.Path]::GetTempPath()) ('alertmind-human-readonly-' + [guid]::NewGuid() + '.json')
& {
    $ErrorActionPreference = 'Stop'
    python -B siem/rbac/build_human_readonly_packet.py --output $HumanReadonlyPacket
    if ($LASTEXITCODE -ne 0) { throw 'STOP: public build failed; retain any output' }
    "Public packet retained at: $HumanReadonlyPacket"
    'STOP POINT: compare the packet digest with the reviewed one; no VM action released'
}
```

The packet holds eleven public source files and their checksums. The operator pins
every other file, and the builder refuses a file that does not match. It contains
no credential, private configuration or lab output.

## 2. Stage it on the VM

This writes twelve root-only files to
`/root/alertmind-broker-tls-compact/human-readonly-v2-stage` and runs nothing.
The October stage and its private state stay where they are.

Copy the complete staging script:

```powershell
& {
    $ErrorActionPreference = 'Stop'
    $PublicSource = (Get-Content -Raw -LiteralPath 'siem/rbac/stage_human_readonly.py').Replace("`r`n", "`n")
    $Command = "sudo /var/ossec/framework/python/bin/python3 -I -B - <<'ALERTMIND_HUMAN_STAGE'`n" + $PublicSource + "ALERTMIND_HUMAN_STAGE`n"
    Set-Clipboard -Value $Command
    'PASS clipboard: reviewed public staging source only; paste on the approved original console'
}
```

Paste it on the VM console. Type `REVIEWED-RELEASED-HUMAN-STAGE` and the reviewed
packet digest. When it waits for Base64, run this in the same PowerShell session:

```powershell
& {
    $ErrorActionPreference = 'Stop'
    if (-not (Test-Path -LiteralPath $HumanReadonlyPacket -PathType Leaf)) { throw 'STOP: retained packet absent' }
    $Bytes = [IO.File]::ReadAllBytes($HumanReadonlyPacket)
    $PublicBase64 = [Convert]::ToBase64String($Bytes)
    $Lines = [regex]::Matches($PublicBase64, '.{1,76}') | ForEach-Object { $_.Value }
    Set-Clipboard -Value (($Lines -join "`n") + "`nALERTMIND_PUBLIC_SOURCE_END`n")
    'PASS clipboard: wrapped public packet/end marker only; no credentials'
}
```

Paste once. An existing stage is refused. Keep it and ask for diagnosis.

## 3. Remove the October installation

Use the **October** stage for this step. It removes its own rule, restores the
Dashboard file byte for byte, and leaves the Dashboard stopped. The second
command starts it again behind the TLS guard.

```bash
(
set -euo pipefail
sudo -v
sudo bash -c 'cd /root/alertmind-broker-tls-compact/human-readonly-stage && sha256sum -c SHA256SUMS'
sudo /var/ossec/framework/python/bin/python3 -I -B /root/alertmind-broker-tls-compact/human-readonly-stage/human_readonly_operator.py rollback
sudo /var/ossec/framework/python/bin/python3 -I -B /root/alertmind-broker-tls-compact/human-readonly-stage/human_readonly_operator.py resume-baseline
)
```

Expect `PASS scoped human readonly: rollback` and
`PASS scoped human readonly: resume-baseline`. If either stops, its message may be
only `IO_API_OR_TOOL`, which hides the reason. Running that same October command
again is safe: it was interrupted at 19 points in the sandbox and recovered each
time. Use it once under the same release, then ask for diagnosis. Until both have
passed, count the October access as live.

Never run the compact TLS operator's `rollback` for this step. That would remove
the TLS patch.

## 4. Install the Server rule

```bash
(
set -euo pipefail
sudo -v
sudo bash -c 'cd /root/alertmind-broker-tls-compact/human-readonly-v2-stage && sha256sum -c SHA256SUMS'
for action in preflight install check; do
  sudo /var/ossec/framework/python/bin/python3 -I -B /root/alertmind-broker-tls-compact/human-readonly-v2-stage/human_readonly_operator.py server "$action"
done
)
```

Each run asks for the release phrase `REVIEWED-RELEASED-HUMAN` and the **Server**
administrator. Expect three `PASS analyst read-only access: server ...` lines and
the public host ID, normally `default`.

If this first `preflight` says `RULE_PRESENT`, a rule with the reserved name is
there although step 3 removed ours. Stop. Do not adopt it.

## 5. Extend the Indexer role

This step lets `socanalyst` read, but not write, everything saved in the
Dashboard's global space: index patterns, visualizations, dashboards and settings.
The owner approved this on 25 December 2026. That approval is not a release of this
step.

```bash
(
set -euo pipefail
sudo -v
for action in preflight install check; do
  sudo /var/ossec/framework/python/bin/python3 -I -B /root/alertmind-broker-tls-compact/human-readonly-v2-stage/human_readonly_operator.py indexer "$action"
done
)
```

`preflight` and `check` ask for the **Indexer** admin and `socanalyst`
passwords. `install` asks for the Indexer admin only.

- `preflight` expects HTTP 403 for the analyst's read of `.kibana`. That shows
  that the read fails, not why. Only the `check` after `install` shows that the
  added block was the missing part.
- `install` replaces one role with one reviewed file. Before and after, it
  compares both project roles, their mappings, both users' grants and `own_index`
  with the reviewed files. It also expands every action group in these roles and
  refuses any action that is not a read.
- `check` repeats that comparison and logs in as the analyst: own role only,
  agents 001 and 002 visible, agent 000 not visible, saved objects readable.

From here on, the 4 October baseline collector stops with `ROLE_DRIFT` by design.
Use `indexer check` instead.

## 6. Show recovery on the final package

This gives P1-06 its rollback and restoration evidence. There is no downtime.
Do it before the acceptance, so that the acceptance covers the restored state.
Keep the output of the last `indexer check`. P1-05 needs it as well, see step 7.

```bash
(
set -euo pipefail
sudo -v
for step in 'server rollback' 'server install' 'server check' 'indexer rollback' 'indexer install' 'indexer check'; do
  sudo /var/ossec/framework/python/bin/python3 -I -B /root/alertmind-broker-tls-compact/human-readonly-v2-stage/human_readonly_operator.py $step
done
)
```

## 7. Acceptance as the real analyst (M6)

Use the separate M6 guide in the coordination folder and its one-run release.
Record results in the
[acceptance template](../../evidence/rbac/human-readonly-acceptance-template.md).

Use the trusted Firefox lab profile on `https://127.0.0.1:443` with no
certificate exception. Do not capture cookies, tokens, HAR files or raw
responses. The analyst checks, in order:

1. `server check` passes immediately before the login.
2. Fresh login as `socanalyst`. The Wazuh home page and the agents page open.
3. The pinned helper `siem/rbac/human_readonly_acceptance.js` runs once in the
   Web Console and prints its schema-2 JSON line.
4. Discover shows agents 001 and 002 and no agent 000 for one fixed interval.
5. Both saved dashboards open with their usual panels. Nothing is saved.
6. Normal logout. `server check` passes again.

Then the administrator shows agent 000 in the same interval, and confirms the
usual Server read, refresh, new login and both dashboards.

These notices are expected for the analyst and are not failures:

- "Default API has been updated" and "Selected API has been updated" at the first
  login.
- "Could not get upgrade tasks" with `Permission denied: Resource type: *:*` on the
  agents page. The page asks for agent upgrade tasks, and the built-in `readonly`
  role may not read them. The agent list still works.
- "Unable to update UI setting" with status 403 in Discover. It does not always
  appear. The Indexer refused a write that the page itself tried.

Do not press Edit, Clone or Save.

### What the helper proves

It uses the analyst's real Dashboard session. It checks the exact account and
role, the exact effective read-only policy, one bounded agent read, and two
refusals: `GET /security/config`, then a `POST /security/rules` that repeats the
existing rule's name. The POST runs only after the read was refused. If it were
ever allowed, the unique name makes it fail without a change. Both refusals must
be HTTP 403 with exactly `statusCode: 403`, `error: "Forbidden"` and
`message: "Permission denied: Resource type: *:*"`. A filtered HTTP 200, a generic
403, a duplicate error 4005 or any other answer stops the helper.

### The three write rows without a deliberate probe

No agent action, Indexer write or saved-object write is attempted on purpose. All
three probes stay **NOT TESTED**. On 26 December the reviewer accepted other
evidence for these rows, under conditions. It is not three passed denials.

| Row | Other evidence, from this window only | If it is missing |
|---|---|---|
| Agent action | The helper's three results in one analyst session: exact live policy, positive agent read, exact Server write refusal | Row stays open |
| Indexer write | The `indexer check` after the restoration in step 6: exact role, every expanded action a read, no other effective role, agent controls. The October H3 result alone is not enough | Row stays open |
| Saved-object write | A refusal that the page causes by itself. At a fresh login the Wazuh health check tries to update the index pattern: `PUT /api/saved_objects/index-pattern/...` answered with HTTP 403, while the analyst's reads work | Record `NOT OBSERVED`. The row stays open unless the owner explicitly accepts narrower evidence |

So far that last refusal was seen only against a stand-in Indexer.

## If something stops

The last line is
`STOP analyst read-only access: <code>; <what this run sent>; no automatic retry`.
Keep the output and ask for diagnosis.

**A STOP does not prove that nothing changed.** The middle part is about this run
only:

- `this run sent no write`: this run changed nothing. What an earlier run wrote is
  still there.
- `this run sent a write, access may have changed`: count the change as live. A
  lost reply can hide a link or a role that is already in place.
- No PASS or STOP line at all: if you know why, for example because you closed the
  console, handle it like `..._UNCONFIRMED`. Otherwise stop.

What may run next, under the same release:

1. After a sent write, run `check` for the same plane before anything else is
   written. `PASS`: the new access is live. `NOT_INSTALLED`: the rest is as
   reviewed, but the new access is missing or incomplete. Any other stop: unknown.
2. **The row of the original stop decides** whether the stopped action may run once
   more. A later `check` can forbid a repeat, but never allow one.
3. A repeat reads the complete state again and writes only what is missing. If the
   row allows a repeat of `rollback`, it may run without step 1, because it can only
   remove access.
4. If the state stays unknown, count the access as live until a `rollback` of that
   plane has passed. For tokens that are already issued, see
   [Going back](#going-back).

To run one action alone, here `server check`:

```bash
sudo /var/ossec/framework/python/bin/python3 -I -B /root/alertmind-broker-tls-compact/human-readonly-v2-stage/human_readonly_operator.py server check
```

| Code | What it shows | Next |
|---|---|---|
| `UI_LABEL_PRESENT` | The October label is still in the Dashboard's read-only list and hides the Wazuh pages | Finish step 3 first |
| `UI_SETTINGS` | The read-only list or multitenancy is not as reviewed, is missing or set twice, or the file is not valid YAML | Stop |
| `RULE_PRESENT`, `ROLE_ALREADY_CHANGED` | `preflight` found our rule, linked or not, or our new role | After your own `install` in this window: `check`. Otherwise stop, do not adopt it |
| `NOT_INSTALLED` | From `check`, with the rest as reviewed: the rule is missing or not linked, or the previous role is live | After a stopped action: the row of that stop decides. Otherwise stop |
| `operation=AUTHENTICATE; code=HTTP_STATUS` | The Server refused the login. The code does not say whether it was the name, the password, a limit or something else | Once more, after a minute |
| `INDEXER_HTTP_STATUS` | The Indexer refused a request. The code does not say why. A wrong password is one cause | Once more |
| `operation=READ_...; code=HTTP_STATUS` | The Server refused a read. The code does not say why. Its limit of 300 requests a minute is one cause | Once more, after a minute |
| `..._WRITE_HTTP_<status>` | The named write got this status. That is no proof that nothing changed | `check` first. Once more only for status 429, after a minute |
| `..._UNCONFIRMED` | The named write was sent and got no valid answer | `check` first, then once more |
| `category=TIMEOUT`, `category=IO_ERROR` | A connection was slow or failed | Once more only if you know the cause and it is gone. After a sent write `check` first |
| `BASELINE_CHANGED`, `RULE_COLLISION`, `LINK_MISMATCH`, `ROLE_DRIFT`, `MAPPING_DRIFT`, `USER_GRANT_DRIFT` | Something else in the access rules differs from the reviewed state | Stop |
| `DROPINS`, `INSTALLED_CLIENT`, `SERVICE_HEALTH`, `PACKAGE` | The Dashboard is stopped or patched differently, or a service is down | Stop |
| `SAVED_OBJECTS_HTTP_<status>` | The analyst's `.kibana` read gave an unexpected status | Stop |
| `DLS_CONTROL` | The analyst sees agent 000, or a control count is zero | Stop |
| Any other code | Not expected here | Stop |

"Once more" means one repeat of the same command under the same release, with the
conditions above still true.

## Going back

`server rollback` removes the link and the rule. `indexer rollback` puts the
previous role back. Either can run alone, in any order, with no downtime.

**A `PASS` proves the stored state. It does not end what is already open.** Log the
analyst and every other Dashboard user out first.

A Server token that was issued before the rollback can still work until it expires.
The Server marks it as invalid, but its two authentication processes keep separate
caches, and only the first one to notice clears its own. Wazuh lists the fix under
[5.0.0](https://documentation.wazuh.com/current/release-notes/release-5-0-0.html)
(#35043).

When it expires depends on the Server setting
[`auth_token_exp_timeout`](https://documentation.wazuh.com/4.14/user-manual/api/configuration.html).
The default is 900 seconds, but it can be changed. The operator does not check it,
and the value in this lab is not recorded. Therefore:

- Record the analyst's Server access as ended only after a verified upper bound: the
  setting that applied when the old tokens were issued, counted from the `PASS`.
- Without a verified value, record the expiry as **unverified**, not as ended.
- This never delays a rollback, and it is no reason for an extra live test.

As orientation only, from the sandbox with the real 4.14.7 API and the default
setting: such a token was accepted in 158 of 240 calls over its whole 900 seconds and
read all agents. After that it was always refused. An open analyst page lost the
agents after one or two refreshes (four runs), when the Dashboard fetched a new token
without a role.

A rollback refuses if something else in the access rules differs. If the analyst
must lose access before that is diagnosed, the owner can change the `socanalyst`
password. That is a credential change with its own release, not part of this
package. In the sandbox, an open analyst session was refused at its next Dashboard
request after the change. This is not proven on the real Indexer, and a Server
token that was already issued still runs until it expires.

Do not delete the October stage or its private state. Do not edit rules or roles
by hand to make a check pass.
