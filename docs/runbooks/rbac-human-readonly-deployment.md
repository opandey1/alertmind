# Read-only Dashboard access for the analyst

25 December 2026. **Awaiting focused review. This page releases no VM action.**

It replaces the October package, which was rejected on 24 December. The reasons
and the evidence are in the
[review notes](../reviews/human-readonly-rework-2026-12-25.md). The October
version of this page is in Git at `9a1c241`.

## What it changes

| Plane | Change | Who enforces it |
|---|---|---|
| Wazuh Server | One rule, `alertmind_socanalyst_server_ro`, matching `user_name=socanalyst` and linked to the built-in `readonly` role | Wazuh Server API |
| Wazuh Indexer | One added block in the existing role `alertmind_socanalyst_ro`: read `.kibana` | OpenSearch security |
| Dashboard | Nothing. The analyst's role must **not** be in `opensearch_security.readonly_mode.roles` | |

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
- Every action reads the complete live state first. Any difference from the
  reviewed baseline stops it before a write.
- `install` and `rollback` write only what is still missing. After an
  interruption, the same action continues from what is really there.
- `rollback` works even if the Dashboard, a service or the TLS patch has a
  problem. Removing access must not depend on them.
- There is no Dashboard stop or restart. A half-finished `install` gives no
  access, because the rule has no effect until it is linked.

## Conditions for a live window

The owner releases the window and confirms on the day: the original
`wazuh-siem` VM and not the clone, a stable host and private console, Snapshot 1
and a recoverable current state, AlertMind apps stopped, the analyst logged out,
and no updates or other maintenance. Stop on any changed condition, an
unexplained timeout or a guest freeze.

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

The packet holds ten public source files and their checksums. The operator pins
every other file, and the builder refuses a file that does not match. It contains
no credential, private configuration or lab output.

## 2. Stage it on the VM

This writes eleven root-only files to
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
time. Use it once under the same release, then ask for diagnosis.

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

## 5. Extend the Indexer role

**This step needs the owner's explicit approval.** It lets `socanalyst` read, but
not write, everything saved in the Dashboard's global space: index patterns,
visualizations, dashboards and settings.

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

- `preflight` proves the gap on the live system: the analyst's read of `.kibana`
  must be refused with HTTP 403.
- `install` replaces one role with one reviewed file. It compares roles,
  mappings, both users, `own_index` and all action groups before and after.
- `check` logs in as the analyst: own role only, agents 001 and 002 visible,
  agent 000 not visible, saved objects readable.

From here on, the 4 October baseline collector stops with `ROLE_DRIFT` by design.
Use `indexer check` instead.

## 6. Show recovery on the final package

This gives P1-06 its rollback and restoration evidence. There is no downtime.
Do it before the acceptance, so that the acceptance covers the restored state.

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

These notices are expected for the analyst and are not failures: "Default API has
been updated" and "Selected API has been updated" at the first login, and "Unable
to update UI setting" with status 403 in Discover. The last one is the Indexer
refusing a write that the page itself tried. Do not press Edit, Clone or Save.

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

No agent action, Indexer write or saved-object write is attempted on purpose.
The reviewer's position of 24 December is that existing evidence covers them:

| Row | Evidence |
|---|---|
| Agent action | Exact effective policy plus one verified Server write refusal in step 3 |
| Indexer write | The role holds only read actions, compared exactly in step 5 |
| Saved-object write | The Dashboard writes with the analyst's own login, and the role has no write action. At a fresh login the Wazuh health check itself tries to update the index pattern: note the status of that `PUT /api/saved_objects/index-pattern/...` in the Network tab |

The owner decides whether to accept them.

## If something stops

The last line is `STOP analyst read-only access: <code>; no automatic retry`.
Keep the output and ask for diagnosis. Only the marked codes allow one more run
of the **same** command under the same release.

| Code | Meaning | Run again? |
|---|---|---|
| `UI_LABEL_PRESENT` | The October label still hides the Wazuh pages | Finish step 3 first |
| `RULE_PRESENT`, `ROLE_ALREADY_CHANGED` | `preflight` found the change already installed | Use `check` |
| `operation=AUTHENTICATE; code=HTTP_STATUS` | The Server refused the username or password | Yes, once |
| `INDEXER_HTTP_STATUS` | The Indexer refused a password, or a read | Yes, once |
| `operation=READ_...; code=HTTP_STATUS` | The Server refused a read, usually its limit of 300 requests a minute | Yes, once, after a minute |
| `..._WRITE_HTTP_<status>` | The named write was refused and changed nothing | Yes, once, after a minute, if the status is 429 |
| `..._UNCONFIRMED` | A write was sent and no valid answer came back | Yes, once |
| `category=TIMEOUT`, `category=IO_ERROR` | A connection was slow or failed | Yes, once |
| `NOT_INSTALLED` | The rule is missing or not linked | No |
| `BASELINE_CHANGED`, `RULE_COLLISION`, `LINK_MISMATCH`, `ROLE_DRIFT`, `MAPPING_DRIFT`, `USER_GRANT_DRIFT` | Something else in the access rules differs from the reviewed state | No |
| `DROPINS`, `INSTALLED_CLIENT`, `SERVICE_HEALTH`, `PACKAGE` | The Dashboard is stopped or patched differently, or a service is down | No |
| `SAVED_OBJECTS_HTTP_<status>` | The analyst's `.kibana` read gave an unexpected status | No |
| `DLS_CONTROL` | The analyst sees agent 000, or a control count is zero | No |
| Any other code | Not expected here | No |

## Going back

`server rollback` removes the link and the rule. `indexer rollback` puts the
previous role back. Either can run alone, in any order, with no downtime. The
Server cancels existing analyst tokens when the link is removed. Log the analyst
out of the Dashboard as well.

If a rollback refuses because something else differs, or you need to cut the
analyst off at once, change the `socanalyst` password: as the administrator, open
Indexer management, Security, Internal users. Every later Dashboard request of an
open analyst session is then refused, for alerts and for the Wazuh Server.

Do not delete the October stage or its private state. Do not edit rules or roles
by hand to make a check pass.
