# Focused review submission: analyst read-only access, reworked

Status: **awaiting re-review**. Author: Claude. Reviewer: Codex. This is not an
approval, a live release or Phase 1 closure. Base: main `a5617bd`. Branch:
`fix/rbac-human-readonly-rework`.

It answers the `reject` of 24 December 2026 on the October package (`9a1c241`),
and both `approve-with-changes` of 26 December: on the first rework (`5f2543e`) and
on its first fix cycle (`c6c0ea1`).

## Second review of 26 December, on `c6c0ea1`

I reproduced both findings before changing anything. Both were right.

| Finding | What was wrong | Fix | Regression test |
|---|---|---|---|
| Token cutoff | The runbook counted the analyst's Server access as ended 15 minutes after a rollback. That is only the default of `auth_token_exp_timeout`. The operator does not check the setting, and the lab's value is not recorded | The access counts as ended only after a verified upper bound. Otherwise the expiry is recorded as unverified. A rollback is never delayed, and no live test is added | 900 and 1800 seconds: all four actions run and write the same |
| `NOT_INSTALLED` | `indexer check` said it as soon as it saw the previous role, before it had verified the rest. With a changed mapping, `check` invited a retry while `install` refused | `check` verifies the detected definition completely first. In the runbook the row of the original stop decides. A later `check` can forbid a repeat, but never allow one | Five kinds of drift with both live roles, for `install`, `check` and `rollback`: the drift is named, no write |

**What I told the reviewer about uncompared fields was incomplete.** My sweep had used
the small test fixture. On the real answers of the 4.14.7 API, `own_rule` missed 288
of 946 changes: the names of other roles, policies and rules, the token lifetime, the
copy of roles and policies inside the administrator's own record, and one repeated
list entry. None of them is a grant. Code comment, runbook and tests now say so.

## First review of 26 December, on `5f2543e`

I reproduced findings 1 and 2 before changing anything. All three were right.

| Finding | What was wrong | Fix | Regression test |
|---|---|---|---|
| 1. Dashboard settings | A byte search looked only for the analyst's role name. An empty, changed or missing list and multitenancy on all passed `preflight`, `install` and `check`. A comment with the role name stopped a valid file | The reviewed parser `collect_dashboard_inventory.py` joins the packet, unchanged. The list must be exactly `["kibana_read_only"]` and multitenancy `false`, each set once. Otherwise `UI_SETTINGS`, or `UI_LABEL_PRESENT` for the October label. `rollback` does not read the file | 15 wrong files with three actions: no write. `rollback` works with each of them. Four valid spellings pass, one with the role in a comment |
| 2. Link IDs | With `rules=[105, 105]` on the role, `install` and `check` passed, and `rollback` wrote once before it refused | The rule's role IDs and the role's rule IDs both go through the reviewed `identifiers` check before our own link is set aside. Then the link must exist on both sides or on neither | Eight malformed, repeated or one-sided links with all four actions: no write |
| 3. Meaning of a STOP | The runbook read a refused or lost write as "nothing changed", and named one reason for codes that do not carry a reason | The last line now says whether this run sent a write. The runbook requires a state read after a sent write, and no longer guesses reasons. `indexer check` says `NOT_INSTALLED` when the previous role is live, so that this read has a clear answer | Lost replies on every write; the line for both cases; a sent write is remembered for every HTTP status. Also against the real Server API and the stand-in Indexer: six lost replies, each named, shown by `check` and finished by a repeat |

**Two sentences of mine were wrong beyond the findings:**

- *"The Server cancels existing analyst tokens when the link is removed."* It marks
  them as invalid, but does not enforce that evenly. `clear_tokens_cache` sets one
  event. The first of the two authentication processes that sees it clears its own
  cache and resets the event (`framework/wazuh/rbac/utils.py`), so the other one
  keeps its old answers. In the sandbox, with the real 4.14.7 API and the default
  lifetime of 900 seconds, an analyst token from before the unlink was accepted in 158
  of 240 calls, spread over its whole lifetime, and read all three agents. After it
  expired, 32 of 32 calls were refused.
  An open analyst page lost the agents after one or two refreshes (four runs), when
  the Dashboard fetched a new token without a role. Wazuh lists the fix under
  [5.0.0](https://documentation.wazuh.com/current/release-notes/release-5-0-0.html)
  (#35043). The file is unchanged in 4.14.12.
- *"It compares ... all action groups before and after."* The reused H3 collector
  expands them and requires every action to be a read. It has no reviewed copy to
  compare them with.

**The condition of a related public CVE is not met here.** 4.14.7 contains
[CVE-2026-74037](https://github.com/wazuh/wazuh/security/advisories/GHSA-3xm6-wp5v-2fm9),
another defect in the same token check, fixed in 4.14.8. It needs a `run_as` user
without a static role. Here `wazuh-wui` has one: an untouched 4.14.7 access
database, read with the lab's certificate pin, gives exactly the pinned lab digest
`d3db272c...`, and in it `wazuh-wui` holds the administrator role. Every operator
action refuses a different state.

**One expected notice was missing.** On the agents page the analyst always gets a
red "Could not get upgrade tasks", because the built-in `readonly` role has no
`task_status` policy. The runbook and the M6 guide now name it, so that it does not
stop the run.

**Answers to the review decisions**

- No journal, no Dashboard stop: unchanged. The runbook now says that the operator
  knows its rule by content and not by author, reserves the rule name, requires a
  passing first `preflight` after the October rollback, and requires unbroken owner
  custody. Unexpected presence is a stop, never an adoption.
- Every Dashboard user is logged out for the window, because linking and unlinking
  invalidate every `run_as` token.
- Password change: separate owner release, no promise of an instant cutoff.
- P1-05: the runbook, the M6 guide and the acceptance template record the three
  deliberate probes as NOT TESTED and carry the reviewer's conditions for other
  evidence. The page's own index-pattern PUT is looked for in every run and
  recorded as NOT OBSERVED if it is missing.

## Why the October package could not work

I ran the complete vendor Dashboard 4.14.7 with the real Server API 4.14.7, the
two project dashboards and the unmodified acceptance helper. The Indexer was a
stand-in that applies the committed role file as opensearch-security 2.19.5.0
does.

| UI label | Role reads `.kibana` | Wazuh pages, Discover | Saved dashboards | Helper |
|---|---|---|---|---|
| present | no | "Application Not Found" | blank, HTTP 403 | stops, no Server token |
| removed | no | error page, no data source | blank, HTTP 403 | not run |
| present | yes | "Application Not Found" | open, Edit still visible | stops, no Server token |
| removed | yes | work | open | passes |

The first row is the lab since 6 October.

- **The label.** `securityDashboards.plugin.js` in the package makes every app
  inaccessible except home, dashboards and kibana when the account has a listed
  role and no security REST API access. `readonly_service.js` hides edit controls
  only when multitenancy is on. The
  [OpenSearch 2.19 documentation](https://docs.opensearch.org/2.19/security/access-control/users-roles)
  describes the same behaviour.
- **The missing read.** Without a tenant header, `PrivilegesInterceptorImpl`
  continues to the ordinary index check, so `kibana_all_read` alone does not open
  `.kibana`. The Dashboard reads saved objects with the user's own credentials.
  Wazuh's [guide for a user limited to one agent group](https://documentation.wazuh.com/current/user-manual/user-administration/rbac.html)
  adds read on `.kibana*` for the same reason.

## What changed

- **[Operator](../../siem/rbac/human_readonly_operator.py), rewritten.** Same
  Server reader, writer routes, rule and pinned baseline as October. It no longer
  edits a Dashboard file. With no file to edit there is no backup, journal,
  Dashboard stop or restart, so these are gone. Each action derives its state
  from the live graph and refuses every other grant.
- **A second plane in the same operator.** `indexer install` replaces one role
  with one of two pinned files, using the reviewed H3 collector for the
  before and after comparison. `indexer preflight` first expects HTTP 403 for the
  analyst's `.kibana` read. That shows the refusal, not its reason.
- **[Role](../../siem/rbac/indexer-role_socanalyst_ro_saved_objects.json).** The
  accepted role plus one block: `indices:data/read/get`,
  `indices:data/read/mget*` and `indices:data/read/search` on the `.kibana`
  alias. It is a new file. The accepted role file, `SHA256SUMS` and
  `scope-contract.json` stay unchanged, because the accepted rollback evidence
  and the H3 collector depend on them. The unchanged file is also the rollback
  target.
- **Error reporting.** The last line names our code, the reused module's code, or
  the reader's safe diagnostics: operation, code, transport stage and timing. A
  refused write includes its HTTP status. No response body or exception text is
  printed.
- **Packet.** The builder reads the pins from the operator, so there is one list.
  The browser helper is no longer staged on the VM, because it is copied from the
  workstation. It is unchanged.
- **Documents.** Every statement that the label only hides controls is corrected.

## Points to check

1. **The settings check is strict.** A missing setting is refused as well; the
   vendor file sets both. The lab file is recorded as valid, without the analyst's
   role and with multitenancy explicitly off, but its exact list is not recorded.
   If it holds another entry, the first `preflight` stops before any write.
   The parser reads `off` and `no` as `false`, but the real Dashboard 4.14.7 does
   not start with either, so they cannot hide a wrong running setting.
2. **What is not compared.** Server: see the second review above. Indexer, from the
   test fixture only: password hashes, the `reserved`, `hidden` and `static` flags,
   unknown extra fields, and action groups that still contain only reads.
3. **The `.kibana` block.** It exposes every saved object in the global space,
   including settings, to the analyst for reading. The owner approved that on 25
   December. The role's agent filter stays on the alert index only: the plugin
   applies an empty `dls` to its own index pattern and nothing else
   (`ConfigModelV7.getDlsFls`).

## Evidence

Exact digests and counts are in the
[verification record](../../evidence/rbac/human-readonly-rework-verification-2026-12-25.json).

- Whole window rehearsed from the October state: October rollback and restart,
  corrected install, role change, checks, a full rollback and reinstall of both
  planes, then the analyst path in a real browser with the pinned helper.
- Eight wrong versions of the real Dashboard file: `preflight`, `install` and
  `check` stopped without a write, and `rollback` worked with each.
- The reply to each of the four Server writes and to the role write dropped: named
  every time. `check` then showed the real state, and a repeat finished.
- A changed role mapping in the stand-in, with either role live: `check`, `install`
  and `rollback` named the drift and wrote nothing.
- SIGKILL at 32 moments of `server install` and `server rollback`, 24 of them
  during the action. They left the rule absent, unlinked or linked. The same
  command then finished correctly every time.
- Refused and ignored role writes against the stand-in, and the real Server API
  request limit. Each was named, and the next run converged.
- Eight kinds of foreign change in the real access rules. `check`, `install` and
  `rollback` refused all of them without a write.
- I disabled each of the operator's 41 guards and made 54 logic changes in the
  operator and builder, one at a time. A test caught every one.

All of this was run again on the final code of the second fix cycle.

## Not proven

- A real Indexer, real systemd, the live VM and Firefox. The first
  `indexer preflight` on the VM is the first live look at the refused `.kibana`
  read. The first `check` after `install` is the first live proof that the block
  cures it.
- The token lifetime of the live Server and the exact read-only list in the live
  Dashboard file.
- Windows and hosted CI runs of the changed tests. Codex ran `c6c0ea1` on Windows:
  1473 tests, no failure.
- Any live change, acceptance or rollback of this package.
