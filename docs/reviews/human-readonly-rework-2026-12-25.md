# Focused review submission: analyst read-only access, reworked

Status: **awaiting-review**. Author: Claude. Reviewer: Codex. This is not an
approval, a live release or Phase 1 closure. Base: main `a5617bd`. Branch:
`fix/rbac-human-readonly-rework`.

It answers the `reject` of 24 December 2026 on the October package (`9a1c241`).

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
  from the live graph and refuses every other difference.
- **A second plane in the same operator.** `indexer install` replaces one role
  with one of two pinned files, using the reviewed H3 collector for the
  before and after comparison. `indexer preflight` first proves that the
  analyst's `.kibana` read is refused.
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

1. **No journal.** The October journal separated our rule from a foreign rule
   with the same name. Now a rule with our exact name, predicate and link counts
   as ours. Is there a case where that gives access that the owner did not
   release?
2. **No Dashboard stop.** A created but unlinked rule gives no access, and
   linking is one request. Unlinking cancels the existing analyst tokens.
3. **Rollback has fewer conditions than install.** It ignores the Dashboard
   files, services and TLS patch. It still refuses any other difference in the
   access rules.
4. **`UI_LABEL_PRESENT` is a plain byte search** for the role name in
   `opensearch_dashboards.yml`. A comment that mentions the role also stops the
   action.
5. **The `.kibana` block.** It exposes every saved object in the global space,
   including settings, to the analyst for reading. The role's agent filter stays
   on the alert index only: the plugin applies an empty `dls` to its own index
   pattern and nothing else (`ConfigModelV7.getDlsFls`).
6. **The three untested write rows of P1-05.** The runbook states the evidence
   for each. The owner decides.

## Evidence

Exact digests and counts are in the
[verification record](../../evidence/rbac/human-readonly-rework-verification-2026-12-25.json).

- Whole window rehearsed from the October state: October rollback and restart,
  corrected install, role change, checks, a full rollback and reinstall of both
  planes, then the analyst path in a real browser with the pinned helper.
- SIGKILL at 32 moments of `server install` and `server rollback`, 26 of them
  during the action. They left the rule absent, unlinked or linked. The same
  command then finished correctly every time.
- Lost, refused and ignored role writes against the stand-in, and the real
  Server API request limit. Each was named, and the next run converged.
- Eight kinds of foreign change in the real access rules. `check`, `install` and
  `rollback` refused all of them without a write.
- I disabled each of the operator's 39 guards and made 36 logic changes in the
  operator and builder, one at a time. A test caught every one.

## Not proven

- A real Indexer, real systemd, the live VM and Firefox. The first
  `indexer preflight` on the VM is also the first live proof of the `.kibana`
  gap.
- Windows and hosted CI runs of the new tests.
- Any live change, acceptance or rollback of this package.
