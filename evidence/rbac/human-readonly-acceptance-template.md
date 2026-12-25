# Human readonly acceptance/recovery — blank owner record

NOT RUN. Do not fill by inference, offline test results or hidden UI controls.
Record review verdict/commit, packet digest, separately authorized batches,
original VM/snapshot/private-console conditions, times and limitations. No secrets,
raw responses, cookies/JWTs/HAR, configuration/backup contents or private hashes.

## Configuration

```text
Reviewed packet digest / eleven root-private staged files / checksums: NOT RUN
October rollback / resume-baseline (October stage): NOT RUN
Server preflight / install / check: NOT RUN
Owner approval of the analyst's `.kibana` read, date: NOT RECORDED
Indexer preflight: analyst's `.kibana` read refused with HTTP 403 before the change: NOT RUN
Indexer install / check: NOT RUN
```

## Recovery and restoration of the final package (P1-06)

```text
Server rollback / install / check: NOT RUN
Indexer rollback / install / check: NOT RUN
Focused deployed-path and evidence approval: PENDING
```

## Analyst acceptance (M6)

```text
Trusted fresh socanalyst session; no exception/warning bypass: NOT RUN
Server check immediately before login: NOT RUN
Wazuh home page and agents page open; agents page reloaded before the helper: NOT RUN
Status of the page's own PUT /api/saved_objects/index-pattern/... (Network tab, status only): NOT RUN
Actual human effective readonly policy exact / no extra grants: NOT RUN
Bounded actual Server agent read positive control: NOT RUN
Security config read: NOT RUN (browser HTTP status and exact Dashboard detail match)
Fail-safe duplicate-owned-rule create: NOT RUN (browser HTTP status and exact Dashboard detail match)
Discover: agent 001 / 002 / 000 counts, one absolute interval and timezone: NOT RUN
Saved Dashboard A / B identities, panels/data / no save: NOT RUN
Expected notices only (default/selected API updated; UI setting refused with 403): NOT RUN
Normal socanalyst logout / server check afterwards: NOT RUN
Fresh admin: agent 000 count in the same interval: NOT RUN
Fresh admin Server read/refresh/logout-login/two dashboards/latency/errors: NOT RUN
Actual agent-action HTTP denial: NOT TESTED (no real agent action permitted)
Deliberate Indexer or saved-object write: NOT TESTED
Owner disposition of those three rows on existing evidence: PENDING
P1-04 / P1-05 / P1-06: PENDING; not automatic PASS
```

Both negative requests must return HTTP 403 with the exact Dashboard error
envelope and versioned permission detail. The browser does not expose numeric
Server error 4000. A generic Dashboard 403, a filtered HTTP 200, a duplicate
4005 result, a partial result or another unexpected status is a failure.
Stop and retain state for scoped diagnosis.
