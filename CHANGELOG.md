# Changelog

## [0.8.0] - 13/12/2026

- Add the arcade trap behind `/internal/ops/emergency/`: a fake break-glass console that starts a validation run with seven rotating games.
- Game loop never ends: the key buffer caps at 21 fragments then wipes, every third dungeon level is a sealed vault, `pong` waits 45 seconds per return, and the state resets to level 1 every 50 requests while keeping score.
- Add level cheat detection and a loop flag for repeated commands.
- Leak the `arcade` canary token after 200 requests and level 15. The leak is issued once per session and points at the break-glass console.
- Add the Perangkap Arcade section to `/serangan/` with the eight latest sessions, active state, unlimited score, time played and action playback. Full list at `/serangan/arcade.php`, 15 per page.
- Log arcade events as `event=arcade`, `lure=arcade`, `attack_type=Honeypot Game` and `disposition=benign`, with game progress in `intent` as `lv<level>|sc<score>|mv<moves>`.
- Route `/internal/` to the decoy PHP-FPM pool and include it in the deploy whitelist.
- Add `docs/arcade.md` and update the AI agents and lures docs.

## [0.7.0] - 08/12/2026

- Rotate token umpan every 30 days. Token format is `hp_canary_<slug>-<period>-<sig>`; older tokens still map to their original source lure.
- Add `canary.trend` with up to 30 daily rows carrying `date`, `fetch`, `use` and `hits`.
- AI agents panel now only counts hosts seen in the last 60 days, sorts by last seen then hits, prints per-family counts, and labels last update and last detection.
- Chain decoy artifacts: `/backup/README.txt` points to `/internal/deploy-notes`, which points to `/internal/keys`.
- Add decoy `robots.txt` entries for `/backup/`, `/internal/` and `/.git/` while keeping the real sitemap line.
- Rotate backup file names and listing dates every month.
- Add `/wp-content/.git/config` as a git config lure with its own canary token.
- Update README and docs for rotation, trend, chaining and the 60 day window.

## [0.6.1] - 04/12/2026

- Add `source_concentration` and `checks.top_source_share` so a dominant scanner is visible.
- Document that high concentration is not filtered silently.

## [0.6.0] - 04/12/2026

- Add `ai_agents` with ARTEX, CyberStrikeAI, HexStrike, RedAmon, Strix and Shannon families, plus `named` and `behavior` confidence.
- Add `canary` for token umpan: `fetch`, `use`, per-token keys, events, source lure, client family, auth header, content type, body size and follow-up.
- Add AI agents and Token umpan panels to the dashboard.
- Add docs for AI agents, token umpan, and lures and scans.
- Keep full IP addresses internal; public data stays pseudonymous.

## [0.5.5] - 03/12/2026

- Add optional `snapshot_id` to the public schema, a short hash of generated time and classification totals.
- Document that pages and CSV with different `snapshot_id` values come from different snapshots.
- Fix mojibake in README navigation links.

## [0.5.4] - 03/12/2026

- Remove the internal `score` key from the map row allowlist; public map data now carries `count`, `critical`, `severity` and derived weights only.
- Refresh `data/sample-api.json` and `data/sample-waf-feed.json` from live output.
- Add a regression test that rejects `score` inside map rows.

## [0.5.3] - 03/12/2026

- Schema enforces strict allowlists for the top level and for known nested objects and array items.
- Reject unknown fields, prototype keys, overlong keys and control characters in keys.
- Cap payload nesting at 10 levels and total nodes at 50000.
- Cross-field invariants cover ledger buckets, attack type sums, lures count, critical vs hits and journey steps.
- Privacy check normalizes separators and camelCase aliases such as `user-agent`, `userAgent` and `clientIp`.
- WAF schema gets top-level and item allowlists, boolean checks for `likely_self`, `revoked_truncated` and `stale`, plus nesting limits.
- Dashboard refuses to render when the schema is unavailable instead of falling open.
- Add adversarial tests for unknown fields, prototype pollution, deep nesting, oversized payloads, privacy aliases and invariants.

## [0.5.2] - 01/12/2026

- Retire the `legacy` bucket for new data: search engine bots become `benign`, unmatched old rows become `normal`.
- Add `bin/audit-catch404.php` to check catch-all attack rows against raw request paths.
- Reclassify now re-runs every row that has a raw request before falling back.

## [0.5.1] - 01/12/2026

- Fix lure active counting to use all lures with a strict 24 hour window.
- Split credential signals: `T1078.001` uses the attack bucket, `T1110.001` adds XML-RPC login attempts.
- Split `T1190` into `payload` (observed) and `path` (likely) variants.
- Remove `score` from public payloads, dashboard columns, and WAF signals.
- Document legacy coverage and that unique sources are host IDs, not actors.

## [0.5.0] - 01/12/2026

- Move the data contract, WAF feed, embed, and privacy sections into `docs/`.
- Document MITRE ATT&CK tiers, CVE evidence, timestamp rounding, and host ID HMAC.
- WAF `delta_pct` is now `null` for signal kinds without a short window.
- Add `serangan/embed.php` version pinning and Subresource Integrity docs.
- Add `tools/capture-samples.sh` to refresh sanitized samples.

## [0.4.0] - 01/12/2026

- Map observed behaviour to MITRE ATT&CK techniques with `attck` and `attck_version`.
- Split each technique into `observed` (rule hit per event) or `likely` (behaviour pattern) basis.
- Validate optional `attck` rows and `attck_version`.
- Document the 15 dashboard views, MITRE tiers, and session replay in the README.

## [0.3.0] - 01/12/2026

- Show daily trend, attack funnel, and lure health.
- Validate optional `trend`, `funnel`, `lure_health`, and `velocity` fields.
- Chart labels fit by measured width and no longer truncate at a fixed character count.

## [0.2.0] - 01/12/2026

- Show source journeys, rule-based behaviour patterns, and repeat offenders.
- Validate optional `journeys`, `behaviour`, and `repeat_offenders` fields.
- Accept `schema_version` 1 and 2.

## [0.1.1] - 29/11/2026

- Add generic Malware Artifact lure group with five upload decoys.
- Hide lure groups with no hits while keeping them in API, data docs, and downloads.
- Add lure regression test for paths, labels, rewrites, allow-list, and classifier coverage.

## [0.1.0] - 29/11/2026

- Add versioned public data contract with explicit classification metadata.
- Rename `Command Injection` counts to `Command Injection Attempt`.
- Bucket public timestamps to reduce host correlation.
- Add schema validator, malformed payload tests, and aggregator regression test.
- Harden field whitelisting for lure sources and recent events.
- Add clear fallback error state in the dashboard.
