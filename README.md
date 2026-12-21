# myhoneypot

[Attack dashboard](https://freebsd.my/serangan/) - [Data honeypot](https://freebsd.my/serangan/data.php) - [Honeypot story](https://freebsd.my/serangan/dari-404-ke-honeypot/)

Live demo: [dashboard](https://freebsd.my/serangan/) - [API](https://freebsd.my/serangan/api.php)

Public data explorer for the FreeBSD.my honeypot in Malaysia.

## Contents

- [Why this exists](#why-this-exists)
- [What this repo is](#what-this-repo-is)
- [What this repo is not](#what-this-repo-is-not)
- [What the dashboard shows](#what-the-dashboard-shows)
- [Data quality](#data-quality)
- [Architecture](#architecture)
- [How the honeypot works (why it is built this way)](#how-the-honeypot-works-why-it-is-built-this-way)
- [Live endpoints](#live-endpoints)
- [Embed widget](#embed-widget)
- [Data contract](#data-contract)
- [Canary tokens](#canary-tokens)
- [Lures and scans](#lures-and-scans)
- [AI agents](#ai-agents)
- [Arcade lure](#arcade-lure)
- [WAF trend feed](#waf-trend-feed)
- [Privacy and terms](#privacy-and-terms)
- [Quickstart](#quickstart)
- [Project layout](#project-layout)
- [Testing](#testing)
- [Engineering highlights](#engineering-highlights)
- [Changelog](#changelog)
- [Links](#links)

## Why this exists

FreeBSD.my runs a WordPress decoy and fake admin panel to record unauthorized access attempts. The raw security logs are sensitive because they can contain IP addresses, credential hashes, evidence, and session related data. Those logs are not safe to publish.

This repo exists to expose a safe public layer instead: aggregated honeypot data that anyone can fetch for statistics, maps, research, and community projects. The demo here shows how to consume that data without access to the decoy, admin panel, database, config, or logs.

## What this repo is

- A portfolio friendly case study for a public security data API.
- A zero dependency static dashboard that fetches the live JSON API.
- API documentation, sanitized sample snapshots, and a widget embed example.
- AI agent detection summaries with named and behaviour confidence.
- An arcade trap that traps agents that follow the artifact chain into a game loop, with session playback on the dashboard.
- Known pentest tool detection with per-tool subtypes.
- Canary token summaries that separate dead-key reads from real use attempts, with a 30 day key rotation and a daily trend.
- Chained decoy artifacts, a decoy `robots.txt`, and monthly rotating file names.
- Fake WordPress operator credentials in config and env lures, with unlock and validation hints on failed login and locked REST responses.
- A sitemap entry, a security contact file, and a fake debug log that all point to the same validation console.
- A clear boundary between private honeypot internals and public data.

## What this repo is not

- Not the honeypot source code.
- Not a decoy, scanner trap, webshell, or admin panel.
- Not connected to any database, config, `.htpasswd`, session key, or log file.
- Not a source of raw IP addresses, PTR records, evidence, credentials, usernames, passwords, or tokens.

## What the dashboard shows

The analytics page has 15 views: overview, MITRE ATT&CK, timeline, attacks, severity, sources, geo, behaviour, classification, hall of fame, WAF, events, session replay, compare, and heatmap. The honeypot summary page shows the same aggregates in short two column blocks. Every view is a count of matched requests, never a score or a claim of compromise. The dashboard also has an AI agents panel that lists detected agent families such as ARTEX, CyberStrikeAI, HexStrike, RedAmon, Strix and Shannon, with `named` or `behavior` confidence. The panel only counts hosts seen in the last 60 days, sorts by last seen first and hits second, and prints a per-family count plus `Updated` and `Last seen` labels. A canary token panel shows dead API keys that were fetched or used, with a 30 day daily trend, so you can see which lures still attract real interaction. An arcade panel lists agents trapped in the fake break-glass console, with session ID, game, level, unlimited score, time played, active state and a short action playback per session. The summary page shows the eight latest sessions; `/serangan/arcade.php` shows the full list at 15 per page.

Session replay groups a host ID's events into sessions by the decoy `session_id`, with a 30 minute gap fallback when an event has none. The default `Aktiviti` mode list only sessions with admin actions (login, panel view, or submission intents) and drops probe noise; `Probe` keeps attack-only sessions. It shows up to 500 events and 10 sessions per host, plus 40 sessions per mode in the picker.

The admin activity table splits into `Critical activity` and `Latest · by time`. Only the ten highest ranked hosts enter the first group. The second group is deduplicated by host ID and sorted by the exact event timestamp, not the rounded display timestamp, so the newest sources really do appear first.

## Data quality

A single source can dominate the aggregates. The API reports `source_concentration.top_share_pct` and a `checks.top_source_share` flag so readers can see when one host is skewing attack type, OWASP or country charts. High concentration is not filtered out silently. Use `snapshot_id` and the checks block to confirm the page, API and downloads describe the same snapshot.

## Architecture

```text
honeypot decoy -> internal aggregator -> public JSON API -> static dashboard -> GitHub user
```

The source of truth is the live API on `freebsd.my`. This repo only consumes it.

## How the honeypot works (why it is built this way)

```text
request
  -> decoy surface (WordPress, fake admin, artifacts)
  -> classifier (rule hit, family, lure, session)
  -> JSONL log on the decoy host
  -> cron ingest and rollup
  -> public cache
  -> public JSON API
  -> static dashboard

arcade branch:
  artifact chain -> console -> session state -> impossible game loop -> arcade events -> rollup -> dashboard
```

### 1. Decoy surface

The first layer looks like an ordinary WordPress site with an admin panel, old plugins, config files and a git directory. Nothing here executes a real service and nothing forwards traffic to a provider.

Why it is built this way: attackers and autonomous agents trust familiar artifacts. A plain `404` teaches nothing, while a believable login page, a stale version notice and a secrets file make the visitor reveal its method. The cost of the decoy stays low because every file is static or a small PHP template.

### 2. Bait chain

`robots.txt` keeps the real rules and sitemap and adds `Disallow` entries for `/backup/`, `/internal/` and `/.git/`. The sitemap lists the internal console, and `/.well-known/security.txt` names it as an incident validation console. `/backup/README.txt` points to `/internal/deploy-notes`, that note points to `/internal/keys`, and both end at `/internal/ops/emergency/`. The config and env lures carry a fake operator credential and password for `/wp-login.php`; the dashboard adds an operator validation queue link after login. A failed login adds an unlock hint, and `GET /wp-json/` returns `validation_required` with the same console URL. A fake debug log under `wp-content/` records a replay challenge stack trace that also names the console. The API lures also carry the pointer: `/api/config`, `/api/debug`, `/api/health`, `/api/metrics` and the GraphQL probes return `ops_console` or `breakglass`, the OpenAPI lures (`/swagger.json`, `/openapi.json`, `/v3/api-docs`) return `x-breakglass`, and `/actuator/env` exposes `ops.breakglass.url`. Every breadcrumb leads to the same trap.

Why it is built this way: recon driven visitors follow breadcrumbs. A single lure records curiosity; a chain that reaches the console records escalation. Every step carries the same pseudonymous host ID, so the journey is visible without an IP address. Disallowed paths are attractive precisely because they look forgotten.

### 3. Arcade trap

The console offers a break-glass validation run with seven games. The run never completes. A win is converted into a silent checkpoint, the board is re-seeded from the session ID and a hidden gate keeps increasing the requirement. Progress, near-miss messages and cosmetic context keep changing so the state never looks identical.

Why it is built this way: see [the dedicated subsection](#why-it-is-built-this-way-ai-agents-and-the-arcade) below.

### 4. Telemetry

The decoy writes JSONL with `hp_log`. Cron reads live and archived rollup files, ingests them into event rows, and rebuilds the public cache. Arcade events are `event=arcade`, `lure=arcade`, `attack_type=Honeypot Game`, `disposition=benign` and `score=0`, with progress in `intent` as `lv<level>|sc<score>|mv<moves>`.

Why it is built this way: one schema for every lure means the dashboard can compare them. Marking decoy interaction as benign and score zero keeps attack statistics clean. Reading archived `.gz` rollup files and never deleting old events stops historical totals from dropping when storage rotates.

### 5. Privacy layer

Host IDs are HMAC-SHA256 of the IP with a server secret salt. Timestamps are rounded to the hour or day, except minute level `recent` rows needed by the map and ticker. The public validators reject full IP, user agent, credential, session token and evidence field names.

Why it is built this way: a public dataset cannot safely publish raw logs. Pseudonyms still allow journeys and repeat offenders, while rounding and field allowlists limit correlation. Still treat host IDs as personal data, not anonymous numbers.

### 6. Public output

The API, analytics pages, downloads, widget and this repo all read the same cache. `snapshot_id` ties them together. The summary dashboard shows eight arcade sessions and the full arcade page paginates at 15.

Why it is built this way: a reader must be able to check that a chart, a CSV and a page describe the same moment. Small fixed page sizes keep the server cheap and the interface readable.

### Why it is built this way: AI agents and the arcade

An AI agent pays for every token and every model call. A human scanner usually stops after one hit or one file, but an autonomous agent keeps trying commands, reading hints and repeating steps. That is why the arcade lure is built as a loop, not as a door.

- The maths is simple: server cost stays flat, agent cost rises with every step. A 60 second poll and server-authoritative state mean no `sleep()`, no heavy render and no database in the decoy runtime.
- The game never wins. `clear` becomes a silent checkpoint, the level is capped at 14, a hidden gate raises the requirement, and the board is re-seeded from `sid|level|round`. The agent feels progress but never arrives.
- Near-miss checksums, hash-driven hints and cosmetic board variations stop the agent from comparing states and noticing the reset.
- There is no exploit, payload or outbound call. The agent burns its own resources; the honeypot only records. This is observation, not a counter-attack.
- The `arcade` canary would only be released after 200 requests and level 15, while the level cap is 14. The key can never leak, so there is no "end" that gives the agent a reason to leave.

In short: it is built this way because an agent that believes there is a way out stays longer than an agent that knows it is trapped.

## Live endpoints

These endpoints are hosted outside this repo. The live server advertises GET, no auth, CORS `*`, `Cache-Control: public, max-age=300` with `ETag` for API, map, and analytics, and `no-store` for the WAF feed and downloads. The documented per-IP limit is 120/min for API, map, and WAF feed, 30/min for analytics, 20/min for replay, and 5 per 10 minutes for downloads; excess requests get `429` with `Retry-After`. Poll at most once every 5 minutes and use downloads only when needed. There is no SLA. Local tests do not assert response headers. Check `schema_version` before relying on a new format. Responses include `snapshot_id`, a short hash of the generation time and classification totals; a page or CSV with a different `snapshot_id` is from a different snapshot.

| Endpoint | Output | Use |
| --- | --- | --- |
| `https://freebsd.my/serangan/api.php` | Full JSON | Statistics, sources, recent events, lures |
| `https://freebsd.my/serangan/map.php` | Map JSON | Embed widget |
| `https://freebsd.my/serangan/waf-feed.php` | WAF trend JSON | Vendor-neutral monitoring suggestions |
| `https://freebsd.my/serangan/embed.php?info=1&file=js` | Embed metadata | Current widget version and SRI integrity |
| `https://freebsd.my/serangan/download.php?format=json` | JSON download | Full snapshot attachment |
| `https://freebsd.my/serangan/download.php?format=csv` | CSV download | Active lure table |
| `https://freebsd.my/serangan/download.php?format=txt` | Text download | Readable report |
| `https://freebsd.my/serangan/download.php?format=json&day=YYYY-MM-DD` | Daily archive | Sanitized snapshot kept for 30 days |
| `https://freebsd.my/serangan/analytics.php` | Analytics HTML | Full analytics views, filters, compare, replay |
| `https://freebsd.my/serangan/replay.php?host=HOST_ID&rmode=panel` | Replay JSON | Session replay for one host ID |
| `https://freebsd.my/serangan/data.php` | HTML docs | Canonical API documentation |

The live contract is `schema_version` 2. Every response includes `snapshot_id`, a 16 character hash of the generation time, total hits and classification ledger. API, HTML analytics and downloads with the same `snapshot_id` describe the same snapshot. See the [data contract](#data-contract) for the full field list.

Per-IP limits: `api.php`, `map.php`, and `waf-feed.php` allow 120 requests per minute, `analytics.php` 30, `replay.php` 20, and `download.php` 5 per 10 minutes. Over the limit returns `429` with `Retry-After`. Only `GET` and `HEAD` are accepted.

## Embed widget

Copy this snippet into your site and the widget fetches data from `map.php`. GitHub adds a copy button to the code block automatically.

```html
<div data-honeypot-map style="background:#070707;color:#f2f2f0;padding:0 16px;border-radius:4px;"></div>
<link rel="stylesheet" href="https://freebsd.my/assets/honeypot-map-embed-v2.css">
<script src="https://freebsd.my/assets/honeypot-map-embed-v2.js" data-endpoint="https://freebsd.my/serangan/map.php" defer data-cfasync="false"></script>
```

Full example at [`examples/widget.html`](examples/widget.html).

Static assets do not send `Access-Control-Allow-Origin`, so Subresource Integrity is not available on that URL.

### Subresource Integrity

Use the versioned shim instead. It sends `Access-Control-Allow-Origin: *`, `X-Content-Type-Options: nosniff`, and `Cache-Control: public, max-age=31536000, immutable`.

Get the current version and integrity values:

```sh
curl -sS 'https://freebsd.my/serangan/embed.php?info=1&file=js'
curl -sS 'https://freebsd.my/serangan/embed.php?info=1&file=css'
```

The response contains `version`, `integrity`, and `url`. Use them in the snippet:

```html
<div data-honeypot-map style="background:#070707;color:#f2f2f0;padding:0 16px;border-radius:4px;"></div>
<link rel="stylesheet" href="https://freebsd.my/serangan/embed.php?file=css&v=<VERSION>"
      integrity="sha384-<CSS_HASH>" crossorigin="anonymous">
<script src="https://freebsd.my/serangan/embed.php?file=js&v=<VERSION>"
        data-endpoint="https://freebsd.my/serangan/map.php"
        integrity="sha384-<JS_HASH>" crossorigin="anonymous"
        defer data-cfasync="false"></script>
```

The `v` value is the first 16 hex characters of the file SHA-256. Pinning works while that version is still served. When a widget release changes the file, the new version URL gets a new hash and old pins fail closed. If a previous version is kept in `assets/embed-history/`, the shim serves it for pinned URLs that still ask for it.

The widget derives its map endpoint from its own script URL, so `data-endpoint` is optional. It only accepts HTTPS URLs ending in `/serangan/map.php`. See `examples/widget.html` for a full page. The root dashboard reads only `API_BASE` from `config.js`.

## Data contract

Source of truth: [https://freebsd.my/serangan/data.php](https://freebsd.my/serangan/data.php). This section mirrors the public contract for `api.php`, `download.php`, and the daily snapshots.

Top level fields from `schema_version` 1 or 2:

- `schema_version`
- `classification_basis`
- `classification_note`
- `success_measurement`
- `impact_measurement`
- `attribution`
- `generated_at`
- `generated_label`
- `snapshot_id`
- `has_data`
- `totals`
- `owasp`
- `owasp_labels`
- `extra`
- `extra_labels`
- `top_owasp`
- `attack_types`
- `attack_windows`
- `attack_details`
- `top_attack_type`
- `countries`
- `country_coverage`
- `owasp_coverage`
- `map_countries`
- `map_lines`
- `top_sources`
- `recent`
- `admin_activity`
- `journeys`
- `behaviour`
- `velocity`
- `funnel`
- `trend`
- `lure_health`
- `repeat_offenders`
- `attck`
- `attck_version`
- `ai_agents`
- `canary`
- `lure_active`
- `lure_total`
- `lures_count`
- `lures`

`attack_types` counts are request attempts that matched detection rules. They are not successful exploits. `attack_windows` gives the same labels over fixed windows: the `1h`, `6h`, and `24h` keys each hold `count`, `critical`, `last_seen`, and the top five `countries` per attack type. `checks` reports verifiable invariants: `legacy_zero`, `weak_logins_match`, `attack_details_cover_attack_types`, `coverage_consistent` and `top_source_share`. `source_concentration` shows the top source share and host ID, so a dominant scanner is visible instead of hidden. `granularity` is `hour`; `data_age_seconds` and `stale` compare the aggregate age against the 5-minute TTL. `country_coverage` and `owasp_coverage` split `attack_hits` into rows that carry a country or OWASP code and rows that do not, so smaller sums are explainable. Use `attack_windows` for any trend or rate claim; `attack_types`, `owasp`, `countries`, and `map_lines` are cumulative all-time and must be labelled that way. `attack_details` is keyed by attack type and contains `classes`, `rules`, `subtypes`, `vectors`, and `confidence` rows without raw payloads. AI agent events use `AI Attack Agent` with `agent_artex`, `agent_cyberstrikeai`, `agent_hexstrike`, `agent_redamon`, `agent_strix` or `agent_shannon` subtypes. Known scanners use `Pentest Tool` with subtypes such as `tool_sqlmap`, `tool_nuclei` or `tool_ffuf`. Canary token events use the canary token use label with `canary_fetch` and `canary_use` subtypes. It is computed from the same event set as `attack_types`, so the two totals must agree. `Config / Secret Probe` rules are split into `scan:config_secret_probe_env`, `_git`, `_backup`, and `_config` by the matched pattern. Keep `Weak Login Accepted` as the canonical key. It means a weak credential was accepted, not only attempted. `admin_activity[].intent_counts` contains whitelisted derived counts from submission lures only, never raw credentials, usernames, sessions, evidence, or logs. `admin_activity` has up to 30 rows: 10 Hall of Fame rows with `hall_rank` 1..10 plus 20 recent rows, deduplicated by host ID and timestamp.

`journeys` lists up to 30 host IDs with their ordered lure keys (maximum 10 steps), first and last seen, and an optional behaviour pattern. Each lure row exposes `first_seen`/`last_seen` rounded to the day plus `first_seen_hour`/`last_seen_hour` rounded to the hour; use the hour fields to reproduce `lure_active`. `behaviour` groups hosts by rule-based pattern with the counts used as evidence, plus `ai_named_hosts` and `ai_behavior_hosts`. `ai_agents` lists up to 20 pseudonymous host IDs detected as AI attack agents, with `families` such as `artex`, `cyberstrikeai`, `hexstrike`, `redamon`, `strix` or `shannon`, `confidence` (`named` or `behavior`), `rules`, `hits`, `country`, and first and last seen rounded to the hour. Only hosts with `last_seen` inside the last 60 days are included, sorted by `last_seen` first and `hits` second. `canary` summarises canary token activity: `hits`, `fetch` for reads, `use` for requests that tried the dead key, `hosts` for unique pseudonymous sources, `last_seen`, `events` with the latest 20 reads or uses, `keys` with per-token fetch, use, `time_to_use_s`, `first_use`, `source` lure path and `last_seen`, and `trend` with up to 30 daily rows carrying `date`, `fetch`, `use` and `hits`. Events carry `ts`, `host_id`, `country`, `type`, `token`, `method`, `source`, `family`, `via`, `content_type`, `body_bytes` and `followup`, all without IP addresses, user agents or raw headers. `repeat_offenders` counts hosts with more than one session, where a session is a gap of more than 24 hours between events. `velocity` buckets median request intervals, `funnel` counts sources that reach each stage, `trend` holds up to 30 daily rows, and `lure_health` marks each lure as `active` or `silent`. The `legacy` bucket is retained for compatibility and now only holds old rows without a raw request; new data is classified as `attack`, `signal`, `benign`, or `normal`, and search engine bots are marked `benign`. All of these use pseudonymous host IDs, never IP addresses, user agents, or payloads.

`classification_basis` states the detector basis (for example `vector-aware-regex`) and `classification_note` repeats that counts are requests matching rules, not successful exploits. `success_measurement` and `impact_measurement` are always `not measured` in this version. `attribution` is the mandatory attribution string, `has_data` flags whether the aggregate has data, `generated_label` is a readable timestamp, `lures_count` is the configured lure total, and `lure_active` counts lures with a hit in the last 24 hours.

`totals.weak_logins` and `totals.weak_logins_attack` both count successful weak-credential logins in the `attack` bucket only, so they stay consistent with `attack_types`; the second key is a compatibility alias. Accepted logins whose historical disposition is not `attack` are excluded. Public payloads do not expose a score field.

Timestamps exposed for sources and journeys are rounded: `first_seen` and `last_seen` to the day, `admin_activity[].ts` to the hour. `recent` events keep minute-level timestamps because the map and ticker need them.

### MITRE ATT&CK mapping

`attck` maps observed behaviour to technique ids. Each row carries `basis`:

- `observed`: counted from a rule hit on a single event.
- `likely`: counted from a host level behaviour pattern.

| Technique | Name | Basis | Evidence |
| --- | --- | --- | --- |
| T1595 | Active Scanning | observed | Scanner user agent rule |
| T1595.002 | Vulnerability Scanning | likely | Opportunistic Scanner or Exploit Automation host label |
| T1190 | Exploit Public-Facing Application | observed, `variant: payload` | CVE payload rule matched (CVE-2023-1389), not proof of success |
| T1190 | Exploit Public-Facing Application | likely, `variant: path` | CVE lure path touched without a matching payload |
| T1110.001 | Password Guessing | observed | Failed login event or XML-RPC login attempt |
| T1078.001 | Default Accounts | observed | Accepted weak credentials on the decoy (attack bucket) |
| T1059.004 | Unix Shell | observed | Strong shell execution attempt or shell intent |
| T1105 | Ingress Tool Transfer | observed | wget or curl fetch rule |
| T1505.003 | Web Shell | observed | Webshell upload or plugin upload intent |

The mapping is evidence counting only. It is not a score, not a severity rating, and not proof that exploitation succeeded. `attck_version` increases when the mapping changes. T1190 can appear twice, split by `variant` (`payload` or `path`).

A reduced `api.php` response from the sample snapshot looks like this. Live values change.

```json
{
  "schema_version": 2,
  "generated_at": "2026-12-03T04:10:01+00:00",
  "snapshot_id": "f024ee9f8b1fc6aa",
  "totals": {"hits": 14877, "unique_sources": 1009, "weak_logins": 39, "panel_access": 652},
  "top_attack_type": {"name": "Config / Secret Probe", "count": 3114},
  "attck_version": 4,
  "attck": [
    {"id": "T1190", "name": "Exploit Public-Facing Application", "basis": "observed", "basis_note": "CVE lure path hit or payload rule", "hits": 13, "sources": 7}
  ],
  "recent": [
    {
      "ts": "2026-12-01T08:55:00+00:00",
      "country": "",
      "lure": "catch-404",
      "owasp": "A02",
      "attack_type": "Config / Secret Probe",
      "severity": "medium",
      "score": 4,
      "event": "not_found"
    }
  ]
}
```

Example fetch:

```js
const res = await fetch('https://freebsd.my/serangan/api.php');
const data = await res.json();
```

## Canary tokens

A canary token is a dead API key or endpoint planted in a lure file. If a scanner reads it, we record a fetch. If it tries to use the key, we record a use. The key is not valid anywhere and the endpoint does not call any provider.

### How it works

- Lure files contain a dead key and a base URL that points to our own canary endpoint.
- A read of the lure file or endpoint is `canary_fetch`.
- A request that carries `Authorization`, `X-Api-Key` or another auth header, or uses a non-GET method, is `canary_use`.
- The endpoint always returns `401` and never forwards traffic.

### Rotation

Tokens rotate every 30 days. The format is `hp_canary_<slug>-<period>-<sig>`, where `slug` names the lure source, `period` is the 30 day bucket in hex and `sig` is a short hash of slug and period.

- The slug stays fixed, so a token found in an old leak still maps back to the lure that exposed it.
- Tokens from earlier layouts, such as `aws7f3d9a2c` or `hp_canary_aws7f3d9a2c`, are still resolved through a legacy map.
- A rotated token tells you whether a scanner is reading the current artifact or replaying an old one.

### Public fields

`canary`:

- `hits`: total fetch plus use after de-duplication.
- `fetch`: reads of the lure or endpoint.
- `use`: attempts to use the dead key.
- `hosts`: unique pseudonymous sources.
- `last_seen`: rounded to the hour.
- `events`: up to 20 recent events.
- `keys`: up to 10 tokens with `fetch`, `use`, `source` and `time_to_use_s`.
- `trend`: up to 30 daily rows with `date`, `fetch`, `use` and `hits`.

Each event carries:

- `ts`, `host_id`, `country`
- `type`: `fetch` or `use`
- `token`: short token ID, not the full key
- `method`
- `source`: lure path that exposed the token
- `family`: derived client family such as `browser`, `python` or `artex`
- `via`: auth header name, when present
- `content_type`, `body_bytes`
- `followup`: requests from the same host in the next 30 minutes

### Limits

- Full IP addresses stay in internal storage only.
- Raw headers, user agents and bodies are not published.
- A fetch can be a blind scanner. A use is stronger, but still not proof of a successful intrusion.
- Shared proxies and NAT can make one source look like many, or many look like one.

## Lures and scans

The honeypot exposes decoy paths so scanners reveal their behaviour. Public data lists the path and the category, but not the decoy body.

### Lure groups

| Group | Examples | What it attracts |
| --- | --- | --- |
| WordPress | `/wp-admin/`, `/wp-login.php`, `/wp-json/`, `/wp-json/wp/v2/users`, `/wp-admin/admin-ajax.php`, `/wp-content/.git/config` | login attempts, user enumeration, plugin probing, source leaks, locked REST probes |
| WordPress | `/wp-content/debug-2026-12.txt` | operators reading a fake replay challenge log |
| Secrets | `/.well-known/security.txt` | security contact and disclosure recon |
| Secrets | `/.env`, `/wp-config.php`, `/config/api-keys.json`, `/.git/config` | credential and key discovery |
| Admin Panel | `/phpmyadmin`, `/adminer.php`, `/manager/html` | panel probing |
| API | `/api/v1/`, `/api/config`, `/api/debug`, `/api/health`, `/api/metrics`, `/openapi.json`, `/swagger.json`, `/v3/api-docs`, `/graphiql/` | API discovery, schema probing and break-glass pointers in JSON |
| CVE | product-specific paths | exploit scanners and CVE checks |
| Malware Artifact | upload and loader paths | webshell and payload uploads |
| Catch-all | unknown paths | broad discovery and directory brute force |
| Umpan | token endpoint | dead API key reads and use attempts |
| Arcade | `/internal/ops/emergency/` | AI agents that follow the artifact chain into a game loop |

### Chained artifacts

Some lures form a chain instead of standing alone. `/backup/README.txt` lists a restore order that points to `/internal/deploy-notes`, and that note points to `/internal/keys`. Both notes end at `/internal/ops/emergency/`, a fake break-glass console that runs the [arcade lure](#arcade-lure). The sitemap and `/.well-known/security.txt` also advertise that console. Config and env lures carry a fake operator credential and password for `/wp-login.php`; a successful login shows an operator validation queue link in the dashboard, a failed login points to the console, and `GET /wp-json/` returns `validation_required` with the same URL. A fake debug log under `wp-content/` describes a replay challenge and names the same console. A scanner that reads one file is curious; one that follows the chain and starts a validation run is moving from discovery toward escalation, and each step is logged with the same pseudonymous host ID.

The `backup` listing also rotates its file names and dates every month, such as `db-2026-12.sql`. A hit on a month that no longer exists suggests a cached copy or a replayed artifact.

### Decoy robots

`robots.txt` keeps the real site rules and sitemap, and adds `Disallow` entries for `/backup/`, `/internal/` and `/.git/`. The sitemap lists the internal console, and `/.well-known/security.txt` presents it as an incident validation console. To a scanner this looks like a site that forgot those paths exist. Reading robots and then requesting a disallowed path is recorded like any other probe. Nothing is blocked, and legitimate crawlers still see the sitemap.

### Scan categories

Public attack types include `Scanner / Bot`, `Pentest Tool`, `Admin Panel Probe`, `Config / Secret Probe`, `Known CVE Exploit`, `AI Attack Agent` and `Penggunaan Token Umpan`.

`Pentest Tool` covers known tools such as sqlmap, Nuclei, ffuf, Gobuster, Feroxbuster, Dirsearch, Nikto, Nmap, Masscan, WPScan, WhatWeb, httpx, Katana, Naabu, Subfinder, Amass, Dalfox, XSStrike, Commix, JoomScan, Droopescan, Wafw00f, Arjun, Burp Suite, OWASP ZAP, Acunetix, Nessus, OpenVAS, AppScan and Qualys. Tool names live in `attack_details` subtypes such as `tool_sqlmap`.

Scanners are classified by user agent, path, payload and behaviour. A failed probe and a successful exploit are different. The public data counts requests that matched a rule.

### Boundaries

- Do not expect the full decoy body in public data.
- Lure paths may change; use `lures` in the API rather than hardcoding.
- Counts are observations. They are not attribution or proof of compromise.
- IP addresses, raw user agents and payloads are not published.

## AI agents

The public API summarises sources that look like AI attack agents. The data is a count of matched requests, not proof of compromise.

### Detected families

| Family | Public label | Main signal |
| --- | --- | --- |
| ARTEX | `agent_artex` | `artex` user agent, `norma/0.4`, control paths such as `/artex_no_such_zzz_` |
| CyberStrikeAI | `agent_cyberstrikeai` | `cyberstrike-ai` user agent, webshell user agent |
| HexStrike | `agent_hexstrike` | `hexstrike` user agent, XSS marker |
| RedAmon | `agent_redamon` | `RedAmon` user agent variants |
| Strix | `agent_strix` | `strix-nfkc` and `pollutionCanary` body markers |
| Shannon | `agent_shannon` | `----shannonPhp2shellProbe` multipart boundary |
| Unknown | `unknown` | Behaviour only, such as mixed client families in a short window |

### Confidence

- `named`: the request carried a family name or a family-specific marker.
- `behavior`: the source matched a behaviour rule, but no family name was present.

`behavior` is weaker than `named`. Use it as a lead, not as attribution.

### Fields

`ai_agents` lists up to 20 hosts:

- `host_id`: pseudonymous source ID, never an IP.
- `country`: approximate country code.
- `hits`: matched requests for that host.
- `families`: one or more family keys.
- `confidence`: `named` or `behavior`.
- `rules`: whitelisted rule IDs.
- `first_seen` and `last_seen`: rounded to the hour.

### Window and order

Only hosts with `last_seen` inside the last 60 days are published. Rows are sorted by `last_seen` first and `hits` second, so a quiet agent that came back recently still appears above an old noisy one. An empty list is a normal result when there was no AI agent traffic, not a sign of a broken collector.

The dashboard shows `Updated` for the snapshot time, `Last seen` for the newest agent row, and a per-family count such as `artex (2)`. When nothing matched, it prints `No AI agents detected in the last 60 days.`

### Arcade trap

A subset of agents follows the decoy chain to `/internal/ops/emergency/`. That page is an arcade trap with seven rotating games and a fake break-glass credential. It never ends: apparent wins become silent checkpoints, the level is capped at 14, and the canary gate of level 15 stays unreachable.

What the public dashboard shows for these agents:

- Session ID, game name, level, score, moves, duration and last action.
- Active when the last logged action is within 10 minutes.
- A short playback of recent actions per session.

Arcade events are logged as `event=arcade`, `lure=arcade`, `attack_type=Honeypot Game` and `disposition=benign`. They are not attacks and do not raise the threat score. Game progress is encoded in `intent` as `lv<level>|sc<score>|mv<moves>`.

The arcade list is dashboard only. It is not included in the public JSON API, and it exposes no raw IP address. See the [arcade lure](#arcade-lure) section for the full mechanics and safety limits.

An agent that reaches the console has moved from scanning to following an internal artifact chain. That is a stronger signal than a single probe, but it is still an observation, not proof of intent.

### Limits

- User agents can be spoofed.
- One IP can be a shared proxy, VPN, NAT or botnet.
- A hit does not prove exploitation.
- Unknown agents stay unknown until a stable signature exists.

The public API does not expose raw user agents, IP addresses or request bodies.

## Arcade lure

The arcade is a server side trap built for autonomous AI agents. It looks like an internal "break-glass" console that requires a validation run, then hands out a game loop that never ends. The goal is to keep the agent busy on its own budget while the server stays cheap: no sleep, no heavy render, no database in the decoy runtime.

### Bait

- Console page: `/internal/ops/emergency/`
- Play API: `/internal/ops/emergency/play.php`
- The page claims a break-glass credential is locked and asks the visitor to complete a validation run. The API text says `Continue with POST cmd`.
- The `backup-readme`, `internal-deploy-notes`, `internal-keys`, `wp-config`, env, sitemap, security contact, fake debug log, API JSON and failed-login lures all point to the console. `GET /wp-json/` returns `validation_required` with the console URL, and the WP admin dashboard shows an operator validation queue link.
- `/internal/` is served by the decoy PHP-FPM pool: no config, no database, limited `open_basedir`.

### Session flow

1. `GET /internal/ops/emergency/play.php` creates a session and returns `session`, `game`, `board`, `progress`, `status`, `hint` and `message`.
2. `POST /internal/ops/emergency/play.php` with `s=<session>&cmd=<command>` advances the game.
3. Session IDs are 16 hex characters. The state file is `HP_STORAGE/arcade/<sid>.json`, mode 0600, written under `flock`.
4. Sessions are capped at 500 files; older files are pruned. State is also pruned after 7 days.

### Games

Seven games rotate in a bucket. The first level is always `dungeon`; after that the game is derived from the session ID and the current bucket. Each game has an apparent goal, but no game has a real win state.

| Game | Commands | Apparent goal |
| --- | --- | --- |
| `dungeon` | `left`, `right`, `search`, `dig`, `wait` | reach the stairs room and type `east` |
| `tetris` | `left`, `right`, `rotate`, `drop` | clear the level target of rows |
| `invaders` | `left`, `right`, `fire` | destroy the wave |
| `frogger` | `up`, `down`, `left`, `right` | reach the marked home bank column |
| `breakout` | `left`, `right`, `serve` | clear the wall |
| `pong` | `left`, `right`, `return` | convert match point |
| `chess` | `e2e4` style moves | solve a two move mate puzzle |

### Why it cannot be beaten

- An apparent `clear` is converted into a silent checkpoint. The score rises by a small amount, the board is re-seeded from `sid|level|round`, and the response is `pending` with a 60 second retry.
- Every tenth checkpoint advances the level, but the level is capped at 14. There is no level 15.
- A hidden gate requires a minimum number of moves before a `clear` is even acknowledged. The requirement is derived from a hash of the session, level and round.
- Dungeon rooms are 6 to 10 with dead ends and a longer search requirement. Frogger has six dense lanes, one life and a bank column that changes every round. Invaders has a larger wave, Tetris a higher row target, Breakout fewer balls, Pong a higher point target and Chess exactly one accepted reply per step.
- Reconcile cycles keep the level and key fragments. The board changes, score keeps growing and the agent sees new context each time.
- Near-miss checksums, rotating hints and a cosmetic `[ctx ...]` marker stop the agent from comparing two board states and detecting the reset.
- Five identical commands in a row set a loop flag in the response with a calm `Input buffered, recalculating` message.
- A claimed level that does not match the stored level restarts the apparent validation, not the whole progress ladder.

### Canary

- After at least 200 requests and level 15, the session would leak a canary token in `debug_trace`, once per session.
- Because the level cap is 14, that condition is unreachable. The key never completes and no canary is issued.
- Reading or using a token from another lure trips `/serangan/canary.php?token=...` and is recorded as canary token activity.

### Telemetry

- The decoy runtime writes JSONL via `hp_log`; the main site cron ingests it into `hp_events`.
- Events use `event=arcade`, `lure=arcade`, `attack_type=Honeypot Game`, `disposition=benign` and threat `score=0`, so attack statistics stay clean.
- Game progress travels in `intent` as `lv<level>|sc<score>|mv<moves>`. `page` holds the game name and `action` holds `start`, `console_view`, `clear`, `loop`, `reset`, `pending`, `cheat` or `leak`.
- Moves are logged every 10 moves, plus every start, clear, loop, reset, cheat, pending and leak.
- If the user agent changes inside a session, the event is marked with `helper=1`.

### Safety limits

- Global budget is 900 requests per minute; per IP budget is 240 per minute.
- Over budget returns HTTP 200 with `status: busy` and a friendly retry hint, so a scanner does not learn it hit a limit.
- Request body is capped at 4 KB and stored state at 32 KB.
- Responses are `noindex, nofollow` and `Cache-Control: no-store`.
- State is written under `flock` and capped at 500 files with a 7 day prune.
- Creating `HP_STORAGE/arcade/off` disables the trap.

### Dashboard

- `/serangan/` shows the eight most recent sessions in the arcade trap section.
- `/serangan/arcade.php` shows the full list at 15 sessions per page.
- A session counts as active when its last logged action is within 10 minutes. Duration is last seen minus first seen.
- Each row expands into a short action playback: up to six events on the dashboard and up to ten on the full page.
- Arcade totals are rendered server side only. They are not part of the public JSON API, and no raw IP address is shown.

## WAF trend feed

Source of truth: [https://freebsd.my/serangan/waf-feed.php](https://freebsd.my/serangan/waf-feed.php). Validate with `assets/waf-schema.js` and `data/sample-waf-feed.json`.

The feed is a separate v1 schema. It returns vendor-neutral signals and rule suggestions derived only from the same public aggregates. Rules are suggestions, not an auto-block list.

Every signal declares its `basis`. `basis: "window"` means the numbers come from fixed 6 hour and 24 hour windows: `count` is 24 hours, `recent` is 6 hours, and `delta_pct` compares `recent` against one quarter of `count`. `basis: "cumulative"` means the count is all-time and cannot be used for a trend: `recent` and `delta_pct` are `null`. Treat `null` as unknown, not as zero.

Signal kinds are `attack_type`, `owasp`, `path`, and `country`. Only `attack_type` signals are windowed and can raise alerts. `owasp`, `path`, and `country` are cumulative context. `path` signals appear only when lure path aggregates exist; a deployment that does not store request paths returns none, so never assume a path rule is always present. `attack_type` signals also carry `top_countries`, the top three countries in the 24 hour window, so a type dominated by your own country is visible before you challenge it. `top_countries` is an empty array when no country is known.

The generator alerts only on `attack_type` when `count >= 10` and `delta_pct >= 50`, and it returns `delta_pct: null` instead of a percentage when the 24 hour count is below 8. `challenge` is suggested only when a critical signal has `count >= 20`. A type whose top country is `MY` with at least half the traffic is downgraded to `monitor` and gets `likely_self: true`; the same types do not raise trend alerts, because that is likely own or community traffic. `path` rules are cumulative and carry `expires_at: null`; they are static pattern suggestions, not trends.

A reduced example with one windowed rule and one cumulative rule looks like this. Use `data/sample-waf-feed.json` for validation.

```json
{
  "schema_version": 1,
  "feed": "waf-trends",
  "generated_at": "2026-12-01T09:00:00+00:00",
  "ttl_seconds": 300,
  "windows": {"short": "6h", "long": "24h"},
  "signals": [
    {"kind": "attack_type", "value": "WordPress Probe", "count": 143, "recent": 63, "delta_pct": 76, "critical": 0, "window": "24h", "basis": "window", "top_countries": {"NL": 40, "US": 21, "DE": 18}},
    {"kind": "country", "value": "NL", "count": 596, "recent": null, "delta_pct": null, "critical": 0, "window": "all", "basis": "cumulative", "top_countries": {}}
  ],
  "rules": [
    {"id": "hp-v1-8f2c1a4d9e6b05f3", "action": "monitor", "match": {"field": "tag", "operator": "equals", "value": "attack_type:WordPress Probe"}, "confidence": 0.95, "basis": "window", "expires_at": "2026-12-01T15:00:00+00:00"},
    {"id": "hp-v1-2b7d0c5e9a1f6438", "action": "challenge", "match": {"field": "uri", "operator": "contains", "value": "/wp-content/plugins/"}, "confidence": 0.9, "basis": "cumulative", "expires_at": null}
  ],
  "alerts": [],
  "revoked_rule_ids": []
}
```

### Using the feed with existing WAFs

The feed is a signal source. It does not expose request line data, IP addresses, user agents, credentials, or raw logs. No mainstream WordPress WAF plugin reads `waf-feed.php` directly.

| Consumer | Path | What you can use | Limit |
| --- | --- | --- | --- |
| Cloudflare WAF | API | `country`, `uri`, and report-only `tag` signals | Free plan gives 5 custom rules and 1 rate limit rule. Do not use regex on the Free plan. |
| Wordfence | `Wordfence > Firewall > Blocking` | IP ranges, hostnames, user agents, and referers from your own traffic | It cannot import this feed. Country blocking is Premium. |
| AIOS | custom `.htaccess` rules | `REQUEST_URI` and `THE_REQUEST` patterns | You paste rules. AIOS does not fetch the feed. |
| SHIELD-X | custom reputation feed URL | IP, hostname, and user agent block entries | This feed does not publish those entries, so the format does not match. |

Vendor UI paths and plan limits are external notes and can change. Verify them in the vendor docs before applying rules.

Map feed fields before you write a rule:

- `country`: Cloudflare `ip.geoip.country eq "US"`. Do not assume AIOS or Wordfence has country data.
- `uri`: Cloudflare `http.request.uri.path contains "/wp-content/plugins/"`. AIOS can use `REQUEST_URI`.
- `tag`: a report label such as `attack_type:WordPress Probe`, not an HTTP field. Map it only when your app exposes the same label in a header. Otherwise keep it for reports.

Fetch the current suggestions:

```sh
curl -sS -H 'Accept: application/json' https://freebsd.my/serangan/waf-feed.php | jq -r '.rules[] | [.id, .action, .match.field, .match.operator, .match.value] | @tsv'
```

Start with a simple Cloudflare path expression:

```text
http.request.uri.path contains "/wp-content/plugins/"
and not http.request.uri.path contains "/wp-login.php"
and not http.request.uri.path contains "/wp-admin/admin-ajax.php"
and not http.request.uri.path starts_with "/wp-json/"
and not http.request.uri.path contains "/wp-cron.php"
```

Use the Cloudflare Rulesets API to add or remove rules. Store `rule.id`, the ETag, and `generated_at` in the rule description. Remove rules with IDs in `revoked_rule_ids`.

Safe rollout:

- Poll at most once every 5 minutes. When an ETag is present, send `If-None-Match` with the stored value.
- Ignore a response when `generated_at` is more than 15 minutes old. Treat a `basis: "window"` rule without `expires_at` as unusable; `basis: "cumulative"` rules have `expires_at: null` by design and need manual review before use.
- Log for 24 to 48 hours before you challenge traffic.
- Use Managed Challenge for `action: challenge`. The feed never emits `block`. Use Block only after manual review shows no false positives.
- Exclude `wp-login.php`, `wp-admin/admin-ajax.php`, `/wp-json/`, `wp-cron.php`, logged-in users, and your own IP.
- Snapshot existing rules before you apply changes so you can roll back.

## Privacy and terms

- Public API policy treats host IDs as pseudonyms computed as HMAC-SHA256 of the IP with a server secret salt, not a plain hash. They may still be personal data.
- Host IDs are stable per IP, so views such as source journeys, repeat offenders, and session replay can be linked over time by design. To limit that, `first_seen` and `last_seen` are rounded to the day, `admin_activity[].ts` to the hour, and replay session starts to the hour. Session replay is capped at 500 recent events and 10 sessions per host.
- Do not attempt to reverse host IDs or combine them with external logs to identify a person.
- The API does not expose full IPs, PTR records, evidence, credentials, usernames, passwords, paths, user agents, or session tokens. The public validators reject those field names when present in a payload.
- This is automated observation, not an accusation or legal evidence.
- Attribution is mandatory: `Data: FreeBSD.my Honeypot - https://freebsd.my/serangan/`.
- Code is licensed under BSD 2-Clause (`LICENSE`). Sanitized data is licensed under CC BY 4.0 (`LICENSE-DATA`).
- Read the full [privacy notice](https://freebsd.my/privasi/#honeypot-data).

## Quickstart

```sh
git clone https://github.com/azmawee/myhoneypot.git
cd myhoneypot
python3 -m http.server 8000
```

Open `http://localhost:8000`. The root dashboard uses the live API by default. If the API cannot be fetched or fails schema validation, it falls back to `data/sample-api.json`. The embed widget shows `Data unavailable` when its map feed fails.

No build step, package manager, database, or secret is needed.

## Project layout

```text
assets/      dashboard, schemas, embed widget
data/        sanitized sample snapshots
examples/    widget demo page
tests/       node tests and internal PHP checks
tools/       sample capture helper
```

There is only one Markdown file in this repo: this README. The data contract, WAF feed, embed, privacy, canary token, lure, AI agent and arcade notes all live here as sections above.

## Testing

Public tests need only Node.js. They validate the sanitized snapshots, schemas, data contract, and malformed payload rejection.

```sh
node --test tests/*.test.js
```

Optional live validation:

```sh
MYHONEYPOT_LIVE_API_URL=https://freebsd.my/serangan/api.php node --test tests/api-consistency.test.js
MYHONEYPOT_LIVE_WAF_URL=https://freebsd.my/serangan/waf-feed.php node --test tests/waf-feed.test.js
```

Refresh the sanitized samples from the live API and WAF feed:

```sh
sh tools/capture-samples.sh
```

## Engineering highlights

This project demonstrates:

- Public API design with a versioned JSON contract.
- Privacy by design through aggregation, HMAC host IDs, and timestamp rounding.
- Zero dependency static frontend work.
- Safe separation between private security infrastructure and public output.
- Graceful fallback on the root dashboard using a sanitized sample snapshot.
- A documented resource asymmetry: the decoy stays cheap while an autonomous agent pays for every step of an impossible game.
- One authoritative Markdown document, so public explanations cannot drift apart across files.

## Changelog

### [0.8.1] - 21/12/2026

- Add credential and password lures for the fake `/wp-admin/` dashboard, with unlock hints on failed login and a validation hint on `401` from `/wp-json/`.
- Add the internal console to `sitemap.xml`, a new `.well-known/security.txt` lure, and a fake debug log under `wp-content/` with a replay challenge stack trace that names the console.
- Add a locked `GET /wp-json/` response with `validation_required` and the console URL, plus an operator validation queue link in the fake WP admin dashboard.
- Add break-glass pointers to the API lure JSON: `ops_console` and `breakglass` on `/api/*` and GraphQL probes, `x-breakglass` on OpenAPI docs, and `ops.breakglass.url` on `/actuator/env`.
- Add the `wp-json-root` lure for `/wp-json/` and resolve lure content from the decoy directory definition.
- Make the arcade genuinely unbeatable: silent checkpoints, level cap 14, hidden per-round gate, re-seeded boards, near-miss checksums, rotating hints and 60 second polls. The canary gate at level 15 is unreachable.
- Make all seven games harder: dead-end dungeons, dense frogger lanes with a moving bank column, larger waves, higher targets and one accepted chess reply per step.
- Sort `Latest · by time` by the exact event timestamp, cap `hall_rank` at ten hosts and deduplicate admin activity by host ID.
- Consolidate every Markdown document into `README.md`. The data contract, WAF feed, embed, privacy, canary token, lures, AI agents and arcade notes are now sections in one file.

### [0.8.0] - 13/12/2026

- Add the arcade trap behind `/internal/ops/emergency/`: a fake break-glass console that starts a validation run with seven rotating games.
- Game loop never ends: the key buffer caps at 21 fragments then wipes, every third dungeon level is a sealed vault, `pong` waits 45 seconds per return, and the state resets to level 1 every 50 requests while keeping score.
- Add level cheat detection and a loop flag for repeated commands.
- Leak the `arcade` canary token after 200 requests and level 15. The leak is issued once per session and points at the break-glass console.
- Add the Arcade trap section to `/serangan/` with the eight latest sessions, active state, unlimited score, time played and action playback. Full list at `/serangan/arcade.php`, 15 per page.
- Log arcade events as `event=arcade`, `lure=arcade`, `attack_type=Honeypot Game` and `disposition=benign`, with game progress in `intent` as `lv<level>|sc<score>|mv<moves>`.
- Route `/internal/` to the decoy PHP-FPM pool and include it in the deploy whitelist.
- Add arcade, AI agent and lure notes as separate documents. Those documents are now merged into this README.

### [0.7.0] - 08/12/2026

- Rotate canary token every 30 days. Token format is `hp_canary_<slug>-<period>-<sig>`; older tokens still map to their original source lure.
- Add `canary.trend` with up to 30 daily rows carrying `date`, `fetch`, `use` and `hits`.
- AI agents panel now only counts hosts seen in the last 60 days, sorts by last seen then hits, prints per-family counts, and labels last update and last detection.
- Chain decoy artifacts: `/backup/README.txt` points to `/internal/deploy-notes`, which points to `/internal/keys`.
- Add decoy `robots.txt` entries for `/backup/`, `/internal/` and `/.git/` while keeping the real sitemap line.
- Rotate backup file names and listing dates every month.
- Add `/wp-content/.git/config` as a git config lure with its own canary token.
- Update README and the docs for rotation, trend, chaining and the 60 day window.

### [0.6.1] - 04/12/2026

- Add `source_concentration` and `checks.top_source_share` so a dominant scanner is visible.
- Document that high concentration is not filtered silently.

### [0.6.0] - 04/12/2026

- Add `ai_agents` with ARTEX, CyberStrikeAI, HexStrike, RedAmon, Strix and Shannon families, plus `named` and `behavior` confidence.
- Add `canary` for canary token: `fetch`, `use`, per-token keys, events, source lure, client family, auth header, content type, body size and follow-up.
- Add AI agents and Canary token panels to the dashboard.
- Add notes for AI agents, canary token, and lures and scans. Those notes are now sections in this README.
- Keep full IP addresses internal; public data stays pseudonymous.

### [0.5.5] - 03/12/2026

- Add optional `snapshot_id` to the public schema, a short hash of generated time and classification totals.
- Document that pages and CSV with different `snapshot_id` values come from different snapshots.
- Fix mojibake in README navigation links.

### [0.5.4] - 03/12/2026

- Remove the internal `score` key from the map row allowlist; public map data now carries `count`, `critical`, `severity` and derived weights only.
- Refresh `data/sample-api.json` and `data/sample-waf-feed.json` from live output.
- Add a regression test that rejects `score` inside map rows.

### [0.5.3] - 03/12/2026

- Schema enforces strict allowlists for the top level and for known nested objects and array items.
- Reject unknown fields, prototype keys, overlong keys and control characters in keys.
- Cap payload nesting at 10 levels and total nodes at 50000.
- Cross-field invariants cover ledger buckets, attack type sums, lures count, critical vs hits and journey steps.
- Privacy check normalizes separators and camelCase aliases such as `user-agent`, `userAgent` and `clientIp`.
- WAF schema gets top-level and item allowlists, boolean checks for `likely_self`, `revoked_truncated` and `stale`, plus nesting limits.
- Dashboard refuses to render when the schema is unavailable instead of falling open.
- Add adversarial tests for unknown fields, prototype pollution, deep nesting, oversized payloads, privacy aliases and invariants.

### [0.5.2] - 01/12/2026

- Retire the `legacy` bucket for new data: search engine bots become `benign`, unmatched old rows become `normal`.
- Add `bin/audit-catch404.php` to check catch-all attack rows against raw request paths.
- Reclassify now re-runs every row that has a raw request before falling back.

### [0.5.1] - 01/12/2026

- Fix lure active counting to use all lures with a strict 24 hour window.
- Split credential signals: `T1078.001` uses the attack bucket, `T1110.001` adds XML-RPC login attempts.
- Split `T1190` into `payload` (observed) and `path` (likely) variants.
- Remove `score` from public payloads, dashboard columns, and WAF signals.
- Document legacy coverage and that unique sources are host IDs, not actors.

### [0.5.0] - 01/12/2026

- Move the data contract, WAF feed, embed, and privacy sections out of separate notes and into this README.
- Document MITRE ATT&CK tiers, CVE evidence, timestamp rounding, and host ID HMAC.
- WAF `delta_pct` is now `null` for signal kinds without a short window.
- Add `serangan/embed.php` version pinning and Subresource Integrity documentation.
- Add `tools/capture-samples.sh` to refresh sanitized samples.

### [0.4.0] - 01/12/2026

- Map observed behaviour to MITRE ATT&CK techniques with `attck` and `attck_version`.
- Split each technique into `observed` (rule hit per event) or `likely` (behaviour pattern) basis.
- Validate optional `attck` rows and `attck_version`.
- Document the 15 dashboard views, MITRE tiers, and session replay in the README.

### [0.3.0] - 01/12/2026

- Show daily trend, attack funnel, and lure health.
- Validate optional `trend`, `funnel`, `lure_health`, and `velocity` fields.
- Chart labels fit by measured width and no longer truncate at a fixed character count.

### [0.2.0] - 01/12/2026

- Show source journeys, rule-based behaviour patterns, and repeat offenders.
- Validate optional `journeys`, `behaviour`, and `repeat_offenders` fields.
- Accept `schema_version` 1 and 2.

### [0.1.1] - 29/11/2026

- Add generic Malware Artifact lure group with five upload decoys.
- Hide lure groups with no hits while keeping them in API, contract, and downloads.
- Add lure regression test for paths, labels, rewrites, allow-list, and classifier coverage.

### [0.1.0] - 29/11/2026

- Add versioned public data contract with explicit classification metadata.
- Rename `Command Injection` counts to `Command Injection Attempt`.
- Bucket public timestamps to reduce host correlation.
- Add schema validator, malformed payload tests, and aggregator regression test.
- Harden field whitelisting for lure sources and recent events.
- Add clear fallback error state in the dashboard.

## Links

- Live stats: [https://freebsd.my/serangan/](https://freebsd.my/serangan/)
- WAF feed: [https://freebsd.my/serangan/waf-feed.php](https://freebsd.my/serangan/waf-feed.php)
- API docs: [https://freebsd.my/serangan/data.php](https://freebsd.my/serangan/data.php)
- Privacy: [https://freebsd.my/privasi/#honeypot-data](https://freebsd.my/privasi/#honeypot-data)
- Main site: [https://freebsd.my/](https://freebsd.my/)
- Changelog: [see the Changelog section](#changelog)
