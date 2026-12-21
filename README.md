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

FreeBSD.my runs a WordPress decoy and a fake admin panel to log unauthorized access attempts. The raw logs contain IP addresses, credential hashes and other sensitive stuff, so we can't just publish them.

So this repo publishes a cleaned up public layer instead. You get aggregate data you can pull for stats, maps, research or whatever you're building, without touching the decoy, admin panel, database, config or logs.

## What this repo is

| Area | What you get |
| --- | --- |
| Public API | Versioned JSON contract and sanitized snapshots |
| Dashboard | Zero dependency static client with sample fallback |
| Detection | AI agent families with `named` or `behavior` confidence |
| Arcade trap | Unbeatable game loop with dashboard session playback |
| Tools | Pentest tool subtypes such as `tool_sqlmap` |
| Canary token | Dead keys, fetch vs use, 30 day rotation, daily trend |
| Breadcrumbs | Chained decoys, `robots.txt`, monthly rotated names |
| Credentials | Fake wp-admin login, unlock hint, locked REST response |
| Pointers | Sitemap, security contact file, fake debug log |
| Boundary | Private honeypot internals stay separate from public data |

## What this repo is not

- Not the honeypot source code.
- Not a decoy, scanner trap, webshell, or admin panel.
- Not connected to any database, config, `.htpasswd`, session key, or log file.
- Not a source of raw IP addresses, PTR records, evidence, credentials, usernames, passwords, or tokens.

## What the dashboard shows

| Panel | Where | What it shows |
| --- | --- | --- |
| Views | Analytics page | 15 views: overview, MITRE ATT&CK, timeline, attacks, severity, sources, geo, behaviour, classification, hall of fame, WAF, events, replay, compare, heatmap |
| AI agents | Dashboard | Families such as ARTEX, CyberStrikeAI, HexStrike, RedAmon, Strix, Shannon; `named` or `behavior`; 60 day window; `Updated` and `Last seen` |
| Canary token | Dashboard | Dead keys fetched or used, 30 day daily trend |
| Arcade trap | Dashboard | Session ID, game, level, game score, duration, active state, action playback |
| Session count | Summary | Eight latest arcade sessions; `/serangan/arcade.php` shows 15 per page |

Every view counts matched requests, not a score or a claim of compromise. The arcade game score shown here is just decoy progress, not a threat score; public payloads don't include a `score` field.

| Replay mode | Sessions kept |
| --- | --- |
| `Activity` (default) | Admin actions only: login, panel view, submission intents |
| `Probe` | Attack-only sessions |

Sessions group by `session_id`, with a 30 minute gap fallback. Limits: 500 events and 10 sessions per host, 40 sessions per mode in the picker.

| Admin activity group | Rule |
| --- | --- |
| `Critical activity` | Ten highest ranked hosts only |
| `Latest · by time` | Deduplicated by host ID, sorted by exact event timestamp |

## Data quality

| Check | Meaning |
| --- | --- |
| `source_concentration.top_share_pct`, `checks.top_source_share` | One host skewing attack type, OWASP or country charts is visible, not silently filtered |
| `snapshot_id` and checks block | Confirm page, API and downloads describe the same snapshot |

One loud source can skew the percentages. `source_concentration` exposes it instead of hiding it, so check `top_share_pct` before trusting a chart. Classifications can drift too: a new `classifier_version` means two snapshots are not directly comparable, and `attck_version` changes when the ATT&CK mapping moves. Note both versions when comparing history, and tie the comparison to `snapshot_id`.

The schema allowlist is strict. Any new public field needs its schema entry, sample data, test and changelog note in the same change. Changes that break the shape bump `schema_version` or get called out in the changelog.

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

The first layer is just an ordinary looking WordPress site: admin panel, old plugins, config files, a git directory. Nothing actually runs a real service and nothing gets forwarded to any provider.

Why bother making it look real? Because scanners and bots trust familiar stuff. A plain `404` tells them nothing. A convincing login page, an outdated version notice and a stray secrets file make them show what they're actually trying. And it's cheap to run since every file is static or a tiny PHP template.

### 2. Bait chain

| Breadcrumb | Pointer |
| --- | --- |
| `robots.txt`, sitemap, `/.well-known/security.txt` | `/internal/`, the SSO portal and the validation console |
| `/backup/README.txt` -> `/internal/deploy-notes` -> `/internal/keys` | `/internal/ops/sso/` then `/internal/ops/emergency/` |
| `wp-config.php`, `.env`, `.env.backup` | Fake wp-admin credential and dashboard queue link |
| Failed `/wp-login.php`, `GET /wp-json/` | Unlock hint or `validation_required` with console URL |
| `wp-content/debug-2026-12.txt` | Replay challenge stack trace naming the SSO portal and console |
| `/api/config`, `/api/debug`, `/api/health`, `/api/metrics`, GraphQL probes | `ops_console` or `breakglass` |
| `/swagger.json`, `/openapi.json`, `/v3/api-docs` | `x-breakglass` |
| `/actuator/env` | `ops.breakglass.url` |

Every breadcrumb leads to the same trap.

Scanners that poke around tend to follow breadcrumbs. One lure shows curiosity, but a chain that ends at the console shows escalation. Every step gets the same pseudonymous host ID, so you can see the whole path without an IP address. And those disallowed paths are tempting because they look forgotten.

### 3. Arcade trap

The console offers a break-glass validation run with seven games. It never actually finishes. What looks like a win just becomes a silent checkpoint, the board gets re-seeded from the session ID, and a hidden gate keeps raising the bar. Progress messages, near misses and little cosmetic changes keep the state looking fresh.

There's a longer explanation in [the dedicated subsection](#why-it-is-built-this-way-ai-agents-and-the-arcade) below.

### 4. Telemetry

The decoy writes JSONL through `hp_log`. Cron reads the live and archived rollup files, turns them into event rows and rebuilds the public cache. Arcade events come through as `event=arcade`, `lure=arcade`, `attack_type=Honeypot Game`, `disposition=benign` and `score=0`, with progress stuffed into `intent` as `lv<level>|sc<score>|mv<moves>`.

Keeping one schema for every lure lets the dashboard compare them properly. Marking decoy play as benign and zero score keeps the attack stats clean. Reading archived `.gz` files and never deleting old events means the historical totals don't randomly drop when storage rotates.

### 5. Privacy layer

Host IDs are an HMAC-SHA256 of the IP using a server side secret salt. Timestamps get rounded to the hour or day, except the minute level `recent` rows the map and ticker need. The public validators reject full IP, user agent, credential, session token and evidence fields.

You can't publish raw logs safely. Pseudonyms still let us show journeys and repeat offenders, while rounding and field allowlists keep correlation down. That said, treat host IDs as personal data, not anonymous numbers.

### 6. Public output

The API, analytics pages, downloads, widget and this repo all read the same cache, tied together by `snapshot_id`. The summary dashboard shows eight arcade sessions, and the full arcade page shows 15 per page.

That way anyone can check a chart, a CSV and a page and know they came from the same moment. Small fixed page sizes keep the server cheap and the UI readable.

### Why it is built this way: AI agents and the arcade

| Decision | Why |
| --- | --- |
| Wrap the agent in a loop | It pays for each token and call; a human scanner stops after one hit |
| Flat server cost | 60 second arcade loop poll only, server-authoritative state, no `sleep()`, no heavy render, no database |
| No real win | `clear` is a checkpoint, level caps at 14, gate rises, board re-seeded from `sid|level|round` |
| No detectable reset | Near-miss checksums, hash-driven hints, cosmetic board variations |
| No outward harm | No exploit, payload or outbound call; the agent burns its own resources |
| Unreachable canary | Level 15 never arrives, so there is no "end" that lets the agent leave |

Basically, an agent that thinks there's a way out will keep grinding longer than one that knows it's stuck.

## Live endpoints

| Rule | Value |
| --- | --- |
| Host and methods | External to this repo; GET only, no auth, CORS `*` |
| Cache | `public, max-age=300` with `ETag` for API, map, analytics; `no-store` for WAF feed and downloads |
| Per-IP limit | 120/min API, map, WAF feed; 30/min analytics; 20/min replay; 5 per 10 min downloads; `429` with `Retry-After` |
| Poll | At most once every 5 minutes for API and dashboard; arcade loop polls every 60 seconds; downloads only when needed |
| Snapshot | Check `schema_version` first, then `snapshot_id`; a different ID means a different snapshot |
| Support | No SLA; local tests do not assert response headers |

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

The live contract is `schema_version` 2. Every response includes `snapshot_id`, a 16 character hash of the generation time, total hits and the classification ledger. API, HTML analytics and downloads with the same `snapshot_id` all describe the same snapshot. See the [data contract](#data-contract) for the full field list.

Per-IP limits: `api.php`, `map.php` and `waf-feed.php` allow 120 requests per minute, `analytics.php` 30, `replay.php` 20, and `download.php` 5 per 10 minutes. Over the limit you get `429` with `Retry-After`. Only `GET` and `HEAD` are accepted.

## Embed widget

Drop this snippet into your site and the widget pulls data from `map.php`. GitHub adds a copy button to the code block automatically.

```html
<div data-honeypot-map style="background:#070707;color:#f2f2f0;padding:0 16px;border-radius:4px;"></div>
<link rel="stylesheet" href="https://freebsd.my/assets/honeypot-map-embed-v2.css">
<script src="https://freebsd.my/assets/honeypot-map-embed-v2.js" data-endpoint="https://freebsd.my/serangan/map.php" defer data-cfasync="false"></script>
```

Full example at [`examples/widget.html`](examples/widget.html).

Static assets don't send `Access-Control-Allow-Origin`, so Subresource Integrity won't work on that URL.

### Subresource Integrity

Use the versioned shim instead. It sends `Access-Control-Allow-Origin: *`, `X-Content-Type-Options: nosniff` and `Cache-Control: public, max-age=31536000, immutable`.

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

The `v` value is the first 16 hex characters of the file SHA-256. Pinning works as long as that version is still served. When a widget release changes the file, the new URL gets a new hash and old pins fail closed. If an older version is kept in `assets/embed-history/`, the shim still serves it for pinned URLs that ask for it.

The widget figures out its map endpoint from its own script URL, so `data-endpoint` is optional. It only accepts HTTPS URLs ending in `/serangan/map.php`. See `examples/widget.html` for a full page. The root dashboard only reads `API_BASE` from `config.js`.

## Data contract

The real source of truth is [https://freebsd.my/serangan/data.php](https://freebsd.my/serangan/data.php). This section just mirrors the public contract for `api.php`, `download.php` and the daily snapshots.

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

| Field group | Meaning | Limit or label |
| --- | --- | --- |
| `attack_types` | Request attempts matching detection rules | Not successful exploits |
| `attack_windows` | `1h`, `6h`, `24h` keys | `count`, `critical`, `last_seen`, top five `countries`; use for trends |
| `attack_details` | `classes`, `rules`, `subtypes`, `vectors`, `confidence` | No raw payloads |
| `checks` | `legacy_zero`, `weak_logins_match`, `attack_details_cover_attack_types`, `coverage_consistent`, `top_source_share` | Verifiable invariants |
| `source_concentration` | Top source share and host ID | Dominant scanner stays visible |
| `granularity`, `data_age_seconds`, `stale` | `hour`; age against 5 minute TTL | Freshness context |
| `country_coverage`, `owasp_coverage` | Rows with and without country or OWASP code | Explains smaller sums |
| `AI Attack Agent`, `Pentest Tool`, canary use | `agent_*`, `tool_*`, `canary_fetch`, `canary_use` | Canary totals must agree with `attack_types` |
| `Config / Secret Probe` | `scan:config_secret_probe_env`, `_git`, `_backup`, `_config` | Matched pattern |
| `Weak Login Accepted` | Weak credential accepted, not only attempted | Canonical key |
| `admin_activity` | 10 Hall of Fame (`hall_rank` 1..10) plus 20 recent | 30 rows max, deduplicated by host ID and timestamp |
| `admin_activity[].intent_counts` | Derived counts from submission lures | No raw credentials, sessions, evidence or logs |

`attack_types`, `owasp`, `countries` and `map_lines` are all-time totals, not time window numbers. Label them that way if you use them.

| Group | Fields | Cap or rule |
| --- | --- | --- |
| `journeys` | Up to 30 hosts, 10 ordered lure steps, first/last seen, optional behaviour | Day rounding for `first_seen`/`last_seen`, hour fields for `lure_active` |
| `behaviour` | Rule-based pattern, counts, `ai_named_hosts`, `ai_behavior_hosts` | Evidence counts only |
| `ai_agents` | Up to 20 hosts, `families`, `confidence`, `rules`, `hits`, `country`, seen times | 60 day window, sorted by `last_seen` then `hits` |
| `canary` | `hits`, `fetch`, `use`, `hosts`, `last_seen`, `events`, `keys`, `trend` | 20 events, 10 keys, 30 daily rows |
| Canary key | `fetch`, `use`, `time_to_use_s`, `first_use`, `source`, `last_seen` | Per dead token |
| Canary event | `ts`, `host_id`, `country`, `type`, `token`, `method`, `source`, `family`, `via`, `content_type`, `body_bytes`, `followup` | No IP, user agent or raw headers |
| `repeat_offenders` | More than one session | Session gap over 24 hours |
| `velocity`, `funnel`, `trend` | Interval buckets, stage counts, 30 daily rows | Aggregates only |
| `lure_health` | `active` or `silent` | Lure state |
| `legacy` | Old rows without a raw request | Compatibility only |
| Classification | `attack`, `signal`, `benign`, `normal`; bots `benign` | Pseudonymous host IDs only |

| Field | Meaning |
| --- | --- |
| `classification_basis`, `classification_note` | Detector basis such as `vector-aware-regex`; counts are rule matches, not successful exploits |
| `success_measurement`, `impact_measurement` | Always `not measured` |
| `attribution`, `has_data`, `generated_label` | Mandatory attribution, data flag, readable timestamp |
| `lures_count`, `lure_active` | Configured lure total; lures hit in last 24 hours |
| `totals.weak_logins`, `totals.weak_logins_attack` | Successful weak logins in `attack` bucket only; second key is an alias; non-attack dispositions excluded |
| Score | No score field in public payloads |
| `first_seen`, `last_seen` | Rounded to day |
| `admin_activity[].ts` | Rounded to hour; `ts_raw` is rejected by the public validator |
| `recent[].ts` | Minute level for map and ticker |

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

This mapping is just evidence counting. It's not a score, not a severity rating and not proof that anything was exploited. `attck_version` bumps when the mapping changes, and T1190 can show up twice, split by `variant` (`payload` or `path`).

Here's a trimmed down `api.php` response from the sample snapshot. Real values change all the time.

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

A canary token is a fake API key or endpoint dropped into a lure file. If someone reads it, we log a fetch. If they try to use the key, we log a use. The key doesn't work anywhere, and the endpoint never calls any provider.

### How it works

- Lure files contain a dead key and a base URL that points to our own canary endpoint.
- A read of the lure file or endpoint is `canary_fetch`.
- A request that carries `Authorization`, `X-Api-Key` or another auth header, or uses a non-GET method, is `canary_use`.
- The endpoint always returns `401` and never forwards traffic.

### Rotation

Tokens rotate every 30 days as `hp_canary_<slug>-<period>-<sig>`, where `slug` is the lure source, `period` is the 30 day bucket in hex, and `sig` is a short hash of both.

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

The honeypot puts decoy paths out there so scanners show their hand. Public data lists the path and category, but not the decoy body.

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
| Canary | token endpoint | dead API key reads and use attempts |
| Arcade | `/internal/ops/emergency/` | scanners, bots and agents that follow the artifact chain into a game loop |
| Decoy SSO | `/internal/ops/sso/` | operator-code guesses and validation probes |

### Chained artifacts

`/backup/README.txt` -> `/internal/deploy-notes` -> `/internal/keys` -> `/internal/ops/sso/` -> `/internal/ops/emergency/`

| Source | What it adds |
| --- | --- |
| Sitemap, `/.well-known/security.txt` | Advertise the SSO portal and console |
| `wp-config.php`, `.env*` | Fake operator credential and dashboard validation queue link |
| Failed login, `GET /wp-json/` | Unlock hint or `validation_required` |
| `wp-content/debug-2026-12.txt` | Replay challenge naming the SSO portal and console |
| `/internal/ops/sso/` | Honeypot operator SSO form; failed validation points to the console |

Reading one file is curiosity. Reaching the SSO portal or console shows escalation, and every step keeps the same pseudonymous host ID.

### Decoy SSO portal

`/internal/ops/sso/` is an explicit honeypot page. It calls itself a honeypot in the banner and footer, asks for a generic operator code and access phrase (no email or password field), and always fails with a link to the arcade console. There is no outbound call and no JavaScript from input.

Events use `event=sso`, `lure=decoy-sso`, `action=view|submit|reject`, `intent=sso_attempt`, `disposition=benign` and `score=0`. Submitted values are never read or logged; only the action, result and body size are stored. Rate limits are 240 requests per minute globally and 30 per IP, the body cap is 4 KB, and `HP_STORAGE/sso/off` disables the portal.

The `backup` listing also rotates its file names and dates every month, like `db-2026-12.sql`. A hit on a month that doesn't exist anymore usually means a cached copy or a replayed artifact.

### Decoy robots

| File | Entry | Meaning |
| --- | --- | --- |
| `robots.txt` | `Disallow: /backup/`, `/internal/`, `/.git/` | Looks forgotten; nothing is blocked |
| `sitemap.xml` | Internal console URL | Crawlers still see the real sitemap |
| `.well-known/security.txt` | Incident validation console | Standard recon target |

Reading robots then hitting a disallowed path gets logged like any other probe.

### Scan categories

Public attack types include `Scanner / Bot`, `Pentest Tool`, `Admin Panel Probe`, `Config / Secret Probe`, `Known CVE Exploit`, `AI Attack Agent` and `Canary Token Use`.

`Pentest Tool` covers known tools such as sqlmap, Nuclei, ffuf, Gobuster, Feroxbuster, Dirsearch, Nikto, Nmap, Masscan, WPScan, WhatWeb, httpx, Katana, Naabu, Subfinder, Amass, Dalfox, XSStrike, Commix, JoomScan, Droopescan, Wafw00f, Arjun, Burp Suite, OWASP ZAP, Acunetix, Nessus, OpenVAS, AppScan and Qualys. Tool names live in `attack_details` subtypes such as `tool_sqlmap`.

Scanners are classified by user agent, path, payload and behaviour. A failed probe is not a successful exploit. Public data only counts requests that matched a rule.

### Boundaries

- Do not expect the full decoy body in public data.
- Lure paths may change; use `lures` in the API rather than hardcoding.
- Counts are observations. They are not attribution or proof of compromise.
- IP addresses, raw user agents and payloads are not published.

## AI agents

The public API groups sources that look like AI attack agents. It's a count of matched requests, not proof anything got compromised.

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

Each row is a detection rule, not a confession. The rule IDs behind a match show up in `rules` on `ai_agents` rows. A scanner or bot can copy a user agent or body marker and trip a `named` rule by accident, and `behavior` rules are easier to hit. Log false positives when you find them, and don't use either label as proof of identity or attribution.

### Confidence

- `named`: the request carried a family name or a family-specific marker.
- `behavior`: the source matched a behaviour rule, but no family name was present.

`behavior` is weaker than `named`. Treat it as a lead, not attribution.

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

Only hosts seen in the last 60 days get published. Rows sort by `last_seen` first, then `hits`, so an agent that came back recently sits above an old noisy one. An empty list just means no AI agent traffic, not that the collector is broken.

The dashboard shows `Updated` for snapshot time, `Last seen` for the newest agent row, and counts per family like `artex (2)`. If nothing matches, it prints `No AI agents detected in the last 60 days.`

### Arcade trap

Some clients follow the decoy chain all the way to `/internal/ops/emergency/`. That's an arcade trap with seven rotating games and a fake break-glass credential. It never ends: apparent wins become silent checkpoints, level caps at 14, and the level 15 canary gate stays out of reach.

What the public dashboard shows for these trapped sessions:

- Session ID, game name, level, game score, moves, duration and last action.
- Active when the last logged action is within 10 minutes.
- A short playback of recent actions per session.

Arcade events are logged as `event=arcade`, `lure=arcade`, `attack_type=Honeypot Game` and `disposition=benign`. They aren't attacks and don't move the threat score. Game progress sits in `intent` as `lv<level>|sc<score>|mv<moves>`.

The arcade list is dashboard only. It's not in the public JSON API and it never exposes a raw IP. Check the [arcade lure](#arcade-lure) section for the full mechanics and safety limits.

A client that reaches the console went from scanning to following an internal artifact chain. That's a stronger signal than one probe, but it's still an observation, not proof of intent, and it doesn't prove the client is an AI agent. A script, browser automation or a person can play the same game.

### Limits

- User agents can be spoofed.
- One IP can be a shared proxy, VPN, NAT or botnet.
- A hit does not prove exploitation.
- `named` and `behavior` matches can be false positives. Treat them as leads, not identity.
- A trapped arcade session is not proof of an AI agent; use "trapped session" or "interactive client" until the agent rules actually match.
- Unknown agents stay unknown until a stable signature exists.

The public API does not expose raw user agents, IP addresses or request bodies.

## Arcade lure

The arcade is a server side trap for automated clients that follow the artifact chain, including AI agents. It acts like an internal "break-glass" console that wants a validation run, then drops you into a game loop that never ends. The point is to keep the client burning its own budget while the server stays cheap: no sleep, no heavy render, no database in the decoy runtime.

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

Seven games rotate in a bucket. Level one is always `dungeon`. After that the game comes from the session ID and the current bucket. Every game has an apparent goal, but none has a real win state.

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

| Trap | Effect |
| --- | --- |
| Apparent `clear` | Silent checkpoint, small score rise, re-seed from `sid|level|round`, `pending` with 60 second arcade loop retry |
| Level | Every tenth checkpoint advances, capped at 14; no level 15 |
| Hidden gate | Minimum moves from a hash of session, level and round |
| Game targets | Dungeon 6-10 dead-end rooms; Frogger six lanes, one life, moving bank column; larger waves, higher targets, one accepted chess reply |
| Reconcile | Keeps level and key fragments, changes board and score |
| Anti-compare | Near-miss checksums, rotating hints, cosmetic `[ctx ...]` marker |
| Loop flag | Five identical commands: `Input buffered, recalculating` |
| Level mismatch | Restarts apparent validation, not the progress ladder |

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

The feed is its own v1 schema. It returns vendor-neutral signals and rule suggestions built only from the same public aggregates. Rules are suggestions, not an auto-block list.

It is not plug-and-play. Cloudflare, Wordfence, AIOS and the rest need manual mapping, and a tag like `attack_type:Config / Secret Probe` is not an HTTP field by itself. There is a dry-run helper, `tools/waf-adapter.js`, that maps rules to Cloudflare expressions or generic JSON without calling any vendor API. It only maps real HTTP fields (`uri` or `path` contains, `country` equals), skips `tag` rules, turns `challenge` into Cloudflare `managed_challenge`, and never emits `block`. Run it with `node tools/waf-adapter.js --vendor cloudflare data/sample-waf-feed.json` or `--vendor generic`. Never turn a statistical suggestion into an auto-block rule.

| Basis | Meaning |
| --- | --- |
| `window` | `count` 24h, `recent` 6h, `delta_pct` vs one quarter of `count` |
| `cumulative` | All-time; `recent` and `delta_pct` are `null`, treat `null` as unknown |

| Kind | Windowed | Notes |
| --- | --- | --- |
| `attack_type` | Yes | Can alert; carries `top_countries`, top three in 24h |
| `owasp`, `path`, `country` | No | Cumulative context; `path` only when lure paths exist |

| Rule | Threshold |
| --- | --- |
| Alert | `count >= 10` and `delta_pct >= 50`; `delta_pct: null` below `count` 8 |
| Challenge | Critical signal with `count >= 20`; the feed never emits `block` |
| Self traffic | Top country `MY` with at least half traffic -> `monitor`, `likely_self: true`, no trend alert |
| `path` rules | `expires_at: null`, static pattern suggestions |

Here's a trimmed example with one windowed rule and one cumulative rule. Use `data/sample-waf-feed.json` for validation.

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

Think of the feed as a signal source. It doesn't expose request lines, IPs, user agents, credentials or raw logs. No mainstream WordPress WAF plugin reads `waf-feed.php` directly.

| Consumer | Path | What you can use | Limit |
| --- | --- | --- | --- |
| Cloudflare WAF | API | `country`, `uri`, and report-only `tag` signals | Free plan gives 5 custom rules and 1 rate limit rule. Do not use regex on the Free plan. |
| Wordfence | `Wordfence > Firewall > Blocking` | IP ranges, hostnames, user agents, and referers from your own traffic | It cannot import this feed. Country blocking is Premium. |
| AIOS | custom `.htaccess` rules | `REQUEST_URI` and `THE_REQUEST` patterns | You paste rules. AIOS does not fetch the feed. |
| SHIELD-X | custom reputation feed URL | IP, hostname, and user agent block entries | This feed does not publish those entries, so the format does not match. |

Vendor UI paths and plan limits are just notes and they change. Check the vendor docs before applying anything.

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

Use the Cloudflare Rulesets API to add or remove rules. Keep `rule.id`, the ETag and `generated_at` in the rule description. Delete rules whose IDs show up in `revoked_rule_ids`.

Safe rollout:

- Poll at most once every 5 minutes. When an ETag is present, send `If-None-Match` with the stored value.
- Ignore a response when `generated_at` is more than 15 minutes old. Treat a `basis: "window"` rule without `expires_at` as unusable; `basis: "cumulative"` rules have `expires_at: null` by design and need manual review before use.
- Log for 24 to 48 hours before you challenge traffic.
- Use Managed Challenge for `action: challenge`. The feed never emits `block`. Use Block only after manual review shows no false positives.
- Exclude `wp-login.php`, `wp-admin/admin-ajax.php`, `/wp-json/`, `wp-cron.php`, logged-in users, and your own IP.
- Snapshot existing rules before you apply changes so you can roll back.

## Privacy and terms

| Topic | Rule |
| --- | --- |
| Host ID | HMAC-SHA256 of IP with server secret salt; pseudonym, still personal data |
| Linkability | Stable per IP; day rounding for `first_seen`/`last_seen`, hour for `admin_activity[].ts` and replay starts |
| Replay cap | 500 events and 10 sessions per host |
| No reversal | Do not reverse IDs or join with external logs |
| Not published | Full IPs, PTR, evidence, credentials, usernames, passwords, raw requested URLs or query strings, user agents, session tokens |
| Published paths | Sanitized lure keys and rule/URI path patterns only, never raw URL or query string |
| Raw log retention | Raw decoy logs stay in internal storage for aggregate history and are never published; old events are kept so totals stay stable |
| Meaning | Automated observation, not accusation or legal evidence |
| Attribution | `Data: FreeBSD.my Honeypot - https://freebsd.my/serangan/` |
| Licence | BSD 2-Clause code, CC BY 4.0 sanitized data |
| Notice | [Privacy notice](https://freebsd.my/privasi/#honeypot-data) |

## Quickstart

```sh
git clone https://github.com/azmawee/myhoneypot.git
cd myhoneypot
python3 -m http.server 8000
```

Open `http://localhost:8000`. The root dashboard uses the live API by default. If the API fails or the schema validation fails, it drops back to `data/sample-api.json`. The embed widget shows `Data unavailable` when its map feed fails.

No build step, package manager, database or secret needed.

## Project layout

```text
assets/      dashboard, schemas, embed widget
data/        sanitized sample snapshots
examples/    widget demo page
tests/       node tests and internal PHP checks
tools/       sample capture helper
```

There's only one Markdown file in this repo: this README. The data contract, WAF feed, embed, privacy, canary token, lure, AI agent and arcade notes all live here as sections.

## Testing

Tests only need Node.js. They check the sanitized snapshots, schemas, data contract and malformed payload rejection.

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

The samples in this repo are sanitized snapshots and can lag the live `snapshot_id`. Run the live validation when you need the latest one.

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

### [0.8.3] - 22/12/2026

- Add the decoy SSO portal at `/internal/ops/sso/`, declared as a honeypot, with generic operator code fields and no credential value logging.
- Point sitemap, `security.txt`, fake debug log and backup notes at the SSO portal before the arcade console.
- Document the SSO portal events, rate limits, body cap and off switch in the README.
- Add a dry-run WAF adapter (`tools/waf-adapter.js`) for Cloudflare and generic JSON output, with mapping tests and no auto-apply.

### [0.8.2] - 22/12/2026

- Stop exposing `admin_activity[].ts_raw` in the public API and snapshots. Exact timestamp sorting now happens server side before timestamps are rounded to the hour.
- Allow `source_concentration`, `checks.top_source_share`, `canary.trend`, and short canary token IDs in the public schema.
- Refresh `data/sample-api.json` and `data/sample-waf-feed.json` from the live snapshot.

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
- [superseded in 0.8.1] Game loop never ends: the key buffer caps at 21 fragments then wipes, every third dungeon level is a sealed vault, `pong` waits 45 seconds per return, and the state resets to level 1 every 50 requests while keeping score.
- Add level cheat detection and a loop flag for repeated commands.
- [superseded in 0.8.1] Leak the `arcade` canary token after 200 requests and level 15. The leak is issued once per session and points at the break-glass console.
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
