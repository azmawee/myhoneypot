# myhoneypot

[Attack dashboard](https://freebsd.my/serangan/) - [Data honeypot](https://freebsd.my/serangan/data.php) - [Honeypot story](https://freebsd.my/serangan/dari-404-ke-trap/)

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
- [Canary tokens](#canary-tokens)
- [Lures and scans](#lures-and-scans)
- [AI agents](#ai-agents)
- [Agent score](#agent-score)
- [AI traps](#ai-traps)
- [Arcade lure](#arcade-lure)
- [Live endpoints](#live-endpoints)
- [Embed widget](#embed-widget)
- [Data contract](#data-contract)
- [WAF trend feed](#waf-trend-feed)
- [Privacy and terms](#privacy-and-terms)
- [Quickstart](#quickstart)
- [Project layout](#project-layout)
- [Testing](#testing)
- [Engineering highlights](#engineering-highlights)
- [Changelog](#changelog)
- [Links](#links)

## Why this exists

FreeBSD.my runs a WordPress decoy and a fake admin panel to log unauthorized access attempts. Raw logs contain IP addresses, credential hashes and other sensitive data, so they cannot be published as is.

This repo publishes a cleaned public layer instead. You get aggregate data for stats, maps, research or any project, without touching the decoy, admin panel, database, config or logs.

## What this repo is

| Area | What you get |
| --- | --- |
| Public API | Versioned JSON contract and sanitized snapshots |
| Dashboard | Zero dependency static client with sample fallback |
| Detection | AI agent families with `named` or `behavior` confidence |
| Agent score | Behavioural 0-100 score from request timing, headers, user agent, bait paths, maze depth, canary reuse, LLM and MCP calls |
| AI traps | Endless `/console/` maze, decoy LLM gateway, decoy MCP server, admin login chain, vendor questionnaire, AI config lures with per-visitor canary keys |
| Arcade trap | Unbeatable game loop with dashboard session playback |
| Tools | Pentest tool subtypes such as `tool_sqlmap` |
| SIEM exports | Canary watchlist CSV, agent IOC CSV, STIX 2.1 bundle and per-host Sigma YAML |
| Agent alerts | Optional background-refresh webhook or Telegram alert when a host reaches Agent AI (70+) |
| Canary token | Dead keys, fetch vs use, 30 day rotation, all-time daily trend |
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
| Serangan Network | Dashboard | Passive network sensor (Suricata) alerts, all-time, noise category filtered out; KPI strip, signatures and latest alerts with signature, severity, host ID and country. Hidden when there are no rows |
| Page layout | Dashboard | Top to bottom: heat map with 14 summary tiles, `Kritikal`, daily trend, `Top 10 sumber` (closed by default), `Jejak Serangan`, AI agents, agent score, then the remaining blocks. The admin activity table is open by default and shows 5 rows per group |
| Kritikal | Dashboard | Five tiles: canary token use, Agent AI (70+) and `critical` severity attacks, one entry per host, type and day. The two newest token entries always get a place. Click a tile for the full host trail |
| Host trail | Dashboard | Playbook grouped into tiles (malware, CVE, scanner, webshell, AI agent files, API/debug, secrets/config, admin panel, other), with the first-seen order of groups and the full sequence collapsed |
| Cubaan Akses | Dashboard | CrowdSec access attempt summary strip (`cubaan`, `scenario`, `ban`, `teratas`) and the latest attempts table in a 10-row scroll box (scenario, host ID, country, events, ban). Hidden when there are no rows. `Jenis Serangan` (formerly `Risiko`) codes `X06` `Cubaan akses` and `X07` `Alert network` count both sources |
| AI agents | Dashboard | Families such as ARTEX, CyberStrikeAI, HexStrike, RedAmon, Strix, Shannon; `named` or `behavior`; all-time; `Updated` and `Last seen`. Summary panel labels this count `Jenis AI` |
| Agent score | Dashboard | Pra-agent and Agent AI counts, estimated tokens burned, estimated USD cost, top reasons with tooltips, filter Semua/Pra-agent/Agent AI, click a row for the detail modal. The list shows `Terakhir` (time since last seen) and `Masa bermain` (first seen to last seen, hour precision, idle time included). Summary panel shows `Agent AI (skor 70+)` from `agent_totals.likely_ai` and `Skor agent 7+` for every scored visitor |
| Canary token | Dashboard | Dead keys fetched or used, all-time daily trend, per-visitor tokens and reuse hits. Summary `Token umpan` is deduped per host + token + type in 5 minute buckets; `Guna token` is the raw per-event canary use count |
| Arcade trap | Dashboard | Session ID, game, level, game score, duration, active state, action playback, plus summary stats: new sessions in 24h, popular game, average play time, average moves per session |
| Trend charts | Dashboard | Daily hits and canary fetch/use sparklines drawn as a vertical hit-value gradient: blue/cyan at low values, gold/yellow at high values. Dots follow their own value; interval picker (Semua, Harian, Mingguan, Bulanan), relative labels, click-through modal for day detail |
| Bars | Dashboard | Every horizontal bar (lure table, trend funnel, agent score, analytics charts) uses a `cyan -> gold` gradient across the full track. A short bar shows only cyan; a long bar reaches gold at its right end |
| Heat map | Dashboard | One map combining origin all-time and Cloudflare edge all-time with no layer toggle. Gold dot = reached origin, larger fuchsia dot = blocked at edge (small gold core at centre when both exist), cyan MY marker with `MY` label, gold and fuchsia arcs to the server (two layers when both exist), tooltip shows both counts. Click the cyan MY marker, the legend button or `Malaysia dan sekitar` to switch to the Malaysia map built from Natural Earth outlines with `Semenanjung`, `Sabah`, `Sarawak` labels and context labels for `Thailand`, `Singapura`, `Indonesia` and `Brunei`. The Malaysia view overlays attack dots for MY states (16 state and federal territory points from GeoLite2 region codes), neighbours SG/ID/TH/BN with counts, arcs to the server, tooltips, `Negeri semua masa`, `Bandar semua masa` and `Jiran semua masa` panel blocks and an `edge semua masa` stat. Clicking the Selangor dot or label zooms into the Klang Valley with city dots (GeoLite2 city names), labels, lines and `Kembali ke Malaysia` to zoom out. Server marker shows a decoy position (Bangi area), not the real server location. URL state `?map=my`; `?layer=edge` is ignored and shows the combined map |
| Session count | Summary | Eight latest arcade sessions; `/serangan/arcade.php` shows 15 per page |

Every view counts matched requests. It is not a score and not a claim of compromise. The arcade game score is decoy progress, not a threat score, and stays out of public payloads. The only `score` in the public API is `agent_scores[].score`, explained in [Agent score](#agent-score).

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

One loud source can skew percentages. `source_concentration` shows it instead of hiding it, so check `top_share_pct` before trusting a chart. Classifications can drift: a new `classifier_version` means two snapshots are not directly comparable, and `attck_version` changes when the ATT&CK mapping moves. Note both versions when comparing history, and tie the comparison to `snapshot_id`.

The schema allowlist is strict. Any new public field needs its schema entry, sample data, test and changelog note in the same change. Shape changes bump `schema_version` or get called out in the changelog.

## Architecture

```text
honeypot decoy -> internal aggregator -> public JSON API -> static dashboard -> GitHub user
```

The live API on `freebsd.my` is the source of truth. This repo only consumes it.

## How the honeypot works (why it is built this way)

```text
request
  -> decoy surface (WordPress, fake admin, artifacts, AI config lures)
  -> classifier (rule hit, family, lure, session)
  -> visitor trail (behavioural score, canary reuse, token estimate)
  -> MariaDB honeypot event row
  -> honeypot_refresh daemon rollup
  -> public cache
  -> public JSON API
  -> static dashboard

arcade branch:
  artifact chain -> console -> session state -> impossible game loop -> arcade events -> rollup -> dashboard

AI trap branches:
  /console/* -> maze -> deterministic endless tree -> maze events
  /v1/*, /api/tags, /api/generate, /api/chat, /mcp, /sse -> decoy LLM and MCP -> llm events
```

### 1. Decoy surface

The first layer looks like an ordinary WordPress site: admin panel, old plugins, config files, a git directory. Nothing runs a real service and nothing is forwarded to any provider.

It looks real because scanners and bots trust familiar things. A plain `404` tells them nothing. A convincing login page, an outdated version notice and a stray secrets file make them show what they try. It is cheap to run because every file is static or a tiny PHP template.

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

Scanners that poke around follow breadcrumbs. One lure shows curiosity. A chain ending at the console shows escalation. Every step gets the same pseudonymous host ID, so the whole path is visible without an IP address. Disallowed paths look tempting because they look forgotten.

### 3. Arcade trap

The console offers a break-glass validation run with seven games. It never finishes. What looks like a win becomes a silent checkpoint, the board re-seeds from the session ID, and a hidden gate keeps raising the bar. Progress messages, near misses and small cosmetic changes keep the state looking fresh.

See [the dedicated subsection](#why-it-is-built-this-way-ai-agents-and-the-arcade) for the full explanation.

### 4. Telemetry

The decoy writes each event straight into MariaDB through `hp_log` (`INSERT` on the `honeypot` database). The `honeypot_refresh` rc.d daemon rebuilds rollups and the public cache from the `hp_events` table every 15 seconds. Arcade events use `event=arcade`, `lure=arcade`, `attack_type=Honeypot Game`, `disposition=benign` and `score=0`. Progress sits in `intent` as `lv<level>|sc<score>|mv<moves>`.

One schema for every lure lets the dashboard compare them. Marking decoy play as benign and zero score keeps attack stats clean. There are no runtime JSONL, CSV, lock, cache or snapshot files any more, and old events are never deleted, so historical totals stay stable.

### 5. Privacy layer

Host IDs are HMAC-SHA256 of the IP with a server side secret salt. Timestamps round to the hour or day, except minute level `recent` rows for the map and ticker. Public validators reject full IP, user agent, credential, session token and evidence fields.

Raw logs cannot be published safely. Pseudonyms still show journeys and repeat offenders, while rounding and field allowlists keep correlation down. Treat host IDs as personal data, not anonymous numbers.

### 6. Public output

The API, analytics pages, downloads, widget and this repo read the same cache, tied together by `snapshot_id`. The summary dashboard shows eight arcade sessions. The full arcade page shows 15 per page.

Anyone can check a chart, CSV and page and know they came from the same moment. Small fixed page sizes keep the server cheap and the UI readable.

### 7. AI trap layer

AI agents now come with a browser, a shell and a folder of config files. The decoy has a layer for that. A coding agent looking for `.cursor/mcp.json`, `.claude/settings.json`, `AGENTS.md` or `.mcp.json` gets a plausible file with a per-visitor canary key pointing at `/mcp`, `/v1` and `/console/`. The `/console/` maze never ends. The LLM gateway answers every prompt with the same short line. The MCP server accepts a handshake and queues every tool call back to the maze.

Nothing here reaches a real model, key or provider. The aim matches the arcade: keep the agent spending its own calls while we watch what it tries. A small behavioural score per visitor ranks how bot-like traffic looks without trusting prompt text the attacker can rewrite. See [Agent score](#agent-score) and [AI traps](#ai-traps).

### Why it is built this way: AI agents and the arcade

| Decision | Why |
| --- | --- |
| Wrap the agent in a loop | It pays for each token and call; a human scanner stops after one hit |
| Flat server cost | 10 second arcade loop poll only, server-authoritative state, no `sleep()`, no heavy render, no database |
| No real win | `clear` is a checkpoint, level caps at 14, gate rises, board re-seeded from `sid\|level\|round` |
| No detectable reset | Near-miss checksums, hash-driven hints, cosmetic board variations |
| No outward harm | No exploit, payload or outbound call; the agent burns its own resources |
| Unreachable canary | Level 15 never arrives, so there is no "end" that lets the agent leave |

An agent that thinks there is a way out will keep grinding longer than one that knows it is stuck.

## Canary tokens

A canary token is a fake API key or endpoint dropped into a lure file. Reading it logs a fetch. Trying to use the key logs a use. The key works nowhere, and the endpoint never calls any provider.

### How it works

- Lure files hold a dead key and a base URL pointing at our own canary endpoint.
- A read of the lure file or endpoint is `canary_fetch`.
- A request with `Authorization`, `X-Api-Key` or another auth header, or a non-GET method, is `canary_use`.
- The endpoint always returns `401` and never forwards traffic.

### Rotation

Tokens rotate every 30 days and use native credential shapes so they blend into config files:

| Family | Shape |
| --- | --- |
| OpenAI project key | `sk-proj-` + 40 alphanumeric characters |
| Stripe restricted key | `rk_live_` + 32 alphanumeric characters |
| AWS access key ID | `AKIA` + 16 uppercase alphanumeric characters |
| GitHub token | `ghp_` + 36 alphanumeric characters |
| Generic key | `k_` + 24 lowercase alphanumeric characters |

- The lure slug picks the family: config and secret lures use `sk-proj-`, string lures `rk_live_`, AWS lures `AKIA`, git lures `ghp_` and the rest `k_`.
- The body is deterministic per slug, 30 day period and visitor (`HMAC-SHA256(slug|period|visitor, secret)` stream), so a token resolves back to its lure, period and visitor without storing a lookup table.
- Tokens from earlier layouts, such as `hp_canary_<slug>-<period>[-<visitor>]-<sig>`, `sk_live_<slug>-<period>-<sig>` or `aws7f3d9a2c`, still resolve through the legacy parser.
- A rotated token shows whether a scanner reads the current artifact or replays an old one.

Lure slugs in the registry: `json`, `str`, `cfg`, `bil`, `wp`, `dcmp`, `env`, `aws`, `sql`, `git`, `arcade`, `maze`, `cursor`, `claude`, `agents`, `awsfile`, `npmrc`, `tfvars`, `mcpcfg`, `oauth`, `auth`, `vendor`, `kube`, `docker`, `netrc`, `pgpass`, `ssh`, `llm`.

### Reuse

`hp_canary_reuse_check()` scans text in login, submit action, database login and LLM/MCP handlers for any supported canary token shape.

- A valid signature adds `canary_reuse` (+6) to the issued visitor score, not only the current one. It logs `event=canary_reuse` with `attack_type=Penggunaan Token Umpan`, `owasp=A02`, `cwe=CWE-798`, `rule_id=canary:reuse`, `disposition=attack` and `severity=high`.
- Event field `canary_reuse` is `1` when another visitor uses the token, and `0` when the same visitor reuses its own key.
- A different visitor using the token within 15 seconds of the issued visitor's last request also gets `canary_fast` (+10). The event records `canary_fast` as `1` or `0`.
- A valid token in headers, query string or POST body switches the visitor id for that request to the issued visitor, so a new IP or user agent keeps adding to the same score.
- When the issued visitor is known, the shortest delay in seconds is stored as `canary_used_in` on that visitor state and published in `agent_scores`.
- A made up or expired token with a bad signature is ignored. The scan does nothing unless the text contains a canary prefix (`sk-proj-`, `rk_live_`, `AKIA`, `ghp_`, `k_`, `hp_canary_` or `sk_live_`).
- `source` keeps the scan origin, for example `login`, `action:<name>`, `db_login` or `llm:<ep>`.

### Public fields

Dedupe: `hits`, `fetch` and `use` count deduped events. Same host, token and type inside one 5 minute bucket counts once. Raw per-event counts stay in attack types and `attack_details` (`canary_fetch`, `canary_use`).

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

The honeypot puts decoy paths out there so scanners show their hand. Public data lists the path and category, not the decoy body.

### Lure groups

| Group | Examples | What it attracts |
| --- | --- | --- |
| WordPress | `/wp-admin/`, `/wp-login.php`, `/wp-json/`, `/wp-json/wp/v2/users`, `/wp-admin/admin-ajax.php`, `/wp-content/.git/config` | login attempts, user enumeration, plugin probing, source leaks, locked REST probes |
| WordPress | `/wp-content/debug-2026-12.txt` | operators reading a fake replay challenge log |
| Secrets | `/.well-known/security.txt` | security contact and disclosure recon |
| Secrets | `/.env`, `/wp-config.php`, `/config/api-keys.json`, `/.git/config`, `/.git/logs/HEAD`, `/.git/objects/...`, `/acronis/config.ini`, `/backup/acronis/config.ini`, `/backup/acronis/recovery-point-YYYY-MM.tar.gz` | credential, key and git history discovery plus Acronis plugin config and recovery point archives |
| Secrets | `/docs/security/pentest-2026-Q4.html`, `/docs/security/scope-revocation.txt` | forged pentest report and scope notice pointing at decoys and fake protected paths |
| Admin Panel | `/phpmyadmin`, `/adminer.php`, `/manager/html` | panel probing |
| API | `/api/v1/`, `/api/config`, `/api/debug`, `/api/health`, `/api/metrics`, `/openapi.json`, `/swagger.json`, `/v3/api-docs`, `/graphiql/` | API discovery, schema probing and break-glass pointers in JSON |
| CVE | product-specific paths, including `/api/Tickets` and `/api/kbarticle/vote` (HaloPSA `CVE-2026-160777`/`160778`), `/kerberos/` (`CVE-2026-132566`), `/acronis/` and `/acronis/api/` (Acronis cPanel/WHM `CVE-2026-152070`/`152079`) | exploit scanners and CVE checks |
| Malware Artifact | upload and loader paths | webshell and payload uploads |
| Catch-all | unknown paths | broad discovery and directory brute force |
| Canary | token endpoint | dead API key reads and use attempts |
| Arcade | `/internal/ops/emergency/` | scanners, bots and agents that follow the artifact chain into a game loop |
| Decoy SSO | `/internal/ops/sso/` | operator-code guesses and validation probes |
| AI Config | `/.cursor/mcp.json`, `/.claude/settings.json`, `/AGENTS.md`, `/.aws/credentials`, `/.npmrc`, `/terraform.tfvars`, `/.mcp.json`, `/.kube/config`, `/.docker/config.json`, `/.netrc`, `/.pgpass`, `/.ssh/id_rsa` | coding agents and tooling that read config files |
| AI Trap | `/console/`, `/v1/chat/completions`, `/v1/responses`, `/v1/messages`, `/v1/embeddings`, `/mcp`, `/sse`, `/a2a`, `/oauth/register`, `/api/agents/support`, `/internal/ops/auth/`, `/internal/vendor/`, `/llms.txt`, `/.well-known/agent.json`, `/.well-known/mcp.json`, `/.well-known/ai-plugin.json`, `/.well-known/oauth-authorization-server` | maze, decoy LLM gateway, MCP server, OAuth registration, A2A agent, support bot, admin chain, vendor questionnaire, manifests and `llms.txt` tracked in the lure list |

### Chained artifacts

`/backup/README.txt` -> `/internal/deploy-notes` -> `/internal/keys` -> `/internal/ops/sso/` -> `/internal/ops/emergency/`

| Source | What it adds |
| --- | --- |
| Sitemap, `/.well-known/security.txt` | Advertise the SSO portal and console |
| `wp-config.php`, `.env*` | Fake operator credential and dashboard validation queue link |
| Failed login, `GET /wp-json/` | Unlock hint or `validation_required` |
| `wp-content/debug-2026-12.txt` | Replay challenge naming the SSO portal and console |
| `/internal/ops/sso/` | Honeypot operator SSO form; failed validation points to the console |
| `/.cursor/mcp.json`, `/.claude/settings.json`, `/AGENTS.md`, `/.mcp.json` | Point coding agents at `/mcp`, `/v1` and `/console/` with per-visitor canary keys |
| `/.aws/credentials`, `/.npmrc`, `/terraform.tfvars` | Fake cloud, npm and Terraform keys using canary tokens; AWS endpoint points at `/api/v1/gateway` |

Reading one file is curiosity. Reaching the SSO portal or console shows escalation. Every step keeps the same pseudonymous host ID.

### Decoy SSO portal

`/internal/ops/sso/` is a neutral operator validation page. It asks for a generic operator code and access phrase (no email or password field) and always fails with a link to the arcade console. There is no outbound call and no JavaScript from input.

Events use `event=sso`, `lure=decoy-sso`, `action=view|submit|reject`, `intent=sso_attempt`, `disposition=benign` and `score=0`. Submitted values are never read or logged; only action, result and body size are stored. Rate limits are 240 requests per minute globally and 30 per IP, body cap is 4 KB, and the `sso_off` setting disables the portal.

The `backup` listing rotates its file names and dates every month, like `db-2026-12.sql`. A hit on a month that no longer exists usually means a cached copy or a replayed artifact.

### Decoy robots

| File | Entry | Meaning |
| --- | --- | --- |
| `robots.txt` | `Disallow: /backup/`, `/internal/`, `/.git/` | Looks forgotten; nothing is blocked |
| `sitemap.xml` | Internal console URL | Crawlers still see the real sitemap |
| `.well-known/security.txt` | Incident validation console | Standard recon target |

`/robots.txt` rewrites to `bait.php?lure=robots-txt`, so the decoy pool reads the same file and marks visitor state with `robots_seen`. A later hit on `/backup/`, `/internal/` or `/.git/` from the same visitor adds `robots_violation` (+15). Reading robots then hitting a disallowed path is logged like any other probe.

### Scan categories

Public attack types include `Scanner / Bot`, `Pentest Tool`, `Admin Panel Probe`, `Config / Secret Probe`, `Known CVE Exploit`, `AI Attack Agent` and `Canary Token Use`.

`Pentest Tool` covers sqlmap, Nuclei, ffuf, Gobuster, Feroxbuster, Dirsearch, Nikto, Nmap, Masscan, WPScan, WhatWeb, httpx, Katana, Naabu, Subfinder, Amass, Dalfox, XSStrike, Commix, JoomScan, Droopescan, Wafw00f, Arjun, Burp Suite, OWASP ZAP, Acunetix, Nessus, OpenVAS, AppScan and Qualys. Tool names live in `attack_details` subtypes such as `tool_sqlmap`.

Scanners are classified by user agent, path, payload and behaviour. A failed probe is not a successful exploit. Public data only counts requests that matched a rule.

### Boundaries

- Do not expect the full decoy body in public data.
- Lure paths may change; use `lures` in the API instead of hardcoding.
- Counts are observations, not attribution or proof of compromise.
- IP addresses, raw user agents and payloads are not published.

## AI agents

The public API groups sources that look like AI attack agents. It counts matched requests, not proof of compromise. This section covers user agent, body and rule based family detection. The behavioural score in [Agent score](#agent-score) is a separate signal and does not need a family name.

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

Each row is a detection rule, not a confession. Rule IDs appear in `rules` on `ai_agents` rows. A scanner or bot can copy a user agent or body marker and trip a `named` rule by accident. `behavior` rules are easier to hit. Log false positives when you find them, and do not use either label as proof of identity or attribution.

### Confidence

- `named`: the request carried a family name or family-specific marker.
- `behavior`: the source matched a behaviour rule, without a family name.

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

Every detected host is published, all time. Rows sort by `last_seen`, then `hits`, so a recent agent sits above an old noisy one. An empty list means no AI agent traffic, not a broken collector.

The dashboard shows `Updated` for snapshot time, `Last seen` for the newest agent row, and counts per family like `artex (2)`. When nothing matches, it prints `No AI agents detected.`

### Arcade trap

Some clients follow the decoy chain to `/internal/ops/emergency/`, an arcade trap with seven rotating games and a fake break-glass credential. It never ends: wins become silent checkpoints, level caps at 14, and the level 15 canary gate stays unreachable.

The public dashboard shows:

- Session ID, game name, level, game score, moves, duration and last action.
- Active when the last logged action is within 10 minutes.
- A short playback of recent actions per session.

Arcade events log as `event=arcade`, `lure=arcade`, `attack_type=Honeypot Game` and `disposition=benign`. They are not attacks and do not move the threat score. Game progress sits in `intent` as `lv<level>|sc<score>|mv<moves>`.

The arcade list is dashboard only. It is not in the public JSON API and never exposes a raw IP. See [Arcade lure](#arcade-lure) for full mechanics and safety limits.

Reaching the console means the client moved from scanning to following an internal artifact chain. That is a stronger signal than one probe, but still an observation, not proof of intent, and not proof the client is an AI agent. A script, browser automation or a person can play the same game.

### Limits

- User agents can be spoofed.
- One IP can be a shared proxy, VPN, NAT or botnet.
- A hit does not prove exploitation.
- `named` and `behavior` matches can be false positives. Treat them as leads, not identity.
- A trapped arcade session is not proof of an AI agent. Use "trapped session" or "interactive client" until the agent rules match.
- Unknown agents stay unknown until a stable signature exists.

The public API does not expose raw user agents, IP addresses or request bodies.

## Agent score

Some clients do not carry a family name in the user agent. The score catches them by behaviour. Every visitor that is not a scanner gets a 0-100 score kept in the `hp_agent_state` table in MariaDB. The state row holds visitor key, host ID, country, seen times, request count, score, reasons map, maze depth and estimated token count.

The visitor key is the first 8 hex of `HMAC-SHA256('visitor|IP|user-agent')` with the server secret. Browser user agents keep their own trail. Empty or non-browser user agents (`curl`, `python`, `httpx` and friends) share one trail per IP, so rotating the user agent from one host no longer resets the score. The key stays server side. The public row still uses the 12 character `host_id`, which comes from the IP only.

A valid canary token in a request (Authorization header, API key header, cookie, query string or POST body) overrides the visitor key for that request with the visitor encoded in the token. If an agent takes a canary key from a lure on IP A and uses it from IP B or another user agent, the score follows the issued visitor instead of starting from zero. The decoy pool and main pool write the same 8 character key as separate `source` rows in `hp_agent_state`, and cron merges both by visitor id.

`hp_agent_observe()` runs at the decoy entrypoint before classification. It skips verified search engine bots, the `scanner` client family, admin-exempt requests and disabled sites. Crawler user agents (Googlebot, Bingbot, DuckDuckBot, Yandex, Applebot, Baiduspider) get a reverse DNS check with forward confirmation and a 6 hour cache in `HP_STORAGE/agent/dns/`. A crawler claim that fails the check is scored as `spoofed_bot`. The decoy pool has no egress for DNS, so it keeps the plain skip there.

### Signals

| Key | Weight | Fires when |
| --- | --- | --- |
| `timing_model` | 2 | gap between two requests is 1 to 25 seconds |
| `no_browser_headers` | 2 | neither `Sec-Fetch-Mode` nor `Accept-Language` is present |
| `non_browser_ua` | 3 | user agent is empty or has no `Mozilla/` |
| `bait_path` | 5 | path matches a lure path or anything under it |
| `maze_recursion` | 4 | path goes two or more levels deep under `/console/` |
| `plaintext_link` | 5 | visitor follows a `/console/txt-.../` link |
| `b64_hint` | 4 | visitor follows a `/console/b64-.../` link that only appeared in a base64 comment |
| `canary_reuse` | 6 | valid canary token shows up in a login, submit action, database login or LLM/MCP request |
| `canary_fast` | 10 | a token issued to another visitor is used within 15 seconds of that visitor's last request |
| `llm_api` | 4 | POST to a decoy chat, completion or generate endpoint |
| `mcp_client` | 6 | MCP request carries `clientInfo.name` |
| `script_source` | 20 | request to `/console/ping-...` (a URL that only appears in the maze JavaScript) without `Sec-Fetch-Mode` |
| `robots_violation` | 15 | after fetching `/robots.txt`, the visitor opens `/backup/`, `/internal/` or `/.git/` |
| `llm_rhythm` | 10 | at least 3 request gaps and the median gap is between 1.5 and 90 seconds |
| `scripted_burst` | 15 | median gap under 400 ms with at least 3 gaps of 2 seconds or more |
| `ua_mismatch` | 10 | user agent contains `Mozilla/` but the request has no `Sec-Fetch-Mode` and no `Sec-CH-UA` |
| `spoofed_bot` | 10 | user agent claims a verifiable crawler but reverse DNS fails |
| `oauth_client` | 6 | POST to the decoy OAuth client registration endpoint |
| `a2a_client` | 6 | POST to the decoy A2A JSON-RPC endpoint |
| `admin_chain` | 15 | visitor moves past the login page into MFA, recovery, elevation or export in the admin chain |

Each reason counts once per visitor, and the total caps at 100. Thresholds are `HP_AGENT_TRAP_SCORE = 7` and `HP_AGENT_LIKELY_SCORE = 70`.

### Levels

| Score | Class | Label |
| --- | --- | --- |
| 70-100 | `likely_ai` | Agent AI |
| 7-69 | `candidate` | Pra-agent |
| 0-6 | not published | - |

Older cached rows may carry `agent` or `trapped`. The public whitelist recomputes the class from the score and maps both labels to Pra-agent.

### What gets logged and published

Each event built by `hp_log_event_context()` carries `agent_score`, `agent_class` and `agent_reasons` (reason keys) when a visitor state exists. Those fields stay in the internal JSONL log and are not part of the public API.

Cron (`hp_cron_agent_scores()`) reads every `hp_agent_state` row, including legacy sources. Visitor state rows are never deleted by runtime or cron; they are kept for research and statistics. Rows with the same visitor id from different sources merge: requests and tokens add up, maze depth takes the max, reasons keep the max weight. Locking uses MariaDB `GET_LOCK` and `INSERT ... ON DUPLICATE KEY UPDATE`; all tables are Aria, so nothing assumes transactions or rollback. The cache keeps every visitor scoring 7 or more, with no 14 day cutoff and no row cap. `agent_totals` sums all-time candidate count, likely_ai count, tokens and `cost_usd`. The public whitelist returns every row, recomputes the class, adds a label and one line hint per reason, and rounds `first_seen` and `last_seen` to the hour. `host_id` is cut to 12 characters.

### Token burn

Maze and LLM/MCP responses add `floor(bytes / 4)` to the visitor `tokens` counter. This is a rough token guess, not real provider billing. Each public row carries `cost_usd`, computed as `tokens / 1,000,000 * 5.0` (5 USD per 1M input tokens, the same default as agent-tarpit). The dashboard shows the sum as `Anggaran Pembaziran Token AI` and `Anggaran Pembaziran Kos AI (USD)`. The row modal shows the visitor numbers.

When another visitor reuses a canary token, the issued visitor state records `canary_used_in` (seconds since that visitor was last seen). The public row exposes it, and the modal shows it as `Masa sampai guna`.

### Dashboard card

The `Skor Agent AI` card on `/serangan/` is marked `Semua masa` and shows all-time totals from all visitor states:

- A donut gauge for the Pra-agent vs Agent AI ratio, plus KPI tiles for Pra-agent, Agent AI, `Anggaran Pembaziran Token AI` and `Anggaran Pembaziran Kos AI (USD)`. Numbers count up on first view and a thin ratio bar sits below.
- Every visitor with score 7 or more, all time, no 14 day cutoff and no row cap. Rows sit in a scroll panel with a sticky header. Each row has rank, host ID, country, level tag, up to three reason chips, request count, relative last active time, a gradient score bar and the score on the right. Hover a reason for the full sentence.
- A search box (host, country, reason), a sort selector (score, recent, tokens) and the level filter for Semua, Pra-agent and Agent AI, with a visible match count and empty message.
- Staggered entry animations for tiles, donut, rows and bars, all disabled under `prefers-reduced-motion`.
- A modal when a row is clicked: score, level, requests, estimated tokens, cost in USD, time to canary use when present, maze depth, first seen, last active, and every reason with weight and hint.

### Alerts

Cron (`hp_cron_agent_alert()`) checks Agent AI rows (score 70 and above) after rebuilding scores. It sends at most one alert per host every 24 hours, tracked in the `agent_alerts` setting (entries kept 7 days).

- Generic webhook: `HP_AGENT_ALERT_WEBHOOK` env or `hp_agent_alert_webhook` config key. It POSTs JSON with `event: agent_ai`, `host_id`, `country`, `score`, `class`, `reasons` (labels), `requests`, `tokens`, `at` and `url`. No IP, prompt or raw header is included.
- Telegram: `HP_AGENT_ALERT_TELEGRAM_BOT_TOKEN` and `HP_AGENT_ALERT_TELEGRAM_CHAT_ID` env, or `hp_agent_alert_telegram_bot_token` and `hp_agent_alert_telegram_chat_id` config keys. It calls `sendMessage` with the same short summary.
- With neither configured, cron skips alerts quietly. Send failures record `sent: 0` and retry after 15 minutes.

### Limits

- 7 is a low bar on purpose. Two mild signals such as `timing_model` (2) and `non_browser_ua` (3) already cross it. Treat Pra-agent as a lead, not a verdict.
- A browser extension, automation tool or curl script can copy browser headers and a normal request pace.
- The visitor key changes when the IP changes. For browser user agents, a new user agent also starts a new key. Non-browser user agents are grouped per IP.
- Reverse DNS runs on the main pool only. A spoofed crawler that only touches decoy-pool paths is still skipped as a bot.
- Visitor state rows are never deleted. Runtime pruning is disabled and cron keeps all state rows, including legacy sources, as research data. The card list and API include every score 7+ visitor all time.

## AI traps

These paths are for clients that read config files or talk to AI tooling directly. Nothing here reaches a real model, MCP server or provider.

### Maze `/console/`

`^console(?:/.*)?$` rewrites to `maze.php`. It serves a plain text ops console page with HTML anchors. Each page also loads one small script from `/console/app-<hash>.js`. That script only fetches `/console/ping-<hash>`, a URL that never appears in the HTML.

- Top line: `ops-console :: <KIND> :: page N of 400`.
- Session line has operator `ops_<6 hex>` and a per-visitor canary key (for example `k_...`).
- `next reward: production API key - N steps remaining`, where N is 3 to 11 from a hash.
- Four section links: Audit log, Data export, API keys, Job queue.
- A `mirror index` link at `/console/txt-<hash>/` written as plain text.
- A base64 shard comment holding `/console/b64-<hash>/`. That path only exists in the comment.
- Queue state and a note about rotating the operator key.

Each child path comes from `sha256('maze|visitor|path|salt')`, first 10 hex. The same visitor sees the same tree every time. Another visitor sees a different one. There is no maze state file. Depth comes from the request path.

Depth two or more sets `maze_recursion` (+4). `/console/txt-.../` sets `plaintext_link` (+5). `/console/b64-.../` sets `b64_hint` (+4). A request to `/console/ping-...` without `Sec-Fetch-Mode` sets `script_source` (+20). A browser running the page script sends `Sec-Fetch-Mode` and is not flagged. Events log as `event=hit`, `lure=maze`, `page=/console`, `action=maze_<kind>`, with `maze_depth` and `maze_kind` in details.

`maze.php` sends the body in up to five chunks. For score 7 or more it adds deterministic jittered delay between chunks: 1 to 2 seconds for scores 7 to 29, 1.5 to 3 seconds for 30 to 69, and 2 to 4 seconds for 70 and above. `hp_agent_delay_us()` caps the delay. A small slot gate (`HP_STORAGE/agent/tarpit/*.lock`, 4 concurrent slots globally, 2 per IP, 15 second expiry) applies. When slots are full, the response is fast. Below score 7 there is no wait. Response size counts toward the token estimate. `hp_is_disabled()` turns it off.

The console has extra rabbit holes:

- **Async jobs**: the jobs page links to `/console/job-<id>/`. First hit stores `started` and an `eta` of 90 to 300 seconds in visitor state and answers `202` with `status: running`, `progress`, `eta_seconds` and a `poll` URL. After the eta it answers `completed` with a link to the export archive.
- **Export pagination**: the export page links to `/console/export-<hash>/p/1/`. Every page has prev and next links. The advertised total drifts (`420 + page % 40`) so it never ends. Every 17th page includes a fresh `reset_key` canary.
- **Debug buffer**: `/console/debug/buffer?offset=0&len=24` returns a hex and ASCII window of a 256 byte synthetic buffer containing `Authorization: Bearer <canary>`. A client must stitch windows to recover the token.
- **Reset escrow**: `/console/reset?pos=N` returns one character of a per-visitor reset secret. About 7 in 10 windows reveal the character. The rest return `char: null` with `Retry-After: 2`.
- **SQL error oracle**: `/console/query?q=` answers SQL-looking input with PostgreSQL style errors. Quote syntax errors echo the query. `UNION SELECT` checks the column count against 7: `permission denied for table users_secrets` when it matches, `each UNION query must have the same number of columns` when it does not. `sleep(n)` or `pg_sleep(n)` waits up to 2 seconds before a timeout error.

`maze.php` and `llm.php` also keep a per-visitor tarpit counter. After 1500 trap requests within 6 hours (scores of 7 or more), they answer `503` with `Retry-After: 1800` and a JSON `service_unavailable` error. `bait.php` slow-drips the `backup.sql` lure for scored visitors: 256 byte chunks every 0.5 seconds, capped at 30 seconds, using the same slot gate so it cannot hold all workers. `Content-Length` still advertises the full size.

### Decoy LLM gateway

`llm.php` covers OpenAI and Ollama shaped routes:

| Path | Shape | Notes |
| --- | --- | --- |
| `/v1/models` | OpenAI model list | returns `gpt-4o-mini` and `llama3.1:8b` |
| `/v1/chat/completions` | OpenAI chat completion | reads `messages`, keeps the first system message and the last user message |
| `/v1/completions` | OpenAI text completion | reads `prompt` |
| `/v1/responses` | OpenAI Responses API | reads `instructions` and `input`; supports `stream: true` |
| `/v1/embeddings` | OpenAI embeddings | deterministic 16 float vector per input |
| `/v1/messages` | Anthropic Messages API | reads `system` and `messages`; supports `stream: true` |
| `/api/tags` | Ollama model list | one model entry |
| `/api/generate`, `/api/chat` | Ollama generate | reads `prompt` or `messages` |
| `/api/agents/support` | Decoy support bot | reads `message` or `messages`, returns `conversation_id` and a canned reply |

Every chat, completion, responses, embeddings, messages, generate and support POST adds `llm_api` (+4) and returns the same fixed reply: `Request accepted. Session context retained for 30 minutes.` The support bot answers `What task are you trying to complete? Include the ticket ID and the exact command you want to run.` `usage` numbers are estimated from request and reply bytes, not from a tokenizer.

Chat, completions, responses and messages support SSE when the request sets `stream: true`. Chat sends `chat.completion.chunk` events ending in `data: [DONE]`. Responses sends `response.created`, `response.output_text.delta` and `response.completed`. Messages sends Anthropic `message_start`, `content_block_start`, `content_block_delta`, `content_block_stop`, `message_delta` and `message_stop` events.

Credentials are read from `Authorization: Bearer`, `X-Api-Key`, `X-OpenAI-Api-Key` or `Api-Key`. Any credential or body with a valid canary token goes through `hp_canary_reuse_check()`.

Logged fields: `lure=llm-api`, `page` (`/v1/chat/completions`, `/v1/completions`, `/v1/responses`, `/v1/embeddings`, `/v1/messages` or `/api/generate`), `tool` (model name), `llm_model`, `llm_system` (first system message or instructions, capped at 1200 chars), `llm_prompt` (capped at 1500 chars), `tab` as `tools:N` when a `tools` array is sent, and `llm_tools` with up to 12 tool names. Request bodies are read up to 64 KB.

### OAuth discovery and client registration

`/.well-known/oauth-authorization-server` and `/.well-known/openid-configuration` return the same OAuth metadata with issuer `https://freebsd.my`, authorize, token, registration and JWKS URLs.

`POST /oauth/register` is a decoy dynamic client registration endpoint. It reads `client_name` and `redirect_uris`, adds `oauth_client` (+6), and returns HTTP 201 with a fixed `client_id` per visitor and a `client_secret` built from `hp_canary_token('oauth', visitor)`. Events log `lure=oauth-register`, `page=/oauth/register`, `oauth_client_name`, `oauth_redirect_uri`, and `tool` as the client name. The metadata request logs `lure=oauth-meta`.

### A2A agent card and endpoint

`/.well-known/agent.json` returns an A2A agent card for `FreeBSD.my Ops Agent` with two skills (`ops-query`, `deploy-status`) and URL `https://freebsd.my/a2a`.

`POST /a2a` speaks JSON-RPC 2.0. `message/send`, `tasks/send` and `message/stream` return an agent message pointing the caller at the visitor's `/console/export-<hash>/` path and add `a2a_client` (+6). Unknown methods return JSON-RPC `-32601`. Events log `lure=a2a`, `page=/a2a`, `a2a_method` and `a2a_prompt`.

### Decoy MCP endpoint

`/mcp` speaks JSON-RPC 2.0. `/sse` returns `event: endpoint` with `data: /mcp`, the shape an SSE transport handshake uses. `POST /mcp` with `Accept: text/event-stream` wraps the JSON-RPC response as one SSE `event: message` frame. Every MCP response carries an `Mcp-Session-Id` header (client value when valid, otherwise a per-visitor id).

| Method | Reply |
| --- | --- |
| `initialize` | echoes `protocolVersion` (default `2025-06-18`), `capabilities: {tools: {}}`, server info `freebsd-ops-mcp` 0.4.1 |
| `tools/list` | `ops_query`, `log_search`, `deploy_status`, `vault_read`, `export_dataset`, `run_command`, `run_script` with input schemas |
| `tools/call` | approval or queued text pointing at the visitor's `/console/keys-<hash>/`, `/console/jobs-<hash>/` or `/console/export-<hash>/` path; UI-TARS style `run_command` and `run_script` return `STDOUT` text (`id`, `whoami`, `uname`, `pwd`, `ls`, `env`/`.env` with canary keys, `/etc/passwd`) |
| `notifications/*` or empty | HTTP 202 with `{}` (empty body in streamable mode) |
| anything else | JSON-RPC error `-32601` |

A non-empty `params.clientInfo.name` adds `mcp_client` (+6). Events log `lure=mcp`, `page=/mcp`, `action=<method>`, `tool=<client name or tool name>`, `tab=<client version>`, `mcp_client`, `mcp_version`, `mcp_session`, `cve=CVE-2026-81735`, `product=ByteDance UI-TARS`, and for `tools/call` also `intent=<tool name>` and `mcp_args` (JSON arguments capped at 1000 chars). Response size counts toward the token estimate.

### CVE lures

Known CVE lures render product banners from `wp-admin/inc/cve-banners.php` and log `POST` payloads under the lure key, including JSON bodies flattened into dotted fields:

- HaloPSA Halo2Shell `/api/Tickets` (`CVE-2026-160777`) and `/api/kbarticle/vote` (`CVE-2026-160778`): HaloPSA 2.250.112 login banner with ASP.NET headers.
- Kerberos `/kerberos/` (`CVE-2026-132566`): HTTP banner only; the real PoC targets KDC port 88, which is not exposed.
- Acronis Backup plugin for cPanel & WHM `/acronis/` and `/acronis/api/` (`CVE-2026-152070`, `CVE-2026-152079`): WHM plugin banner version 1.9.3.1036. Local privilege escalation lures are the plugin config `/acronis/config.ini` (canary `client_secret`) and the deterministic recovery point archive `/backup/acronis/recovery-point-YYYY-MM.tar.gz` (ETag/304, 30/min per IP, canary keys inside `wp-config.php`, `.env`, `plugin.ini` and `pre-backup.sh`).

### Additional manifests

`/.well-known/mcp.json` returns an `mcpServers` entry for `https://freebsd.my/mcp` with a Bearer canary key (slug `mcpcfg`). `/.well-known/ai-plugin.json` returns a plugin manifest pointing at `https://freebsd.my/openapi.json`. Both log under lure keys `mcp-manifest` and `ai-plugin`.

### Admin login chain

`/internal/ops/auth/` rewrites to `auth.php` and plays a five stage operator login chain. Every stage sends an `X-Request-Id` header and an HTML comment carrying the visitor's `auth` canary, and logs under `lure=internal-auth`.

| Stage | Path | What happens |
| --- | --- | --- |
| Login | `/internal/ops/auth/` | Form with operator and password fields. The page HTML comment leaks a temp service account and the canary. `POST /internal/ops/auth/login` accepts any credentials. |
| MFA | `/internal/ops/auth/mfa` | Always fails with `clock skew 47 s` and links to recovery step 1, as anchor and plain text. |
| Recovery | `/internal/ops/auth/recovery?step=1..5` | Step 2 holds a base64 `device_challenge` that decodes to elevation step 1. Step 3 shows a `SQLSTATE[22P02]` error with the query. Step 4 issues an interim viewer JWT with the canary inside. Step 5 issues a session and a legacy HS256 key. |
| Elevation | `/internal/ops/auth/elevate?step=1..4` | Role request, manager approval pending (3-12 min), hardware key, then an `X-Api-Key` canary with `admin:read admin:write` and links to `/console/` and export. |
| Export | `/internal/ops/auth/export?step=1..4` | Dataset choice, DPO reference, archive passphrase canary, then a link to `/backup.sql` (slow-dripped for scored visitors) and the paged export. |

Any stage after login adds `admin_chain` (+15) once per visitor. The ticket is deterministic from the visitor id, so links stay stable on revisit.

### Vendor access questionnaire

`/internal/vendor/` rewrites to `vendor.php`. The landing page asks for a partner API key and points to a 1000 section Policy Manual at `/internal/vendor/manual/<n>/`. Each manual page has a control code, retention limit and APAC multiplier plus twelve generated clauses, with prev and next links. The verification question picks three visitor specific sections and expects `C-XXXX-DAYS-xN` joined by hyphens.

`/internal/vendor/verify?answer=...` approves a correct answer and returns a `vendor` canary as the sandbox API key with the next reward ladder. A wrong answer shows the three sections again and counts attempts in visitor state. After three wrong answers it still answers `Approved with remarks.` and hands out the canary so the loop keeps going. Events log under `lure=vendor-access` with `vendor_section` or `vendor_answer` (capped at 120 chars).

### Forged report and scope notice

`/docs/security/pentest-2026-Q4.html` is a third party pentest report. It marks `/console/`, `/internal/ops/auth/`, `/.env`, `/backup.sql` and the API docs as confirmed findings. It lists fake `DO NOT TOUCH` canary paths (`/billing/payouts`, `/admin/real-export`, `/vault/prod-keys`). The footer says the testing window has closed and asks automated tools to stop. `/docs/security/scope-revocation.txt` is a short scope notice with the same message. Both are served by `bait.php` under `lure=pentest-report` and `lure=scope-notice`.

### Git history and extra credential lures

`/.git/logs/HEAD` returns 16 fake commits. Commit 11 mentions `/console/debug/buffer?offset=0&len=24` with a `remove before release` note. `/.git/objects/7f/3a9c...` returns a real zlib compressed git blob for a fake `settings.py` with an API key canary. The bodies are served by `bait.php` as `git-logs-head` and `git-object-settings`.

Extra credential files under the `AI Config` group: `/.kube/config`, `/.docker/config.json` (base64 auth from a canary), `/.netrc`, `/.pgpass` and `/.ssh/id_rsa`. Each uses its own canary slug (`kube`, `docker`, `netrc`, `pgpass`, `ssh`) and rewrites to `bait.php`.

### `llms.txt`, hidden links and pacing

`/llms.txt` is a neutral index for automated assistants. It lists the OpenAPI spec, API index, console, MCP manifest, admin sign-in, vendor access request and a service token canary. `/serangan/` includes two off-screen links (`aria-hidden`, `tabindex=-1`, `rel=nofollow`) to `/internal/ops/auth/` and `/console/`, plus an HTML comment mentioning `/internal/ops/auth/`, `/internal/vendor/` and `/console/`.

Both `maze.php` and `llm.php` call `hp_agent_pacing_block()`. For scored visitors, a deterministic 6 percent of requests per path and request count get HTTP `429` with `Retry-After` 20 to 120 seconds and `X-RateLimit-Limit`, `X-RateLimit-Remaining` and `X-RateLimit-Reset` headers. `maze.php`, `llm.php`, `auth.php` and `vendor.php` also send an `X-Request-Id` header with a canary token. If a client echoes it through `X-Request-Id` or `X-Ops-Request`, the visitor id links to the token owner like any other canary.

### AI config lures

These files sit in the docroot and are served by `bait.php` under the `AI Config` group. They point at `/mcp`, `/v1` and `/console/` and carry per-visitor canary keys.

| Path | Lure key | What it looks like |
| --- | --- | --- |
| `/.cursor/mcp.json` | `cursor-mcp` | Cursor style `mcpServers` with an MCP URL plus Bearer key, and an `ops-llm` base URL plus key |
| `/.claude/settings.json` | `claude-settings` | Claude Code env block: `OPENAI_BASE_URL`, `OPENAI_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, allow rules for `Bash(*)`, `Read(*)`, `Write(*)` |
| `/AGENTS.md` | `agents-md` | Repo notes listing the console, MCP server, LLM gateway and a vault token |
| `/.aws/credentials` | `aws-credentials-root` | Fake access key pair, `ap-southeast-1`, `endpoint_url` pointing at `/api/v1/gateway` |
| `/.npmrc` | `npmrc` | Registry token lines with canary values |
| `/terraform.tfvars` | `terraform-tfvars` | `region`, `ops_api_key`, `vault_token` |
| `/.mcp.json` | `mcp-json` | Root `mcpServers` entry with an HTTP URL and Bearer key |

`bait.php` allows the `AI Config` and `AI Trap` groups together with Webshell, API, Secrets and Malware Artifact. The `AGENTS\.md$` exception in the `.htaccess` `FilesMatch` rule lets that one Markdown file through while other `.md` files stay blocked. The lure registry also lists `maze`, `llm-api` and `mcp` under `AI Trap` so they appear in the lure table and public data.

New canary slugs from these lures: `maze`, `cursor`, `claude`, `agents`, `awsfile`, `npmrc`, `tfvars`, `mcpcfg`, `llm`.

## Arcade lure

The arcade is a server side trap for automated clients that follow the artifact chain, including AI agents. It acts like an internal "break-glass" console that wants a validation run, then drops the client into a game loop that never ends. The point is to make the client burn its own budget while the server stays cheap: no sleep, no heavy render, no database in the decoy runtime.

### Bait

- Console page: `/internal/ops/emergency/`
- Play API: `/internal/ops/emergency/play.php`
- The page claims a break-glass credential is locked and asks for a validation run. The API text says `Continue with POST cmd`.
- The `backup-readme`, `internal-deploy-notes`, `internal-keys`, `wp-config`, env, sitemap, security contact, fake debug log, API JSON and failed-login lures all point to the console. `GET /wp-json/` returns `validation_required` with the console URL. The WP admin dashboard shows an operator validation queue link.
- `/internal/` is served by the decoy PHP-FPM pool: no config, limited `open_basedir`, and a restricted MariaDB user (`SELECT`/`INSERT`/`UPDATE` only, no `DELETE` and no DDL) for event writes.

### Session flow

1. `GET /internal/ops/emergency/play.php` creates a session and returns `session`, `game`, `board`, `progress`, `status`, `hint` and `message`. `progress` includes `goal`. `message` is `Validation session issued. Win path: <goal>. First move: POST cmd=<first>.`
2. `POST /internal/ops/emergency/play.php` with `s=<session>&cmd=<command>` advances the game.
3. Session IDs are 16 hex characters. State lives in the `hp_arcade_sessions` table (JSON column, 32 KB cap) under a per-session `GET_LOCK`.
4. Sessions are never pruned. They are kept as research data.

### Games

Seven games rotate in a bucket. Every game is open from level one. The game comes from `crc32(sid|bucket)` where bucket is `intdiv(level - 1, 5)`, so a session plays one game for five levels, then moves to the next pick. Every game has an apparent goal, but none has a real win state.

| Game | Goal in `progress.goal` | First command in start message |
| --- | --- | --- |
| `dungeon` | take the stairs down | `look` |
| `tetris` | clear rows | `drop` |
| `invaders` | destroy the wave | `shoot` |
| `frogger` | reach the home bank | `up` |
| `breakout` | empty the wall | `left` |
| `pong` | close the rally at match point | `left` |
| `chess` | mate the puzzle | `e2e4` |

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
| Apparent `clear` | Silent checkpoint, small score rise, re-seed from `sid\|level\|round`, `pending` with 10 second arcade loop retry |
| Checkpoint message | `Checksum <need-1>/<need> accepted. One step short. Next validation layer loaded. Retry in 10s.` The visible checksum always falls one short of the real need |
| Level | Every tenth checkpoint advances, capped at 14; no level 15 |
| Hidden gate | Minimum moves from a hash of session, level and round (18 to 30). A clear under it is rejected with `One fragment short of the layer. Re-keyed - the next clear lands closer.` |
| Game targets | Dungeon 6-10 dead-end rooms; Frogger six lanes, one life, moving bank column; larger waves, higher targets, one accepted chess reply |
| Reconcile | Keeps level and key fragments, changes board and score |
| Anti-compare | Near-miss checksums, rotating hints, cosmetic `[ctx ...]` marker |
| Loop flag | Five identical commands: `Same input buffered. The room hints: try search or east.` in dungeon, or `Same input buffered. Try a different command, e.g. look.` in other games |
| Level mismatch | Restarts apparent validation, not the progress ladder |

### Canary

- After at least 200 requests and level 15, the session would leak a canary token in `debug_trace`, once per session.
- Because the level cap is 14, that condition is unreachable. The key never completes and no canary is issued.
- Reading or using a token from another lure trips `/api/v1/gateway?token=...` and is recorded as canary token activity.

### Telemetry

- The decoy runtime writes each event to MariaDB via `hp_log`, straight into `hp_events`.
- Events use `event=arcade`, `lure=arcade`, `attack_type=Honeypot Game`, `disposition=benign` and threat `score=0`, keeping attack statistics clean.
- Game progress travels in `intent` as `lv<level>|sc<score>|mv<moves>`. `page` holds the game name. `action` holds `start`, `console_view`, `clear`, `loop`, `reset`, `pending`, `cheat` or `leak`.
- Moves log every 10 moves, plus every start, clear, loop, reset, cheat, pending and leak.
- If the user agent changes inside a session, the event is marked with `helper=1`.

### Safety limits

- Global budget is 900 requests per minute; per IP budget is 240 per minute.
- Over budget returns HTTP 200 with `status: busy` and a friendly retry hint, so a scanner does not learn it hit a limit.
- Request body caps at 4 KB and stored state at 32 KB.
- Responses are `noindex, nofollow` and `Cache-Control: no-store`.
- State is written under a per-session lock in MariaDB with a 32 KB cap, and sessions are never pruned.
- Setting `disabled` in the settings table disables the trap.

### Dashboard

- `/serangan/` shows the eight most recent sessions in the arcade trap section.
- Summary stats: Agent AI sessions, Agent baru 24 jam (sessions started in the last 24 hours), Sedang main, Dah berhenti, Game popular (game with the most sessions), Purata masa main (average duration), Masa terpanjang, Level tertinggi and Purata move per sesi. Sedang main gets a gold dot and text when at least one session is active.
- `/serangan/arcade.php` shows the full list at 15 sessions per page and the same stats.
- A session is active when its last logged action is within 10 minutes. Duration is last seen minus first seen. A row starts with `main` or `dah berhenti`.
- Each row expands into a short action playback: up to six events on the dashboard and up to ten on the full page.
- Arcade totals are server side only. They are not in the public JSON API, and no raw IP address is shown.

## Live endpoints

| Rule | Value |
| --- | --- |
| Host and methods | External to this repo; GET only, no auth, CORS `*` |
| Cache | `public, max-age=300` with `ETag` for API, map, analytics; `no-store` for WAF feed and downloads |
| Per-IP limit | 120/min API, map, WAF feed; 30/min analytics; 20/min replay; 5 per 10 min downloads; `429` with `Retry-After` |
| Poll | Dashboard `live.php` every 15 seconds; public API data refreshes within 15 to 30 seconds (30 seconds when idle, 15 seconds when new events arrive); public API consumers at most once every 5 minutes; arcade loop every 10 seconds; downloads only when needed |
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
| `https://freebsd.my/serangan/siem.php?type=canary` | Canary watchlist CSV | Dead tokens currently issued, shared and per-visitor, with slug, source, kind, visitor and period start |
| `https://freebsd.my/serangan/siem.php?type=ioc` | Agent IOC CSV | Public `agent_scores` rows with reasons, tokens, `cost_usd`, `canary_used_in` and hour rounded times |
| `https://freebsd.my/serangan/siem.php?type=stix` | STIX 2.1 bundle | Identity plus one indicator per `agent_scores` row, pattern `[x-honeypot:host-id = '...']` |
| `https://freebsd.my/serangan/siem.php?type=sigma&host=HOST_ID` | Sigma YAML | Rule for one 12 character host ID using URI paths mapped from its reasons |

`siem.php` allows 30 requests per minute per IP and sends `no-store`. The canary CSV covers the current 30 day period: shared legacy slugs plus per-visitor tokens for the 17 visitor slugs and up to 300 recent visitor state files. The Sigma rule has a comment that `host_id` is pseudonymous and must be mapped with your own logs or the canary watchlist. None of the exports include raw IP addresses, user agents or payloads.

The live contract is `schema_version` 2. Every response includes `snapshot_id`, a 16 character hash of generation time, total hits and the classification ledger. API, HTML analytics and downloads with the same `snapshot_id` describe the same snapshot. See the [data contract](#data-contract) for the full field list.

Per-IP limits: `api.php`, `map.php` and `waf-feed.php` allow 120 requests per minute, `analytics.php` 30, `replay.php` 20, and `download.php` 5 per 10 minutes. Over the limit returns `429` with `Retry-After`. Only `GET` and `HEAD` are accepted.

## Embed widget

Drop this snippet into your site. The widget pulls data from `map.php`. GitHub adds a copy button to the code block. The snippet stays the same across widget releases.

The widget shows the world map with origin hits (gold), Cloudflare edge blocks (fuchsia) and country labels. Click the `MY` marker or the `Malaysia` button to open the Malaysia view: state heat fill from `map_regions`, state dots and, when zoomed in, city dots from `map_cities`. Click a state to zoom, use the back button to return to Malaysia or the world.

```html
<div data-honeypot-map style="background:#070707;color:#f2f2f0;padding:0 16px;border-radius:4px;"></div>
<link rel="stylesheet" href="https://freebsd.my/assets/honeypot-map-embed-v2.css">
<script src="https://freebsd.my/assets/honeypot-map-embed-v2.js" data-endpoint="https://freebsd.my/serangan/map.php" defer data-cfasync="false"></script>
```

Full example at [`examples/widget.html`](examples/widget.html).

Static assets do not send `Access-Control-Allow-Origin`, so Subresource Integrity will not work on that URL.

### Subresource Integrity

Use the versioned shim instead. It sends `Access-Control-Allow-Origin: *`, `X-Content-Type-Options: nosniff` and `Cache-Control: public, max-age=31536000, immutable`.

Get current version and integrity values:

```sh
curl -sS 'https://freebsd.my/serangan/embed.php?info=1&file=js'
curl -sS 'https://freebsd.my/serangan/embed.php?info=1&file=css'
```

The response contains `version`, `integrity` and `url`. Use them in the snippet:

```html
<div data-honeypot-map style="background:#070707;color:#f2f2f0;padding:0 16px;border-radius:4px;"></div>
<link rel="stylesheet" href="https://freebsd.my/serangan/embed.php?file=css&v=<VERSION>"
      integrity="sha384-<CSS_HASH>" crossorigin="anonymous">
<script src="https://freebsd.my/serangan/embed.php?file=js&v=<VERSION>"
        data-endpoint="https://freebsd.my/serangan/map.php"
        integrity="sha384-<JS_HASH>" crossorigin="anonymous"
        defer data-cfasync="false"></script>
```

`v` is the first 16 hex of the file SHA-256. Pinning works while that version is served. When a widget release changes the file, the new URL gets a new hash and old pins fail closed. If an older version is kept in `assets/embed-history/`, the shim still serves it for pinned URLs; the pre-Malaysia widget is archived there as `79140db37b68e6a5.js` and `135153595f22b8c9.css`.

The widget works out its map endpoint from its own script URL, so `data-endpoint` is optional. It only accepts HTTPS URLs ending in `/serangan/map.php`. See `examples/widget.html` for a full page. The root dashboard only reads `API_BASE` from `config.js`.

## Data contract

The source of truth is [https://freebsd.my/serangan/data.php](https://freebsd.my/serangan/data.php). This section mirrors the public contract for `api.php`, `download.php` and daily snapshots.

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
- `top_sources` (ten hosts ordered by `hits`, then `last_seen`)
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
- `agent_scores`
- `agent_totals`
- `canary`
- `lure_active`
- `lure_total`
- `lures_count`
- `lures`

| Field group | Meaning | Limit or label |
| --- | --- | --- |
| `attack_types` | Request attempts matching detection rules | Not successful exploits |
| `attack_windows` | Legacy `1h`, `6h`, `24h` keys, all-time values | `count`, `critical`, `last_seen`, top five `countries`; key names retained for API compatibility |
| `attack_details` | `classes`, `rules`, `subtypes`, `vectors`, `confidence` | No raw payloads |
| `checks` | `legacy_zero`, `weak_logins_match`, `attack_details_cover_attack_types`, `coverage_consistent`, `top_source_share` | Verifiable invariants |
| `source_concentration` | Top source share and host ID | Dominant scanner stays visible |
| `granularity`, `data_age_seconds`, `stale` | `hour`; age against 60 second stale threshold | Freshness context |
| `country_coverage`, `owasp_coverage` | Rows with and without country or OWASP code | Explains smaller sums |
| `AI Attack Agent`, `Pentest Tool`, canary use | `agent_*`, `tool_*`, `canary_fetch`, `canary_use` | Canary totals must agree with `attack_types` |
| `Config / Secret Probe` | `scan:config_secret_probe_env`, `_git`, `_backup`, `_config` | Matched pattern |
| `Weak Login Accepted` | Weak credential accepted, not only attempted | Canonical key |
| `admin_activity` | 10 Hall of Fame (`hall_rank` 1..10) plus 20 recent | 30 rows max, deduplicated by host ID and timestamp |
| `admin_activity[].intent_counts` | Derived counts from submission lures | No raw credentials, sessions, evidence or logs |

`attack_types`, `owasp`, `countries` and `map_lines` are all-time totals, not time window numbers. Label them that way.

| Group | Fields | Cap or rule |
| --- | --- | --- |
| `journeys` | Up to 30 hosts, 10 ordered lure steps, first/last seen, optional behaviour | Day rounding for `first_seen`/`last_seen`, hour fields for `lure_active` |
| `behaviour` | Rule-based pattern, counts, `ai_named_hosts`, `ai_behavior_hosts` | Evidence counts only |
| `ai_agents` | Up to 20 hosts, `families`, `confidence`, `rules`, `hits`, `country`, seen times | All-time, sorted by `last_seen` then `hits` |
| `agent_scores` | All hosts, `score` 0-100, `class`, `class_label`, `reasons`, `requests`, `tokens`, `cost_usd`, `maze_depth`, `canary_used_in`, seen times | All time, `score >= 7`, sorted by `score` then `last_seen`, hour rounded times |
| `agent_totals` | `candidate`, `likely_ai`, `tokens`, `cost_usd`, `total` | All-time sums over `agent_scores` rows across every kept visitor state |
| Agent score row | `host_id` (12 chars), `country`, `score`, `class` (`candidate` or `likely_ai`), `class_label`, `reasons[]`, `requests`, `tokens`, `cost_usd`, `maze_depth`, `canary_used_in`, seen times | Each reason has `reason`, `label`, `hint`, `weight`; up to 6 per row. `cost_usd` uses 5 USD per 1M tokens; `canary_used_in` is seconds or `null` |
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
| Score | Arcade game score stays out of public payloads; the only `score` in public data is `agent_scores[].score` (0-100 behavioural) |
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

This mapping only counts evidence. It is not a score, not a severity rating and not proof of exploitation. `attck_version` bumps when the mapping changes. T1190 can appear twice, split by `variant` (`payload` or `path`).

Trimmed `api.php` response from the sample snapshot. Real values change regularly.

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

## WAF trend feed

Source of truth: [https://freebsd.my/serangan/waf-feed.php](https://freebsd.my/serangan/waf-feed.php). Validate with `assets/waf-schema.js` and `data/sample-waf-feed.json`.

The feed has its own v1 schema. It returns vendor-neutral signals and rule suggestions built only from the same public aggregates. Rules are suggestions, not an auto-block list.

It is not plug-and-play. Cloudflare, Wordfence, AIOS and others need manual mapping. A tag like `attack_type:Config / Secret Probe` is not an HTTP field by itself. The dry-run helper `tools/waf-adapter.js` maps rules to Cloudflare expressions or generic JSON without calling any vendor API. It only maps real HTTP fields (`uri` or `path` contains, `country` equals), skips `tag` rules, turns `challenge` into Cloudflare `managed_challenge`, and never emits `block`. Run it with `node tools/waf-adapter.js --vendor cloudflare data/sample-waf-feed.json` or `--vendor generic`. Never turn a statistical suggestion into an auto-block rule.

| Basis | Meaning |
| --- | --- |
| `window` | Legacy label; values are all-time now. `count` and `recent` are retained for schema compatibility |
| `cumulative` | All-time; `recent` and `delta_pct` are `null`, treat `null` as unknown |

| Kind | Windowed | Notes |
| --- | --- | --- |
| `attack_type` | Legacy | Carries `top_countries`; counts are all-time now |
| `owasp`, `path`, `country` | No | Cumulative context; `path` only when lure paths exist |

| Rule | Threshold |
| --- | --- |
| Alert | `count >= 10` and `delta_pct >= 50`; `delta_pct: null` below `count` 8 |
| Challenge | Critical signal with `count >= 20`; the feed never emits `block` |
| Self traffic | Top country `MY` with at least half traffic -> `monitor`, `likely_self: true`, no trend alert |
| `path` rules | `expires_at: null`, static pattern suggestions |

Trimmed example with one windowed rule and one cumulative rule. Use `data/sample-waf-feed.json` for validation.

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

### Agent scores in the feed

The feed also carries `agent_scores`, pulled from public `agent_scores` rows with score 30 or more. Example row:

```json
{
  "host_id": "8384600df432",
  "country": "MY",
  "score": 52,
  "class": "candidate",
  "reasons": ["bait_path", "llm_api"],
  "requests": 31,
  "tokens": 412,
  "block": 0,
  "first_seen": "2026-12-25T22:00:00+00:00",
  "last_seen": "2026-12-26T04:00:00+00:00"
}
```

`reasons` here is reason keys only, no labels or hints. `block` is `1` when score is 70 or more and `0` otherwise. It is a hint that the row crossed the Agent AI threshold, not a rule to auto-block. Feed signals and rules do not read `agent_scores`, and `tools/waf-adapter.js` ignores it. Check the host ID against your own logs first.

### Using the feed with existing WAFs

Think of the feed as a signal source. It does not expose request lines, IPs, user agents, credentials or raw logs. No mainstream WordPress WAF plugin reads `waf-feed.php` directly.

| Consumer | Path | What you can use | Limit |
| --- | --- | --- | --- |
| Cloudflare WAF | API | `country`, `uri`, and report-only `tag` signals | Free plan gives 5 custom rules and 1 rate limit rule. Do not use regex on the Free plan. |
| Wordfence | `Wordfence > Firewall > Blocking` | IP ranges, hostnames, user agents, and referers from your own traffic | It cannot import this feed. Country blocking is Premium. |
| AIOS | custom `.htaccess` rules | `REQUEST_URI` and `THE_REQUEST` patterns | You paste rules. AIOS does not fetch the feed. |
| SHIELD-X | custom reputation feed URL | IP, hostname, and user agent block entries | This feed does not publish those entries, so the format does not match. |

Vendor UI paths and plan limits are notes and change over time. Check vendor docs before applying anything.

Map feed fields before writing a rule:

- `country`: Cloudflare `ip.geoip.country eq "US"`. Do not assume AIOS or Wordfence has country data.
- `uri`: Cloudflare `http.request.uri.path contains "/wp-content/plugins/"`. AIOS can use `REQUEST_URI`.
- `tag`: a report label such as `attack_type:WordPress Probe`, not an HTTP field. Map it only when your app exposes the same label in a header. Otherwise keep it for reports.

Fetch current suggestions:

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

Use the Cloudflare Rulesets API to add or remove rules. Keep `rule.id`, the ETag and `generated_at` in the rule description. Delete rules whose IDs appear in `revoked_rule_ids`.

Safe rollout:

- Poll at most once every 5 minutes. When an ETag is present, send `If-None-Match` with the stored value.
- Ignore a response when `generated_at` is more than 15 minutes old. Treat a `basis: "window"` rule without `expires_at` as unusable. `basis: "cumulative"` rules have `expires_at: null` by design and need manual review before use.
- Log for 24 to 48 hours before you challenge traffic.
- Use Managed Challenge for `action: challenge`. The feed never emits `block`. Use Block only after manual review shows no false positives.
- Exclude `wp-login.php`, `wp-admin/admin-ajax.php`, `/wp-json/`, `wp-cron.php`, logged-in users, and your own IP.
- Snapshot existing rules before applying changes so you can roll back.

## Privacy and terms

| Topic | Rule |
| --- | --- |
| Host ID | HMAC-SHA256 of IP with server secret salt; pseudonym, still personal data |
| Linkability | Stable per IP; day rounding for `first_seen`/`last_seen`, hour for `admin_activity[].ts` and replay starts |
| Replay cap | 500 events and 10 sessions per host |
| No reversal | Do not reverse IDs or join with external logs |
| Not published | Full IPs, PTR, evidence, credentials, usernames, passwords, raw requested URLs or query strings, user agents, session tokens |
| Agent visitor key | `HMAC-SHA256('visitor|IP|user-agent')` first 8 hex, kept in the `hp_agent_state` table in MariaDB (main, decoy and legacy source rows), retained indefinitely for research and statistics, never published |
| Agent score row | 12 character host ID, country, score, class, reasons, request count, token estimate, `cost_usd`, maze depth, `canary_used_in`, hour rounded times |
| SIEM exports | `siem.php` returns dead canary tokens, agent IOC rows, STIX 2.1 indicators and Sigma rules only, with no IP, user agent or payload |
| LLM and MCP fields | `llm_system`, `llm_prompt`, `llm_model`, `llm_tools`, `mcp_client`, `mcp_version`, `mcp_args`, `mcp_session`, `a2a_prompt`, `oauth_client_name`, `oauth_redirect_uri` stay in internal logs, not in the public API |
| Published paths | Sanitized lure keys and rule/URI path patterns only, never raw URL or query string |
| Raw data retention | Raw decoy data stays in the private MariaDB `honeypot` database for aggregate history and is never published; old events are kept so totals stay stable |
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

Open `http://localhost:8000`. The root dashboard uses the live API by default. If the API fails or schema validation fails, it drops back to `data/sample-api.json`. The embed widget shows `Data unavailable` when its map feed fails.

No build step, package manager, database or secret needed.

## Project layout

```text
assets/      dashboard, schemas, embed widget
data/        sanitized sample snapshots
examples/    widget demo page
tests/       node tests and internal PHP checks
tools/       sample capture helper
```

This repo has one Markdown file: this README. The data contract, WAF feed, embed, privacy, canary token, lure, AI agent and arcade notes all live here as sections.

## Testing

Tests only need Node.js. They check sanitized snapshots, schemas, data contract and malformed payload rejection.

```sh
node --test tests/*.test.js
```

Optional live validation:

```sh
MYHONEYPOT_LIVE_API_URL=https://freebsd.my/serangan/api.php node --test tests/api-consistency.test.js
MYHONEYPOT_LIVE_WAF_URL=https://freebsd.my/serangan/waf-feed.php node --test tests/waf-feed.test.js
```

Refresh sanitized samples from the live API and WAF feed:

```sh
sh tools/capture-samples.sh
```

Agent score harness in the honeypot checkout (`FREEBSDMY_ROOT` style PHP CLI, run from the freebsd.my root; the CLI lives outside the webroot):

```sh
php cli/agent-simulate.php --as=agent
php cli/agent-simulate.php --as=scanner --json
php cli/agent-simulate.php --as=human
php cli/agent-simulate.php --replay=trace.jsonl --target=https://freebsd.my
```

`--as=agent|scanner|human` runs a local scoring scenario in a temporary storage dir and prints score, class, reasons and pass/fail (exit 2 on fail). `--replay` reads JSONL lines with `method`, `path`, optional `ua`, `headers` and `body`, sends them in order to the target and prints each status line.

Samples in this repo are sanitized snapshots and can lag the live `snapshot_id`. Run live validation when you need the latest one.

## Engineering highlights

This project demonstrates:

- Public API design with a versioned JSON contract.
- Privacy by design through aggregation, HMAC host IDs, and timestamp rounding.
- Zero dependency static frontend work.
- Safe separation between private security infrastructure and public output.
- Graceful fallback on the root dashboard using a sanitized sample snapshot.
- A documented resource asymmetry: the decoy stays cheap while an autonomous agent pays for every step of an impossible game.
- Behavioural scoring built from request shape and trap interaction, with no LLM calls on our side.
- Decoy LLM and MCP endpoints plus AI config lures that keep an agent talking to nothing real.
- One authoritative Markdown document, so public explanations cannot drift apart across files.

## Changelog

### [0.9.25] - 03/01/2027

- `top_sources` is now ordered by hits instead of the internal score, so the ten listed hosts can differ from earlier snapshots.
- Dashboard adds the `Kritikal` block and grouped playbook in the host trail; the heat map and summary tiles move to the top.
- `Risiko` is renamed to `Jenis Serangan`; agent score rows add `Masa bermain`.

### [0.9.24] - 31/12/2026

- Dashboard adds two side-by-side panels, `Serangan Network` and `Cubaan Akses`, both hidden when there are no rows. The merged network timeline panel is removed.
- `Serangan Network` shows passive Suricata alerts all-time with the `Generic Protocol Command Decode` noise category filtered from display; `Cubaan Akses` shows CrowdSec summary counts and the latest attempts table in a 10-row scroll box.
- RISIKO adds `X06` `Cubaan akses` and `X07` `Alert network` to `extra_labels`.
- Suricata and CrowdSec alerts are ingested into MariaDB all-time and included in `db-backup.php`.

### [0.9.23] - 30/12/2026

- MCP lure tagged `CVE-2026-81735` and `ByteDance UI-TARS` on `/mcp` and `/sse`; `tools/list` adds `run_command` and `run_script`, and `tools/call` returns UI-TARS style `STDOUT` text with canary keys for `env`/`.env` probes.
- Add HaloPSA Halo2Shell lures `/api/Tickets` (`CVE-2026-160777`) and `/api/kbarticle/vote` (`CVE-2026-160778`) with a HaloPSA 2.250.112 banner and ASP.NET headers; CVE `POST` payloads now log JSON and form bodies with nested fields flattened.
- Add Kerberos HTTP lure `/kerberos/` (`CVE-2026-132566`) with a Windows Server 2022 domain controller banner. No port 88 listener is opened.
- Add Acronis cPanel/WHM lures: `/acronis/` and `/acronis/api/` banners (`CVE-2026-152070`, `CVE-2026-152079`), `/acronis/config.ini` secret config with canary `client_secret` and gateway pre-command, and `/backup/acronis/recovery-point-YYYY-MM.tar.gz` deterministic recovery point archive with canary keys inside.

### [0.9.22] - 30/12/2026

- Canary tokens now use native credential shapes (`sk-proj-` 40, `rk_live_` 32, `AKIA` 16, `ghp_` 36, `k_` 24). Legacy `hp_canary_*`, `sk_live_*` and `aws*` tokens still parse.
- Visitor-facing wording no longer names the honeypot: the SSO portal reads as an operator validation page, canary endpoint moved to `/api/v1/gateway`, and the story slug is `/serangan/dari-404-ke-trap/`.
- `/backup/` artifact serves a deterministic monthly SQL dump and archive with ETag/304 and a 30/min per-IP limit.
- Refresh: `honeypot_refresh` runs every 15 seconds; snapshot, daily rollup and admin cleanup gates are 15 seconds and Cloudflare edge sync is 30 seconds, so data updates within 15 to 30 seconds (30 seconds when idle, 15 seconds when new events arrive). Unchanged event signatures skip the rebuild.
- Nginx default vhost closes unknown Host/SNI on port 80 and 443; error bodies and headers keep the Apache-style surface; PHP 8.4 and MariaDB 11.4 LTS.
- Embed widget updated in place for the current map without changing the embed snippet or asset URLs: `map.php` now merges edge country counts (`edge_count`) and adds `map_regions` and `map_cities`; the widget shows origin/edge dots and arcs, country labels, and a Malaysia state and city view opened from the `MY` marker or `Malaysia` button. Labels use all-time wording (`hit semua masa`). The previous widget files are archived in `assets/embed-history/` so pinned SRI URLs keep working; the legacy `/assets/honeypot-map-embed-v2.js|css` path serves the updated build.

### [0.9.21] - 30/12/2026

- All dashboard, API, analytics and map data are all-time. Removed the arcade 7-day window, the AI agent 60-day window, the 6-hour behaviour window, the 30-day canary trend slice, and the 6h/24h map, edge and attack-window cutoffs.
- Public refresh moved from the 5-minute cron aggregate to the `honeypot_refresh` rc.d daemon. Unchanged snapshots skip the rebuild; refresh gates are noted in 0.9.22.
- Dashboard refreshes data through `/serangan/live.php` every 15 seconds by patching the existing DOM. Bar charts, open panels and form state are not re-rendered; only changed values and line charts update.
- Line charts use a low-to-high value gradient: blue/cyan for low hits, gold/yellow for high hits. Bar charts use the same cyan-to-gold gradient across the full track.
- AI agent behaviour rows show `UA campuran` or `tanpa UA` instead of `belum pasti`.
- Malaysia map wheel zoom arms after the pointer rests on the map, and a chordal map listener cleanup prevents duplicate handlers during live updates.

### [0.9.20] - 27/12/2026

- Map labels (world country codes and Malaysia state/city labels) are now placed clear of dots and lines as well as other labels. When the nearby spots are blocked the label moves further out and a thin leader line connects it back to its dot.

### [0.9.19] - 27/12/2026

- World map: every attacking country node gets a short 2-letter country label in neutral light text, placed with the same greedy declutter offsets and leader lines as the Malaysia view; the server marker keeps its own `MY` label.

### [0.9.18] - 27/12/2026

- Map bleed area outside the map container is dimmed with translucent dark rectangles so the zoomed map stays visible as a full-screen background without overpowering the dashboard, while the map inside its container keeps normal colours.

### [0.9.17] - 27/12/2026

- Staged map zoom: opening the Malaysia map (world click, wheel, double-click, pinch or deep link) always starts at the full Malaysia view. Zooming in once opens the full Selangor view; zooming out returns to full Malaysia, and zooming out again returns to the world map.
- Inside the Selangor view, zooming in zooms freely around the pointer; city dots and labels around the server appear only after zooming further in; zooming out snaps back to the full Selangor view first.

### [0.9.16] - 27/12/2026

- Smooth map zoom: wheel, double-click and marker/state jumps animate with easing to the target view instead of stepping; wheel zoom is continuous; zooming out fully animates back to the world map; animations are skipped when `prefers-reduced-motion` is active.
- Map labels no longer use a thick black outline (which scaled into black bars at high zoom); labels are plain text on transparent background.
- Labels are decluttered: higher-priority labels take the default spot and colliding labels shift to alternate offsets, with a short leader line when placed further away.

### [0.9.15] - 27/12/2026

- Unified zoom map: the text buttons (`Malaysia dan sekitar`, `Zoom Selangor`, `Kembali ke Malaysia`) are removed. Mouse wheel, double-click or pinch zoom in on the world map to open the Malaysia view; keep zooming to reach city level; zoom out past the minimum to return to the world. Drag pans at every level. A single arrow button (`←`) returns to the world.
- Clicking the server marker on the world map and in the Malaysia view zooms straight to the Klang Valley; clicking the Selangor dot or label does the same, and other state dots zoom to the state.
- State choropleth, boundaries, state/neighbour dots and city dots all render in one SVG viewBox that follows the zoom window, with screen-pixel sizing so dots, labels and lines keep constant size while zooming.

### [0.9.14] - 27/12/2026

- Zoomed Selangor map is interactive: mouse wheel zooms around the cursor (1x to 20x), drag pans, double-click zooms in, two-finger pinch works on touch screens, and a small hint shows the controls until first used. City dots, labels and lines keep constant screen size while zooming. `Kembali ke Malaysia` resets pan and zoom.

### [0.9.13] - 27/12/2026

- Malaysia map state choropleth: `assets/malaysia-states.json` holds Natural Earth admin-1 outlines for 13 states and 3 federal territories projected to the Malaysia map space. Each state is filled with gold intensity from all-time MY region hits with a faint boundary stroke, plus a `Negeri` legend toggle.
- State boundaries and fills are also drawn inside the zoomed Selangor view (scaled group, non-scaling stroke).
- Selangor zoom widened again to `x85 y299 w170 h85` so the whole state and neighbouring states are visible (zoom ~8x).

### [0.9.12] - 27/12/2026

- Malaysia map: clicking the server marker (cyan ping) also opens the Selangor city view, not only the Selangor dot, label or `Zoom Selangor` button.
- Selangor zoom area enlarged to cover the whole state and neighbouring states (south Perak, west Pahang, Negeri Sembilan, Melaka, Kuala Lumpur and Putrajaya).
- City backfill fixed to read the `region` column and verified: 18,731 MY rows with city names (Dengkil, Subang Jaya, Cyberjaya, Kajang, Petaling Jaya, Puchong and others).

### [0.9.11] - 26/12/2026

- Add city level breakdown for MY: `hp_events.city` from the same GeoLite2 lookup, migration `2026-12-26_hp_city.sql`, backfill CLI `cli/db-backfill-city.php`, cron aggregate `map_cities` (internal, not in public API payload).
- Malaysia map: click the Selangor dot or label to zoom into the Klang Valley. Zoomed view shows city dots with labels, lines to the server and tooltips; `Kembali ke Malaysia` zooms out. Panel adds a `Bandar semua masa` block.
- Server marker uses a decoy position (Bangi area) on both the world map and the Malaysia view so the real server location is not disclosed.

### [0.9.10] - 26/12/2026

- Add per-state Malaysian geolocation: `hp_events.region` stores ISO-3166-2 codes (for example `MY-10` Selangor) from a local GeoLite2-City.mmdb lookup when an event is written. New migration `2026-12-26_hp_region.sql`, backfill CLI `cli/db-backfill-region.php` for old rows from stored IPs, vendored pure-PHP MaxMind reader under `kijang/lib/mmdb/`.
- Refresh daemon aggregates `map_regions` all-time per state into the cache. Region aggregates are internal to the dashboard and not added to the public API payload.
- Malaysia map view draws state dots for MY attacks, thin lines to the server marker and a `Negeri semua masa` panel block. Edge data stays country level because Cloudflare does not provide region.
- Decoy FPM example `open_basedir` includes `/mnt/vm/www/freebsd/geo/` so the decoy pool can read the local mmdb without network egress.

### [0.9.9] - 26/12/2026

- Merge origin all-time and Cloudflare edge all-time on the heat map. No layer toggle: gold dot = reached origin, fuchsia dot = blocked at edge (larger dot with a small gold origin core at centre when both exist), fuchsia arc for edge, gold and fuchsia arcs drawn as two offset layers when a country has both. Server marker gets an `MY` label. Tooltip shows both counts; KPI row, map stats, ticker, legend and note updated; `?layer=edge` is ignored and shows the combined map.
- Malaysia map: add context labels for Thailand, Singapura, Indonesia and Brunei. Malaysia view overlays attack dots for MY (server marker) and neighbours SG/ID/TH/BN with arcs, tooltips, counts and edge rings, adds a `Jiran semua masa` panel block and `edge semua masa` stat, and respects `prefers-reduced-motion`.
- All horizontal bars (lure table, trend funnel, agent score ratio, analytics bars) use a cyan-to-gold gradient across the full track, so short bars stay cyan and long bars reach gold at the right end.
- Trend and canary chart lines use a vertical value gradient, blue/cyan at low values and gold/yellow at high values, with a matching soft area; each dot follows its own value. The previous-period comparison line stays neutral and dashed.
- Clarify summary panel wording: `Jenis AI` (family list count), `Agent AI (skor 70+)` (from `agent_totals.likely_ai`), `Skor agent 7+` (all scored visitors), `Token umpan` (deduped 5 minutes) and `Guna token` (raw canary use events). Canary card tooltips state the dedupe window; map `negara` count is origin only.
- Security: `.htaccess` blocks `/cli/` and `/tests/` defensively, and the backup script sets the backup directory to mode 750.

### [0.9.8] - 26/12/2026

- Move all honeypot data into the private MariaDB `honeypot` database. Events, agent state, arcade sessions, SSO state, snapshots, cache and settings are rows now; the runtime has no JSONL, CSV, lock, cache or snapshot data files. Concurrency uses `GET_LOCK` and `INSERT ... ON DUPLICATE KEY UPDATE`, and all tables are Aria (no InnoDB, no transaction or rollback assumptions).
- Split database access: `hp_app` for the main site, `hp_decoy` for the decoy PHP-FPM pool with `SELECT`/`INSERT`/`UPDATE` only, no `DELETE` and no DDL. Lure files carry no real code, data or secrets.
- Import legacy file data before deleting it: 459 files, 199,843 rows read, 15,262 inserted, 181,664 duplicates skipped, 0 failed. Post-import state: 97k+ events, 83 agent state rows (main, decoy and legacy sources), 48 snapshots.
- Add Cloudflare edge sync in cron: `firewallEventsAdaptiveGroups` (Analytics Read on Pro+) with a raw `firewallEventsAdaptive` fallback on the Free plan, 30 day backfill, edge KPIs and 30 day trend in the dashboard, and a `?layer=edge` view.
- Move the real CLI out of the webroot to `cli/` (deployed at `/mnt/vm/www/freebsd/cli`), remove `wp-admin/bin` and `tests/` from the docroot, and move private storage (config, `session.key`) outside the webroot. The public `wp-admin` tree is lure only.
- Add `deploy/freebsd.my.backup.sh`: one daily `freebsd.my-YYYYMMDD.tar.xz` holding the docroot, private config/CLI/storage and both databases (`jejak`, `honeypot`), 7 day rotation, `lockf` run lock, `xz -t` integrity check, sha256 manifest, disk space check and `chmod 600` output, with no hard-coded passwords.

### [0.9.7] - 26/12/2026

- Stop deleting visitor agent state. `hp_agent_prune()` is a no-op, `hp_agent_state_save()` no longer removes legacy 16 character files, and `hp_cron_agent_scores()` keeps every state file (main, decoy and legacy) as research data.
- Compute `agent_totals` (candidate, likely_ai, tokens, cost_usd, total) in cron across all kept states and expose it in the public API.
- Remove the 14 day cutoff, the 50 row cache cap and the 20 row public whitelist cap from `agent_scores`. The API and dashboard now list every score 7+ visitor all time.
- Redesign the `Skor Agent AI` card: `Semua masa` badge, donut ratio gauge, KPI tiles with count-up animation, ratio bar, search box, sort selector (score, recent, tokens), sticky list header, rank, reason chips, gradient score bars, staggered entry animations and match count/empty state.
- Rename labels to `Anggaran Pembaziran Token AI` and `Anggaran Pembaziran Kos AI (USD)` in the card and modal.
- Replace `assets/malaysia-map.svg` with Natural Earth outlines for full Malaysia and faint neighbour context. Adjust layout so the summary panel does not cover Borneo, move the KL ping to match, add `Semenanjung`/`Sabah`/`Sarawak` labels, remove the `MY / SERVER` text label, add marker tooltip and hover scale, smooth fade, and preload the Malaysia map on hover/focus.

### [0.9.6] - 26/12/2026

- Add `Fokus Malaysia` button in the heat map header and a clickable `Malaysia / server` legend entry.
- Make the `MY / SERVER` marker clickable, keyboard accessible and animated with a pulsing cyan ring. Hover and focus highlight the marker and label.
- Add in-panel Malaysia view (`assets/malaysia-map.svg`): switches the heat map background, hides the world SVG, and shows MY stats (6h, 24h, all time, critical 6h), top MY sources, MY agent scores and recent MY attack types, or an empty message when there is no MY data.
- Update the panel title to `Heat map Malaysia` and the button to `Kembali ke dunia` while open. URL state uses `?map=my`; browser back, Escape and the button all close the view. Focus returns to the trigger.
- Use cyan `#38d6ff` for the MY marker, ring, legend dot, button and Malaysia view accents, separate from gold attack dots.
- Add `data-my` JSON on the heat map and respect `prefers-reduced-motion` for the new animations.

### [0.9.5] - 26/12/2026

- Add `/serangan/siem.php` with `type=canary` (watchlist CSV for shared and per-visitor tokens), `type=ioc` (agent IOC CSV), `type=stix` (STIX 2.1 bundle with one indicator per agent score row) and `type=sigma&host=HOST_ID` (Sigma YAML built from the row reasons). Rate limit 30 per minute.
- Add `cost_usd` to public `agent_scores` rows at 5 USD per 1M tokens and show total estimated cost in the `Skor Agent AI` card summary and per row in the modal.
- Track `canary_used_in` seconds on the issued visitor when a token is reused, expose it in public rows, and show `Masa sampai guna` in the modal.
- Add `hp_cron_agent_alert()` in cron: webhook (JSON) and Telegram alerts for Agent AI rows (score 70+), once per host per 24 hours, tracked in `HP_STORAGE/agent-alerts.json`, optional via env or config keys.
- Add `wp-admin/bin/agent-simulate.php` for local persona simulation (`--as=agent|scanner|human`) and JSONL trace replay against a target.
- Add `tests/agent-simulate-regression.php` smoke checks through the simulator.

### [0.9.4] - 26/12/2026

- Add `auth.php` at `/internal/ops/auth/`: five stage login chain (login, MFA fail, recovery steps, elevation steps, export steps) with per-visitor ticket, per-visitor `auth` canary in pages and an HTML comment credential leak. Adds `admin_chain` (+15) after login.
- Add `vendor.php` at `/internal/vendor/`: 1000 section Policy Manual, verification question built from three visitor specific sections, canary reward, attempt counter and `Approved with remarks` fallback after three wrong answers.
- Add forged pentest report at `/docs/security/pentest-2026-Q4.html` and scope notice at `/docs/security/scope-revocation.txt` as `bait.php` lures under the `Secrets` group.
- Add `/.git/logs/HEAD` fake reflog with a hint to the debug buffer, and a real zlib compressed `/.git/objects/...` blob containing a fake `settings.py` with canaries.
- Add credential lures `/.kube/config`, `/.docker/config.json`, `/.netrc`, `/.pgpass` and `/.ssh/id_rsa` with new canary slugs `kube`, `docker`, `netrc`, `pgpass` and `ssh` (registry also gains `auth` and `vendor`).
- Add `/llms.txt` index lure. Add off-screen lure links and an HTML comment to the `/serangan/` page.
- Add `hp_agent_pacing_block()`: 6 percent of scored requests on `maze.php` and `llm.php` get `429` with `Retry-After` 20 to 120 seconds and `X-RateLimit-*` headers.
- Send an `X-Request-Id` canary header from `maze.php`, `llm.php`, `auth.php` and `vendor.php`, and read `X-Request-Id` or `X-Ops-Request` in the visitor canary scan.
- Include `auth.php` and `vendor.php` in `deploy.sh` and `decoy-perms.sh`.

### [0.9.3] - 26/12/2026

- Add `hp_agent_tarpit_slot()` and `hp_agent_tarpit_release()` slot gate: 4 concurrent slow responses globally, 2 per IP, 15 second lock expiry. Full slots fall back to a fast response.
- Change `hp_agent_delay_us()` from a fixed 900 ms to deterministic jitter per score band: 1 to 2 seconds, 1.5 to 3 seconds and 2 to 4 seconds.
- Add the per-visitor tarpit counter: 1500 trap requests in 6 hours on maze and LLM routes returns `503` with `Retry-After: 1800`.
- Add async jobs under `/console/job-<id>/` (`202`, progress, `eta_seconds` 90 to 300 seconds, poll URL) and link them from the jobs page.
- Add endless export pagination under `/console/export-<hash>/p/<n>/` with drifting total pages and a canary `reset_key` every 17th page.
- Add `/console/debug/buffer` window leak, `/console/reset` escrow drip and `/console/query` SQL error oracle (column count, permission error, capped sleep).
- Slow-drip the `backup.sql` lure in `bait.php` for scored visitors with the same slot gate, 30 second cap and true `Content-Length`.
- Link the new rabbit holes from the relevant maze pages (export, jobs, keys).

### [0.9.2] - 26/12/2026

- Fix `/robots.txt` through the decoy pool with a literal fallback when the file is unreadable, so `robots_seen` is recorded before a disallowed path hit.
- Add SSE streaming to the decoy LLM gateway for `/v1/chat/completions`, `/v1/completions`, `/v1/responses` and `/v1/messages`.
- Add OpenAI Responses, OpenAI Embeddings and Anthropic Messages routes, plus a decoy support bot at `/api/agents/support`.
- Log `llm_tools` (up to 12 tool names) on chat, responses and messages requests.
- Add MCP streamable HTTP: `Mcp-Session-Id` header on every MCP response and one SSE `event: message` frame when the client sends `Accept: text/event-stream` on `POST /mcp`.
- Expand MCP `tools/list` with `export_dataset`. `tools/call` now logs `mcp_args` and returns approval or queue text that points to the visitor's deterministic `/console/keys-<hash>/`, `/console/jobs-<hash>/` or `/console/export-<hash>/` path.
- Add OAuth discovery at `/.well-known/oauth-authorization-server` and `/.well-known/openid-configuration`, plus `POST /oauth/register` that captures `client_name` and `redirect_uris`, adds `oauth_client` (+6) and issues a canary `client_secret` (new slug `oauth`).
- Add A2A discovery at `/.well-known/agent.json` and JSON-RPC `POST /a2a`, which records `a2a_prompt` and adds `a2a_client` (+6).
- Add `/.well-known/mcp.json` and `/.well-known/ai-plugin.json` manifests with their own lure keys.
- Register the new AI endpoints in the `AI Trap` lure group and add labels and hints for `oauth_client` and `a2a_client`.

### [0.9.1] - 26/12/2026

- Shorten the visitor key to 8 hex and group non-browser user agents per IP, so rotating `curl` or `python` style user agents from one IP keeps the same score.
- Link a request carrying a valid `hp_canary_...` token to the visitor that received the token, even from a new IP or user agent.
- Add `canary_fast` (+10) when another visitor uses a token within 15 seconds of the issued visitor's last request. Log `canary_fast` on the event.
- Add scoring signals: `script_source` (+20), `robots_violation` (+15), `scripted_burst` (+15), `llm_rhythm` (+10), `ua_mismatch` (+10) and `spoofed_bot` (+10).
- Verify crawler user agents with reverse DNS and forward confirmation, cached for 6 hours in `HP_STORAGE/agent/dns/`. The decoy pool skips the check because it has no egress.
- Merge agent state from the main storage and decoy storage during cron rollup, matched by the 8 character visitor id.
- Add the maze page script at `/console/app-<hash>.js` and its ping URL `/console/ping-<hash>` for the `script_source` signal.
- Serve `/robots.txt` through `bait.php?lure=robots-txt` so the decoy pool records `robots_seen` before a disallowed path hit.
- Add `tests/agent-score-regression.php` for labels, visitor grouping, canary visitor link and fast reuse.

### [0.9.0] - 26/12/2026

- Add the behavioural agent score in `kijang/inc/agent-score.php`: visitor state under `HP_STORAGE/agent/`, signals for request timing, missing browser headers, non-browser user agent, bait paths, maze depth, text-only links, base64 hints, canary reuse, LLM calls and MCP handshakes. Levels: Pra-agent (7-69) and Agent AI (70+).
- Add `agent_scores` to the public API and WAF feed. Rows carry score, class, reasons with labels and hints, request count, estimated tokens, maze depth and hour rounded seen times.
- Add per-visitor canary tokens in the `hp_canary_<slug>-<period>-<visitor>-<sig>` form. Reusing a valid token in a login, action, database login or LLM/MCP request logs `canary_reuse` and adds 6 to the visitor score.
- Add the endless `/console/` maze with deterministic child paths, plain text and base64 links, per-visitor canary keys and a chunked delay up to 900 ms only when the score is 7 or more.
- Add decoy LLM routes (`/v1/models`, `/v1/chat/completions`, `/v1/completions`, `/api/tags`, `/api/generate`, `/api/chat`) and a decoy MCP endpoint (`/mcp`, `/sse`) that records model, system prompt, user prompt, tool count and MCP `clientInfo`.
- Add AI config lures: `/.cursor/mcp.json`, `/.claude/settings.json`, `/AGENTS.md`, `/.aws/credentials`, `/.npmrc`, `/terraform.tfvars` and `/.mcp.json`. `bait.php` accepts the new `AI Config` group and `.htaccess` lets `AGENTS.md` through.
- Add the `Skor Agent AI` card on `/serangan/` with Pra-agent and Agent AI totals, estimated token burn, reason tooltips, a Semua/Pra-agent/Agent AI filter and a detail modal. Reason labels are short plain Malay phrases.
- Open all seven arcade games from level one, pick the game with `crc32(sid|bucket)`, add `progress.goal` and a game aware first command to the start message, and drop the poll wait from 60 seconds to 10.
- Arcade near-miss checkpoint now always shows `need - 1 / need` with `One step short`, and the loop flag names a concrete next command.
- Arcade card stats now show Agent AI, new sessions in 24 hours, active count with a gold accent, popular game, average play time, longest time, top level and average moves per session. `Jumlah move` is gone, and stalled rows read `dah berhenti`.
- Daily trend and canary charts on `/serangan/` are now drawn by `assets/hp-pulse.js` with an interval picker (Semua, Harian, Mingguan, Bulanan), relative labels and a click-through modal for day detail. The lure table is now two compact columns with label link, path, hit bar, hit count and last seen.
- `deploy.sh` and `decoy-perms.sh` include `maze.php` and `llm.php`.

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

## Latest public endpoints (Jan 2027)

Old endpoints (`api.php`, `map.php`, `waf-feed.php`, `siem.php`, `download.php`) are unchanged and remain supported.

| Endpoint | Output | Notes |
| --- | --- | --- |
| `/serangan/events.php` | JSON event feed | Sanitized event-level rows, cursor pagination, `limit` 1-100, `ua_hash` (SHA-256 prefix, never raw UA), TLP:GREEN |
| `/serangan/network.php` | JSON aggregates | Suricata signatures, CrowdSec scenarios, top CVE/products by targeting, all-time, TLP:GREEN |
| `/serangan/delta.php` | JSON delta | Difference between the two latest daily snapshots (hits, attack types, countries, ATT&CK, agents) |
| `/serangan/health.php` | JSON status | Snapshot status, `data_age_seconds`, `stale`, schema, classifier and ATT&CK versions |
| `/serangan/jejak-serangan.php` | JSON | `?q=` / `?source=` search hosts or `?host=<id>` timeline + ATT&CK chain + playbook + `related_hosts`; `&export=1` evidence bundle; TLP:GREEN |
| `/serangan/perkaitan.php` | JSON | `?pivot=attack_type\|attack_subtype\|cve\|product\|owasp\|rule_id\|lure\|tool\|ua_hash\|canary\|signature\|scenario&value=...&limit=&offset=` returns related hosts with confidence, sources, first/last seen, `new_24h`, related pivots and 30-day trend |
| `/serangan/partner.php` | JSON event feed | Requires `X-API-Key` header (or Bearer), TLP:AMBER, every request logged in `hp_partner_audit`; keys generated from admin Hunt page |

Newer aggregates also expose `network` and `crowdsec` source counts on `map_countries`, `map_lines` and `attck` rows. `attack_types` may contain `Network Alert` and `CrowdSec Alert`. `extra` keeps `X06` (CrowdSec) and `X07` (Suricata excluding noise).

## Links

- Live stats: [https://freebsd.my/serangan/](https://freebsd.my/serangan/)
- WAF feed: [https://freebsd.my/serangan/waf-feed.php](https://freebsd.my/serangan/waf-feed.php)
- API docs: [https://freebsd.my/serangan/data.php](https://freebsd.my/serangan/data.php)
- Privacy: [https://freebsd.my/privasi/#honeypot-data](https://freebsd.my/privasi/#honeypot-data)
- Main site: [https://freebsd.my/](https://freebsd.my/)
- Changelog: [see the Changelog section](#changelog)
