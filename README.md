# myhoneypot

[Page serangan](https://freebsd.my/serangan/) - [Data honeypot](https://freebsd.my/serangan/data.php) - [Kisah Honeypot](https://freebsd.my/serangan/dari-404-ke-honeypot/)

Live demo: [dashboard](https://freebsd.my/serangan/) - [API](https://freebsd.my/serangan/api.php)

Public data explorer for the FreeBSD.my honeypot in Malaysia.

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
- Token umpan summaries that separate dead-key reads from real use attempts, with a 30 day key rotation and a daily trend.
- Chained decoy artifacts, a decoy `robots.txt`, and monthly rotating file names.
- A clear boundary between private honeypot internals and public data.

## What this repo is not

- Not the honeypot source code.
- Not a decoy, scanner trap, webshell, or admin panel.
- Not connected to any database, config, `.htpasswd`, session key, or log file.
- Not a source of raw IP addresses, PTR records, evidence, credentials, usernames, passwords, or tokens.

## What the dashboard shows

The analytics page has 15 views: overview, MITRE ATT&CK, timeline, attacks, severity, sources, geo, behaviour, classification, hall of fame, WAF, events, session replay, compare, and heatmap. The honeypot summary page shows the same aggregates in short two column blocks. Every view is a count of matched requests, never a score or a claim of compromise. The dashboard also has an AI agents panel that lists detected agent families such as ARTEX, CyberStrikeAI, HexStrike, RedAmon, Strix and Shannon, with `named` or `behavior` confidence. The panel only counts hosts seen in the last 60 days, sorts by last seen first and hits second, and prints a per-family count plus `Kemas kini` and `Terakhir dikesan` labels. A token umpan panel shows dead API keys that were fetched or used, with a 30 day daily trend, so you can see which lures still attract real interaction. An arcade panel lists agents trapped in the fake break-glass console, with session ID, game, level, unlimited score, time played, active state and a short action playback per session. The summary page shows the eight latest sessions; `/serangan/arcade.php` shows the full list at 15 per page.

Session replay groups a host ID's events into sessions by the decoy `session_id`, with a 30 minute gap fallback when an event has none. The default `Aktiviti` mode list only sessions with admin actions (login, panel view, or submission intents) and drops probe noise; `Probe` keeps attack-only sessions. It shows up to 500 events and 10 sessions per host, plus 40 sessions per mode in the picker.

## Data quality

A single source can dominate the aggregates. The API reports `source_concentration.top_share_pct` and a `checks.top_source_share` flag so readers can see when one host is skewing attack type, OWASP or country charts. High concentration is not filtered out silently. Use `snapshot_id` and the checks block to confirm the page, API and downloads describe the same snapshot.

## Architecture

```text
honeypot decoy -> internal aggregator -> public JSON API -> static dashboard -> GitHub user
```

The source of truth is the live API on `freebsd.my`. This repo only consumes it.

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

The live contract is `schema_version` 2. Every response includes `snapshot_id`, a 16 character hash of the generation time, total hits and classification ledger. API, HTML analytics and downloads with the same `snapshot_id` describe the same snapshot. See [`docs/data-contract.md`](docs/data-contract.md) for the full field list.

Per-IP limits: `api.php`, `map.php`, and `waf-feed.php` allow 120 requests per minute, `analytics.php` 30, `replay.php` 20, and `download.php` 5 per 10 minutes. Over the limit returns `429` with `Retry-After`. Only `GET` and `HEAD` are accepted.

## Embed widget

Copy this snippet into your site and the widget fetches data from `map.php`. GitHub adds a copy button to the code block automatically.

```html
<div data-honeypot-map style="background:#070707;color:#f2f2f0;padding:0 16px;border-radius:4px;"></div>
<link rel="stylesheet" href="https://freebsd.my/assets/honeypot-map-embed-v2.css">
<script src="https://freebsd.my/assets/honeypot-map-embed-v2.js" data-endpoint="https://freebsd.my/serangan/map.php" defer data-cfasync="false"></script>
```

Full example at [`examples/widget.html`](examples/widget.html). SRI and version pinning at [`docs/embed.md`](docs/embed.md).

## Quickstart

```sh
git clone https://github.com/azmawee/myhoneypot.git
cd myhoneypot
python3 -m http.server 8000
```

Open `http://localhost:8000`. The root dashboard uses the live API by default. If the API cannot be fetched or fails schema validation, it falls back to `data/sample-api.json`. The embed widget shows `Data tidak tersedia` when its map feed fails.

No build step, package manager, database, or secret is needed.

## Project layout

```text
assets/      dashboard, schemas, embed widget
data/        sanitized sample snapshots
docs/        data contract, AI agents, arcade, token umpan, lures, WAF feed, embed, privacy
examples/    widget demo page
tests/       node tests and internal PHP checks
tools/       sample capture helper
```

## Docs

- [Data contract](docs/data-contract.md): fields, semantics, MITRE ATT&CK mapping.
- [AI agents](docs/ai-agents.md): detected families, confidence and limits.
- [Arcade](docs/arcade.md): game loop trap, stalls, canary and safety limits.
- [Token umpan](docs/canary.md): dead API keys, fetch vs use, public fields.
- [Lures and scans](docs/lures.md): lure groups, scan categories and boundaries.
- [WAF trend feed](docs/waf-feed.md): signals, rule suggestions, safe rollout.
- [Embed widget](docs/embed.md): static embed and Subresource Integrity.
- [Privacy and terms](docs/privacy.md): host ID pseudonyms, rounding, licensing.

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

Internal PHP regression tests are not part of the public runtime. They require `FREEBSDMY_ROOT` and a local private checkout. Outside users should skip them.

## Engineering highlights

This project demonstrates:

- Public API design with a versioned JSON contract.
- Privacy by design through aggregation, HMAC host IDs, and timestamp rounding.
- Zero dependency static frontend work.
- Safe separation between private security infrastructure and public output.
- Graceful fallback on the root dashboard using a sanitized sample snapshot.

## Links

- Live stats: [https://freebsd.my/serangan/](https://freebsd.my/serangan/)
- WAF feed: [https://freebsd.my/serangan/waf-feed.php](https://freebsd.my/serangan/waf-feed.php)
- API docs: [https://freebsd.my/serangan/data.php](https://freebsd.my/serangan/data.php)
- Privacy: [https://freebsd.my/privasi/#honeypot-data](https://freebsd.my/privasi/#honeypot-data)
- Main site: [https://freebsd.my/](https://freebsd.my/)
- Changelog: [CHANGELOG.md](CHANGELOG.md)
