# myhoneypot

[Page serangan](https://freebsd.my/serangan/) · [Data honeypot](https://freebsd.my/serangan/data.php)

Live demo: [dashboard](https://freebsd.my/serangan/) · [API](https://freebsd.my/serangan/api.php)

Public data explorer for the FreeBSD.my honeypot in Malaysia.

## Why this exists

FreeBSD.my runs a WordPress decoy and fake admin panel to record unauthorized access attempts. The raw security logs are sensitive because they can contain IP addresses, credential hashes, evidence, and session related data. Those logs are not safe to publish.

This repo exists to expose a safe public layer instead: aggregated honeypot data that anyone can fetch for statistics, maps, research, and community projects. The demo here shows how to consume that data without access to the decoy, admin panel, database, config, or logs.

## What this repo is

- A portfolio friendly case study for a public security data API.
- A zero dependency static dashboard that fetches the live JSON API.
- API documentation, a sanitized sample snapshot, and a widget embed example.
- A clear boundary between private honeypot internals and public data.

## What this repo is not

- Not the honeypot source code.
- Not a decoy, scanner trap, webshell, or admin panel.
- Not connected to any database, config, `.htpasswd`, session key, or log file.
- Not a source of raw IP addresses, PTR records, evidence, credentials, usernames, passwords, or tokens.

## What the dashboard shows

The analytics page has 15 views: overview, MITRE ATT&CK, timeline, attacks, severity, sources, geo, behaviour, classification, hall of fame, WAF, events, session replay, compare, and heatmap. The honeypot summary page shows the same aggregates in short two column blocks. Every view is a count of matched requests, never a score or a claim of compromise.

Session replay groups a host ID's recent events into sessions by the decoy `session_id`, with a 30 minute gap fallback when an event has none. It shows up to 500 recent events and 10 sessions per host. Only the pseudonymous host ID, relative time, event name, lure, attack type, severity, and disposition are exposed. IP addresses, user agents, paths, and payloads are not.

## Architecture

```text
honeypot decoy -> internal aggregator -> public JSON API -> static dashboard -> GitHub user
```

The source of truth is the live API on `freebsd.my`. This repo only consumes it.

## Live endpoints

These endpoints are hosted outside this repo. The live server advertises GET, no auth, CORS `*`, `Cache-Control: public, max-age=300` for API, map, and WAF feed, and `no-store` for downloads. No rate limit is published, so poll at most once every 5 minutes and use downloads only when needed. There is no SLA. Local tests do not assert response headers. Check `schema_version` before relying on a new format.

| Endpoint | Output | Use |
| --- | --- | --- |
| `https://freebsd.my/serangan/api.php` | Full JSON | Statistics, sources, recent events, lures |
| `https://freebsd.my/serangan/map.php` | Map JSON | Embed widget |
| `https://freebsd.my/serangan/waf-feed.php` | WAF trend JSON | Vendor-neutral monitoring suggestions |
| `https://freebsd.my/serangan/download.php?format=json` | JSON download | Full snapshot attachment |
| `https://freebsd.my/serangan/download.php?format=csv` | CSV download | Active lure table |
| `https://freebsd.my/serangan/download.php?format=txt` | Text download | Readable report |
| `https://freebsd.my/serangan/download.php?format=json&day=YYYY-MM-DD` | Daily archive | Sanitized snapshot kept for 30 days |
| `https://freebsd.my/serangan/data.php` | HTML docs | Canonical API documentation |

## Quickstart

```sh
git clone https://github.com/azmawee/myhoneypot.git
cd myhoneypot
python3 -m http.server 8000
```

Open `http://localhost:8000`. The root dashboard uses the live API by default. If the API cannot be fetched or fails schema validation, it falls back to `data/sample-api.json`. The embed widget shows `Data tidak tersedia` when its map feed fails.

No build step, package manager, database, or secret is needed.

## Data contract

Top level fields from `schema_version` 1 or 2:

- `schema_version`
- `classification_basis`
- `classification_note`
- `success_measurement`
- `impact_measurement`
- `attribution`
- `generated_at`
- `generated_label`
- `has_data`
- `totals`
- `owasp`
- `owasp_labels`
- `extra`
- `extra_labels`
- `top_owasp`
- `attack_types`
- `attack_details`
- `top_attack_type`
- `countries`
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
- `attck_version`
- `attck`
- `lures_count`
- `lures`

`attack_types` counts are request attempts that matched detection rules. They are not successful exploits. `attack_details` is keyed by attack type and contains `classes`, `rules`, `subtypes`, `vectors`, and `confidence` rows without raw payloads. Keep `Weak Login Accepted` as the canonical key. It means a weak credential was accepted, not only attempted. `admin_activity[].intent_counts` contains whitelisted derived counts from submission lures only, never raw credentials, usernames, sessions, evidence, or logs. `admin_activity` has up to 30 rows: 10 Hall of Fame rows with `hall_rank` 1..10 plus 20 recent rows, deduplicated by host ID and timestamp.
 `journeys` lists up to 30 host IDs with their ordered lure keys (maximum 10 steps), first and last seen, and an optional behaviour pattern. `behaviour` groups hosts by rule-based pattern with the counts used as evidence. `repeat_offenders` counts hosts with more than one session, where a session is a gap of more than 24 hours between events. `velocity` buckets median request intervals, `funnel` counts sources that reach each stage, `trend` holds up to 30 daily rows, and `lure_health` marks each lure as `aktif` or `senyap`. `attck` maps observed behaviour to MITRE ATT&CK technique ids with `basis` set to `observed` (rule hit per event) or `likely` (behaviour pattern), plus `hits` and `sources` counts. Mapping is not a score and not proof of compromise. All of these use pseudonymous host IDs, never IP addresses, user agents, or payloads.

`success_measurement` and `impact_measurement` are always `not measured` in this version.

### MITRE ATT&CK mapping

`attck` maps observed behaviour to technique ids. Each row carries `basis`:

- `observed`: counted from a rule hit on a single event.
- `likely`: counted from a host level behaviour pattern.

| Technique | Name | Basis | Evidence |
| --- | --- | --- | --- |
| T1595 | Active Scanning | observed | Scanner user agent rule |
| T1595.002 | Vulnerability Scanning | likely | Opportunistic Scanner or Exploit Automation host label |
| T1190 | Exploit Public-Facing Application | observed | Known CVE payload rule (CVE-2023-1389) |
| T1110.001 | Password Guessing | observed | Failed login events on the fake login |
| T1078.001 | Default Accounts | observed | Accepted weak credentials on the decoy |
| T1059.004 | Unix Shell | observed | Strong shell execution attempt or shell intent |
| T1105 | Ingress Tool Transfer | observed | wget or curl fetch rule |
| T1505.003 | Web Shell | observed | Webshell upload or plugin upload intent |

The mapping is evidence counting only. It is not a score, not a severity rating, and not proof that exploitation succeeded.

A reduced `api.php` response from the sample snapshot generated `2026-11-28T17:20:00+00:00` looks like this. Live values change.

```json
{
  "schema_version": 1,
  "generated_at": "2026-11-28T17:20:00+00:00",
  "totals": {"hits": 4962, "unique_sources": 493, "weak_logins": 1906, "panel_access": 162},
  "top_attack_type": {"name": "Injection Signal", "count": 4835},
  "attck_version": 3,
  "attck": [
    {"id": "T1595", "name": "Active Scanning", "basis": "observed", "basis_note": "Scanner user agent rule", "hits": 22, "sources": 20}
  ],
  "recent": [
    {
      "ts": "2026-11-28T17:14:00+00:00",
      "country": "",
      "lure": "catch-404",
      "owasp": "A05",
      "attack_type": "Injection Signal",
      "severity": "high",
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

### WAF trend feed

The WAF feed is a separate v1 schema. It returns vendor-neutral signals and rule suggestions derived only from the same public aggregates. Rules are suggestions, not an auto-block list. The current generator alerts when `count >= 10` and the 6 hour delta is `>= 50%`, or when `critical >= 1`. The public validator does not enforce that alert policy. `challenge` is suggested only when a critical signal has `count >= 20`.

A reduced example with one usable rule, including `expires_at`, looks like this. Use `data/sample-waf-feed.json` for validation.

```json
{
  "schema_version": 1,
  "feed": "waf-trends",
  "generated_at": "2026-11-28T17:20:00+00:00",
  "ttl_seconds": 300,
  "windows": {"short": "6h", "long": "24h"},
  "signals": [
    {"kind": "attack_type", "value": "Injection Signal", "count": 4835, "recent": 1210, "delta_pct": 0, "critical": 0}
  ],
  "rules": [
    {"id": "hp-v1-8f2c1a4d9e6b05f3", "action": "monitor", "match": {"field": "tag", "operator": "equals", "value": "attack_type:Injection Signal"}, "confidence": 0.95, "expires_at": "2026-11-28T23:20:00+00:00"}
  ],
  "alerts": [],
  "revoked_rule_ids": []
}
```

The full sanitized snapshot is in `data/sample-waf-feed.json`. Validate it with `assets/waf-schema.js`.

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
- `tag`: a report label such as `attack_type:Injection Signal`, not an HTTP field. Map it only when your app exposes the same label in a header. Otherwise keep it for reports.

The path example below is a basic URI rule matched to the honeypot lure signal, not a direct translation of the `attack_type:Injection Signal` tag example above.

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

Use the Cloudflare Rulesets API to add or remove rules. When the feed sends an ETag, store `rule.id`, the ETag, and `generated_at` in the rule description. Remove rules with IDs in `revoked_rule_ids`.

Safe rollout:

- Poll at most once every 5 minutes. When an ETag is present, send `If-None-Match` with the stored value.
- Ignore a response when `generated_at` is more than 15 minutes old. The full feed includes `expires_at`. Treat a rule without it as unusable, because the validator does not require it.
- Log for 24 to 48 hours before you challenge traffic.
- Use Managed Challenge for `action: challenge`. The feed never emits `block`. Use Block only after manual review shows no false positives.
- Exclude `wp-login.php`, `wp-admin/admin-ajax.php`, `/wp-json/`, `wp-cron.php`, logged-in users, and your own IP.
- Snapshot existing rules before you apply changes so you can roll back.

## Embed widget

```html
<div data-honeypot-map style="background:#070707;color:#f2f2f0;padding:0 16px;border-radius:4px;"></div>
<link rel="stylesheet" href="https://freebsd.my/assets/honeypot-map-embed-v2.css">
<script src="https://freebsd.my/assets/honeypot-map-embed-v2.js" data-endpoint="https://freebsd.my/serangan/map.php" defer data-cfasync="false"></script>
```

See `examples/widget.html` for a full page. Keep this URL unchanged. The widget assets send `Cache-Control: no-store`, so future deploys do not require a new query string. The widget derives its map endpoint from its own script URL, so `data-endpoint` is optional. It only accepts HTTPS URLs ending in `/serangan/map.php`. The root dashboard reads only `API_BASE` from `config.js`.

SRI needs `Access-Control-Allow-Origin` on cross-origin assets. The live static files do not currently send it, so do not add `integrity` or `crossorigin` until that header is verified after deploy. SHA-384 hashes for the current source files: CSS `sha384-VKeO8X/qxrJen54j4XlzbLUTlY1Farw23wtbiFYXehcRfkLda0BjCai2rq4RzSOT`, JS `sha384-hc1/p2yThuVNn3RLIW99Gar65stDd7OlPQnYTX/BtLzHfItI2lhJXdKM0Sr1o/6t`.

## Privacy and terms

- Public API policy treats host IDs as pseudonyms derived from IP related input. They may still be personal data.
- Do not attempt to reverse host IDs or combine them with external logs to identify a person.
- The API does not expose full IPs, PTR records, evidence, credentials, usernames, passwords, or session tokens. The public validators reject those field names when present in a payload.
- This is automated observation, not an accusation or legal evidence.
- Attribution is mandatory: `Data: FreeBSD.my Honeypot - https://freebsd.my/serangan/`.
- Code is licensed under BSD 2-Clause (`LICENSE`). Sanitized data is licensed under CC BY 4.0 (`LICENSE-DATA`).
- Read the full [privacy notice](https://freebsd.my/privasi/#honeypot-data).

## Testing

Public tests need only Node.js. They validate the sanitized snapshots, schemas, README contract, and malformed payload rejection.

```sh
node --test tests/*.test.js
```

Optional live validation:

```sh
MYHONEYPOT_LIVE_API_URL=https://freebsd.my/serangan/api.php node --test tests/api-consistency.test.js
MYHONEYPOT_LIVE_WAF_URL=https://freebsd.my/serangan/waf-feed.php node --test tests/waf-feed.test.js
```

Internal PHP regression tests are not part of the public runtime. They require `FREEBSDMY_ROOT` and a local private checkout. Outside users should skip them.

```sh
FREEBSDMY_ROOT=/path/to/freebsd.my php tests/aggregator-regression.php
FREEBSDMY_ROOT=/path/to/freebsd.my php tests/lures-regression.php
```

Set `FREEBSDMY_ROOT` to your local checkout path. The tests exit with an error when it is unset. The aggregator test checks label normalization, field whitelisting, and timestamp bucketing. The lure test checks lure whitelisting. These tests do not make this repo connected to a database, config, session key, or log file.

## Engineering highlights

This project demonstrates:

- Public API design with a versioned JSON contract.
- Privacy by design through aggregation and field whitelisting.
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
