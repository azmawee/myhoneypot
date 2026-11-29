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

## Architecture

```text
honeypot decoy -> internal aggregator -> public JSON API -> static dashboard -> GitHub user
```

The source of truth is the live API on `freebsd.my`. This repo only consumes it.

## Live endpoints

All endpoints are GET, public, and need no auth or API key. CORS is `*`. API, map, and WAF feed use `Cache-Control: public, max-age=300`. Downloads use `no-store`. No rate limit is published, so poll at most once every 5 minutes and use downloads only when needed. There is no SLA. Check `schema_version` before relying on a new format.

| Endpoint | Output | Use |
| --- | --- | --- |
| `https://freebsd.my/serangan/api.php` | Full JSON | Statistics, sources, recent events, lures |
| `https://freebsd.my/serangan/map.php` | Map JSON | Embed widget |
| `https://freebsd.my/serangan/waf-feed.php` | WAF trend JSON | Vendor-neutral monitoring suggestions |
| `https://freebsd.my/serangan/download.php?format=json` | JSON download | Full snapshot attachment |
| `https://freebsd.my/serangan/download.php?format=csv` | CSV download | Active lure table |
| `https://freebsd.my/serangan/download.php?format=txt` | Text download | Readable report |
| `https://freebsd.my/serangan/data.php` | HTML docs | Canonical API documentation |

## Quickstart

```sh
git clone https://github.com/azmawee/myhoneypot.git
cd myhoneypot
python3 -m http.server 8000
```

Open `http://localhost:8000`. The dashboard uses the live API by default. If the API is unavailable, it falls back to `data/sample-api.json`.

No build step, package manager, database, or secret is needed.

## Data contract

Top level fields from `schema_version: 1`:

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
- `top_attack_type`
- `countries`
- `map_countries`
- `map_lines`
- `top_sources`
- `recent`
- `admin_activity`
- `lures_count`
- `lures`

`attack_types` counts are request attempts that matched detection rules. They are not successful exploits. `success_measurement` and `impact_measurement` are always `not measured` in this version.

### WAF trend feed

The WAF feed is a separate v1 schema. It returns vendor-neutral signals and rule suggestions derived only from the same public aggregates. Rules are suggestions, not an auto-block list. An alert fires when `count >= 10` and the 6 hour delta is `>= 50%`, or when `critical >= 1`. `challenge` is suggested only when a critical signal has `count >= 20`.

```json
{
  "schema_version": 1,
  "feed": "waf-trends",
  "generated_at": "2026-11-28T17:20:00+00:00",
  "ttl_seconds": 300,
  "windows": {"short": "6h", "long": "24h"},
  "signals": [
    {"kind": "attack_type", "value": "Command Injection Attempt", "count": 4835, "recent": 1210, "delta_pct": 0, "critical": 0}
  ],
  "rules": [
    {"id": "hp-v1-8f2c1a4d9e6b05f3", "action": "monitor", "match": {"field": "tag", "operator": "equals", "value": "attack_type:Command Injection Attempt"}, "confidence": 0.95, "expires_at": "2026-11-28T23:20:00+00:00"}
  ],
  "alerts": [],
  "revoked_rule_ids": []
}
```

The full sanitized snapshot is in `data/sample-waf-feed.json`. Validate it with `assets/waf-schema.js`.

Example fetch:

```js
const res = await fetch('https://freebsd.my/serangan/api.php');
const data = await res.json();
```

## Embed widget

```html
<div data-honeypot-map style="background:#070707;color:#f2f2f0;padding:0 16px;border-radius:4px;"></div>
<link rel="stylesheet" href="https://freebsd.my/assets/honeypot-map-embed-v2.css?v=20261129">
<script src="https://freebsd.my/assets/honeypot-map-embed-v2.js?v=20261129" defer></script>
```

See `examples/widget.html` for a full page. The `v=20261129` query pins the published v2 widget. Do not change the widget source to use this example. Regenerate the query when the widget is republished.

SRI needs `Access-Control-Allow-Origin` on cross-origin assets, which the live static files do not currently send. When that header is available, add `integrity` and `crossorigin="anonymous"` using these SHA-384 hashes: CSS `sha384-tTnVtqXJy10m+PvFWfIYnPb9P4nNrG+7EfsTFPi+n5ERTVjQ0oEubCdgWCORFVTU`, JS `sha384-dftkKPEB+XmewhBYBuP02eIZfGk+/jQenKoMnbMQ0xkFjwyAMV3swIacWaq/XCx4`.

## Privacy and terms

- Host IDs are pseudonyms derived from IP related input and may still be personal data.
- Do not attempt to reverse host IDs or combine them with external logs to identify a person.
- The API does not expose full IPs, PTR records, evidence, credentials, usernames, passwords, or session tokens.
- This is automated observation, not an accusation or legal evidence.
- Attribution is requested: `Data: FreeBSD.my Honeypot - https://freebsd.my/serangan/`.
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

Internal PHP regression tests are not part of the public runtime and need the source checkout on disk.

```sh
FREEBSDMY_ROOT=/path/to/freebsd.my php tests/aggregator-regression.php
FREEBSDMY_ROOT=/path/to/freebsd.my php tests/lures-regression.php
```

`tests/aggregator-regression.php` defaults to `/maui6/www/freebsd.my`. Set `FREEBSDMY_ROOT` when running elsewhere. The aggregator test checks label normalization, field whitelisting, and timestamp bucketing. The lure test checks lure whitelisting. These tests do not make this repo connected to a database, config, session key, or log file.

## Portfolio notes

This project demonstrates:

- Public API design with a versioned JSON contract.
- Privacy by design through aggregation and field whitelisting.
- Zero dependency static frontend work.
- Safe separation between private security infrastructure and public output.
- Graceful fallback using a sanitized sample snapshot.

## Links

- Live stats: [https://freebsd.my/serangan/](https://freebsd.my/serangan/)
- WAF feed: [https://freebsd.my/serangan/waf-feed.php](https://freebsd.my/serangan/waf-feed.php)
- API docs: [https://freebsd.my/serangan/data.php](https://freebsd.my/serangan/data.php)
- Privacy: [https://freebsd.my/privasi/#honeypot-data](https://freebsd.my/privasi/#honeypot-data)
- Main site: [https://freebsd.my/](https://freebsd.my/)
- Changelog: [CHANGELOG.md](CHANGELOG.md)
