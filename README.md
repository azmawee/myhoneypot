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

All endpoints are GET, public, and need no auth or API key. CORS is `*`. Data is a snapshot refreshed about every 5 minutes. There is no SLA. Check `schema_version` before relying on a new format.

| Endpoint | Output | Use |
| --- | --- | --- |
| `https://freebsd.my/serangan/api.php` | Full JSON | Statistics, sources, recent events, lures |
| `https://freebsd.my/serangan/map.php` | Map JSON | Embed widget |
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

Example fetch:

```js
const res = await fetch('https://freebsd.my/serangan/api.php');
const data = await res.json();
```

## Embed widget

```html
<div data-honeypot-map style="background:#070707;color:#f2f2f0;padding:0 16px;border-radius:4px;"></div>
<link rel="stylesheet" href="https://freebsd.my/assets/honeypot-map-embed-v2.css">
<script src="https://freebsd.my/assets/honeypot-map-embed-v2.js" defer></script>
```

See `examples/widget.html` for a full page.

## Privacy and terms

- Host IDs are pseudonyms derived from IP related input and may still be personal data.
- Do not attempt to reverse host IDs or combine them with external logs to identify a person.
- The API does not expose full IPs, PTR records, evidence, credentials, usernames, passwords, or session tokens.
- This is automated observation, not an accusation or legal evidence.
- Attribution is requested: `Data: FreeBSD.my Honeypot - https://freebsd.my/serangan/`.
- Read the full [privacy notice](https://freebsd.my/privasi/#honeypot-data).

## Testing

```sh
node --test tests/*.test.js
php tests/aggregator-regression.php
php tests/lures-regression.php
```

Optional live validation:

```sh
MYHONEYPOT_LIVE_API_URL=https://freebsd.my/serangan/api.php node --test tests/api-consistency.test.js
```

The schema test validates the sample snapshot and rejects malformed payloads. The API consistency test checks that the README contract matches `schema.REQUIRED` and only touches the live API when `MYHONEYPOT_LIVE_API_URL` is set. The aggregator regression test checks label normalization, field whitelisting, and timestamp bucketing. Point `FREEBSDMY_ROOT` at the source checkout when running the PHP test outside the server.

## Portfolio notes

This project demonstrates:

- Public API design with a versioned JSON contract.
- Privacy by design through aggregation and field whitelisting.
- Zero dependency static frontend work.
- Safe separation between private security infrastructure and public output.
- Graceful fallback using a sanitized sample snapshot.

## Links

- Live stats: [https://freebsd.my/serangan/](https://freebsd.my/serangan/)
- API docs: [https://freebsd.my/serangan/data.php](https://freebsd.my/serangan/data.php)
- Privacy: [https://freebsd.my/privasi/#honeypot-data](https://freebsd.my/privasi/#honeypot-data)
- Main site: [https://freebsd.my/](https://freebsd.my/)
- Changelog: [CHANGELOG.md](CHANGELOG.md)
