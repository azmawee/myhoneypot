# WAF trend feed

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

## Using the feed with existing WAFs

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
