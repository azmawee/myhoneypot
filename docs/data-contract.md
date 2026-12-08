# Data contract

Source of truth: [https://freebsd.my/serangan/data.php](https://freebsd.my/serangan/data.php). This file mirrors the public contract for `api.php`, `download.php`, and the daily snapshots.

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

`attack_types` counts are request attempts that matched detection rules. They are not successful exploits. `attack_windows` gives the same labels over fixed windows: the `1h`, `6h`, and `24h` keys each hold `count`, `critical`, `last_seen`, and the top five `countries` per attack type. `checks` reports verifiable invariants: `legacy_zero`, `weak_logins_match`, `attack_details_cover_attack_types`, `coverage_consistent` and `top_source_share`. `source_concentration` shows the top source share and host ID, so a dominant scanner is visible instead of hidden. `granularity` is `hour`; `data_age_seconds` and `stale` compare the aggregate age against the 5-minute TTL. `country_coverage` and `owasp_coverage` split `attack_hits` into rows that carry a country or OWASP code and rows that do not, so smaller sums are explainable. Use `attack_windows` for any trend or rate claim; `attack_types`, `owasp`, `countries`, and `map_lines` are cumulative all-time and must be labelled that way. `attack_details` is keyed by attack type and contains `classes`, `rules`, `subtypes`, `vectors`, and `confidence` rows without raw payloads. AI agent events use `AI Attack Agent` with `agent_artex`, `agent_cyberstrikeai`, `agent_hexstrike`, `agent_redamon`, `agent_strix` or `agent_shannon` subtypes. Known scanners use `Pentest Tool` with subtypes such as `tool_sqlmap`, `tool_nuclei` or `tool_ffuf`. Token umpan events use `Penggunaan Token Umpan` with `canary_fetch` and `canary_use` subtypes. It is computed from the same event set as `attack_types`, so the two totals must agree. `Config / Secret Probe` rules are split into `scan:config_secret_probe_env`, `_git`, `_backup`, and `_config` by the matched pattern. Keep `Weak Login Accepted` as the canonical key. It means a weak credential was accepted, not only attempted. `admin_activity[].intent_counts` contains whitelisted derived counts from submission lures only, never raw credentials, usernames, sessions, evidence, or logs. `admin_activity` has up to 30 rows: 10 Hall of Fame rows with `hall_rank` 1..10 plus 20 recent rows, deduplicated by host ID and timestamp.

`journeys` lists up to 30 host IDs with their ordered lure keys (maximum 10 steps), first and last seen, and an optional behaviour pattern. Each lure row exposes `first_seen`/`last_seen` rounded to the day plus `first_seen_hour`/`last_seen_hour` rounded to the hour; use the hour fields to reproduce `lure_active`. `behaviour` groups hosts by rule-based pattern with the counts used as evidence, plus `ai_named_hosts` and `ai_behavior_hosts`. `ai_agents` lists up to 20 pseudonymous host IDs detected as AI attack agents, with `families` such as `artex`, `cyberstrikeai`, `hexstrike`, `redamon`, `strix` or `shannon`, `confidence` (`named` or `behavior`), `rules`, `hits`, `country`, and first and last seen rounded to the hour. Only hosts with `last_seen` inside the last 60 days are included, sorted by `last_seen` first and `hits` second. `canary` summarises token umpan activity: `hits`, `fetch` for reads, `use` for requests that tried the dead key, `hosts` for unique pseudonymous sources, `last_seen`, `events` with the latest 20 reads or uses, `keys` with per-token fetch, use, `time_to_use_s`, `first_use`, `source` lure path and `last_seen`, and `trend` with up to 30 daily rows carrying `date`, `fetch`, `use` and `hits`. Events carry `ts`, `host_id`, `country`, `type`, `token`, `method`, `source`, `family`, `via`, `content_type`, `body_bytes` and `followup`, all without IP addresses, user agents or raw headers. `repeat_offenders` counts hosts with more than one session, where a session is a gap of more than 24 hours between events. `velocity` buckets median request intervals, `funnel` counts sources that reach each stage, `trend` holds up to 30 daily rows, and `lure_health` marks each lure as `aktif` or `senyap`. The `legacy` bucket is retained for compatibility and now only holds old rows without a raw request; new data is classified as `attack`, `signal`, `benign`, or `normal`, and search engine bots are marked `benign`. All of these use pseudonymous host IDs, never IP addresses, user agents, or payloads.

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
