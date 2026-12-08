# Token umpan

A token umpan is a dead API key or endpoint planted in a lure file. If a scanner reads it, we record a fetch. If it tries to use the key, we record a use. The key is not valid anywhere and the endpoint does not call any provider.

## How it works

- Lure files contain a dead key and a base URL that points to our own canary endpoint.
- A read of the lure file or endpoint is `canary_fetch`.
- A request that carries `Authorization`, `X-Api-Key` or another auth header, or uses a non-GET method, is `canary_use`.
- The endpoint always returns `401` and never forwards traffic.

## Rotation

Tokens rotate every 30 days. The format is `hp_canary_<slug>-<period>-<sig>`, where `slug` names the lure source, `period` is the 30 day bucket in hex and `sig` is a short hash of slug and period.

- The slug stays fixed, so a token found in an old leak still maps back to the lure that exposed it.
- Tokens from earlier layouts, such as `aws7f3d9a2c` or `hp_canary_aws7f3d9a2c`, are still resolved through a legacy map.
- A rotated token tells you whether a scanner is reading the current artifact or replaying an old one.

## Public fields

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

## Limits

- Full IP addresses stay in internal storage only.
- Raw headers, user agents and bodies are not published.
- A fetch can be a blind scanner. A use is stronger, but still not proof of a successful intrusion.
- Shared proxies and NAT can make one source look like many, or many look like one.
