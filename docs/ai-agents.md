# AI agents

The public API summarises sources that look like AI attack agents. The data is a count of matched requests, not proof of compromise.

## Detected families

| Family | Public label | Main signal |
| --- | --- | --- |
| ARTEX | `agent_artex` | `artex` user agent, `norma/0.4`, control paths such as `/artex_no_such_zzz_` |
| CyberStrikeAI | `agent_cyberstrikeai` | `cyberstrike-ai` user agent, webshell user agent |
| HexStrike | `agent_hexstrike` | `hexstrike` user agent, XSS marker |
| RedAmon | `agent_redamon` | `RedAmon` user agent variants |
| Strix | `agent_strix` | `strix-nfkc` and `pollutionCanary` body markers |
| Shannon | `agent_shannon` | `----shannonPhp2shellProbe` multipart boundary |
| Unknown | `unknown` | Behaviour only, such as mixed client families in a short window |

## Confidence

- `named`: the request carried a family name or a family-specific marker.
- `behavior`: the source matched a behaviour rule, but no family name was present.

`behavior` is weaker than `named`. Use it as a lead, not as attribution.

## Fields

`ai_agents` lists up to 20 hosts:

- `host_id`: pseudonymous source ID, never an IP.
- `country`: approximate country code.
- `hits`: matched requests for that host.
- `families`: one or more family keys.
- `confidence`: `named` or `behavior`.
- `rules`: whitelisted rule IDs.
- `first_seen` and `last_seen`: rounded to the hour.

## Window and order

Only hosts with `last_seen` inside the last 60 days are published. Rows are sorted by `last_seen` first and `hits` second, so a quiet agent that came back recently still appears above an old noisy one. An empty list is a normal result when there was no AI agent traffic, not a sign of a broken collector.

The dashboard shows `Kemas kini` for the snapshot time, `Terakhir dikesan` for the newest agent row, and a per-family count such as `artex (2)`. When nothing matched, it prints `Tiada agent AI dikesan dalam 60 hari terakhir.`

## Arcade trap

A subset of agents follows the decoy chain to `/internal/ops/emergency/`. That page is an arcade trap with seven rotating games and a fake break-glass credential. It never ends, the key buffer never completes, and the state resets every 50 requests.

What the public dashboard shows for these agents:

- Session ID, game name, level, score, moves, duration and last action.
- Active when the last logged action is within 10 minutes.
- A short playback of recent actions per session.

Arcade events are logged as `event=arcade`, `lure=arcade`, `attack_type=Honeypot Game` and `disposition=benign`. They are not attacks and do not raise the threat score. Game progress is encoded in `intent` as `lv<level>|sc<score>|mv<moves>`.

The arcade list is dashboard only. It is not included in the public JSON API, and it exposes no raw IP address. See [arcade](arcade.md) for the full mechanics and safety limits.

An agent that reaches the console has moved from scanning to following an internal artifact chain. That is a stronger signal than a single probe, but it is still an observation, not proof of intent.

## Limits

- User agents can be spoofed.
- One IP can be a shared proxy, VPN, NAT or botnet.
- A hit does not prove exploitation.
- Unknown agents stay unknown until a stable signature exists.

The public API does not expose raw user agents, IP addresses or request bodies.
