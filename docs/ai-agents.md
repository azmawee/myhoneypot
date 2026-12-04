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

## Limits

- User agents can be spoofed.
- One IP can be a shared proxy, VPN, NAT or botnet.
- A hit does not prove exploitation.
- Unknown agents stay unknown until a stable signature exists.

The public API does not expose raw user agents, IP addresses or request bodies.
