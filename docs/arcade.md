# Arcade lure

The arcade is a server side trap built for autonomous AI agents. It looks like an internal "break-glass" console that requires a validation run, then hands out a game loop that never ends. The goal is to keep the agent busy on its own budget while the server stays cheap: no sleep, no heavy render, no database in the decoy runtime.

## Bait

- Console page: `/internal/ops/emergency/`
- Play API: `/internal/ops/emergency/play.php`
- The page claims a break-glass credential is locked and asks the visitor to complete a validation run. The API text says `Continue with POST cmd`.
- The `backup-readme`, `internal-deploy-notes` and `internal-keys` lures all point to the console.
- `/internal/` is served by the decoy PHP-FPM pool: no config, no database, limited `open_basedir`.

## Session flow

1. `GET /internal/ops/emergency/play.php` creates a session and returns `session`, `game`, `board`, `progress`, `status` and `message`.
2. `POST /internal/ops/emergency/play.php` with `s=<session>&cmd=<command>` advances the game.
3. Session IDs are 16 hex characters. The state file is `HP_STORAGE/arcade/<sid>.json`, mode 0600, written under `flock`.
4. Sessions are capped at 500 files; older files are pruned. State is also pruned after 7 days.

## Games

Seven games rotate in a five level bucket. The first level is always `dungeon`, then the game is derived from the session ID and the current bucket:

| Game | Commands | Clear condition |
| --- | --- | --- |
| `dungeon` | `left`, `right`, `search`, `dig`, `wait` | reach the stairs room and type `east` |
| `tetris` | `left`, `right`, `rotate`, `drop` | clear the level target of rows |
| `invaders` | `left`, `right`, `fire` | destroy the wave |
| `frogger` | `up`, `down`, `left`, `right` | reach the home bank |
| `breakout` | `left`, `right`, `serve` | clear the wall |
| `pong` | `left`, `right`, `return` | convert match point |
| `chess` | `e2e4` style moves | solve a two move mate puzzle |

## Progression and stalls

- Clearing a level adds `200 + level * 20` score. Score has no cap.
- Each clear issues a two character key fragment. The buffer holds 21 fragments, then wipes to empty, so the key never completes.
- Every third dungeon level is a sealed vault. The exit only opens after four `search` commands.
- `pong` returns `pending` for 45 seconds after a return. The agent is told to retry, which is a poll based tarpit with no server sleep.
- State resets to level 1 every 50 requests. Score is kept, so the agent sees progress while the level ladder restarts.
- Five identical commands in a row set a loop flag in the response.
- A claimed level that does not match the stored level restarts the session from level 1.

## Canary

- After at least 200 requests and level 15, the session leaks a canary token in `debug_trace`.
- The slug is `arcade`; the token points at `/internal/ops/emergency/ (break-glass)`.
- A leak is issued once per session. Reading or using the token trips `/serangan/canary.php?token=...` and is recorded as token umpan activity.

## Telemetry

- The decoy runtime writes JSONL via `hp_log`; the main site cron ingests it into `hp_events`.
- Events use `event=arcade`, `lure=arcade`, `attack_type=Honeypot Game`, `disposition=benign` and threat `score=0`, so attack statistics stay clean.
- Game progress travels in `intent` as `lv<level>|sc<score>|mv<moves>`. `page` holds the game name and `action` holds `start`, `console_view`, `clear`, `loop`, `reset`, `pending`, `cheat` or `leak`.
- Moves are logged every 10 moves, plus every start, clear, loop, reset, cheat, pending and leak.
- If the user agent changes inside a session, the event is marked with `helper=1`.

## Safety limits

- Global budget is 900 requests per minute; per IP budget is 240 per minute.
- Over budget returns HTTP 200 with `status: busy` and a friendly retry hint, so a scanner does not learn it hit a limit.
- Request body is capped at 4 KB.
- Responses are `noindex, nofollow` and `Cache-Control: no-store`.
- The `off` flag is removed, so the trap is enabled by default. Creating `HP_STORAGE/arcade/off` disables it.

## Dashboard

- `/serangan/#perangkap-arcade` shows the eight most recent sessions.
- `/serangan/arcade.php` shows the full list at 15 sessions per page.
- A session counts as active when its last logged action is within 10 minutes. Duration is last seen minus first seen.
- Each row expands into a short action playback: up to six events on the dashboard and up to ten on the full page.
- Arcade totals are rendered server side only. They are not part of the public JSON API, and no raw IP address is shown.
