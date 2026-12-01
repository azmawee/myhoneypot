# Privacy and terms

- Public API policy treats host IDs as pseudonyms computed as HMAC-SHA256 of the IP with a server secret salt, not a plain hash. They may still be personal data.
- Host IDs are stable per IP, so views such as source journeys, repeat offenders, and session replay can be linked over time by design. To limit that, `first_seen` and `last_seen` are rounded to the day, `admin_activity[].ts` to the hour, and replay session starts to the hour. Session replay is capped at 200 recent events and 10 sessions per host.
- Do not attempt to reverse host IDs or combine them with external logs to identify a person.
- The API does not expose full IPs, PTR records, evidence, credentials, usernames, passwords, paths, user agents, or session tokens. The public validators reject those field names when present in a payload.
- This is automated observation, not an accusation or legal evidence.
- Attribution is mandatory: `Data: FreeBSD.my Honeypot - https://freebsd.my/serangan/`.
- Code is licensed under BSD 2-Clause (`LICENSE`). Sanitized data is licensed under CC BY 4.0 (`LICENSE-DATA`).
- Read the full [privacy notice](https://freebsd.my/privasi/#honeypot-data).
