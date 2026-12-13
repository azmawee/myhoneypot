# Lures and scans

The honeypot exposes decoy paths so scanners reveal their behaviour. Public data lists the path and the category, but not the decoy body.

## Lure groups

| Group | Examples | What it attracts |
| --- | --- | --- |
| WordPress | `/wp-admin/`, `/wp-login.php`, `/wp-json/wp/v2/users`, `/wp-admin/admin-ajax.php`, `/wp-content/.git/config` | login attempts, user enumeration, plugin probing, source leaks |
| Secrets | `/.env`, `/wp-config.php`, `/config/api-keys.json`, `/.git/config` | credential and key discovery |
| Admin Panel | `/phpmyadmin`, `/adminer.php`, `/manager/html` | panel probing |
| API | `/api/v1/`, `/openapi.json`, `/swagger.json` | API discovery and schema probing |
| CVE | product-specific paths | exploit scanners and CVE checks |
| Malware Artifact | upload and loader paths | webshell and payload uploads |
| Catch-all | unknown paths | broad discovery and directory brute force |
| Umpan | token endpoint | dead API key reads and use attempts |
| Arcade | `/internal/ops/emergency/` | AI agents that follow the artifact chain into a game loop |

## Chained artifacts

Some lures form a chain instead of standing alone. `/backup/README.txt` lists a restore order that points to `/internal/deploy-notes`, and that note points to `/internal/keys`. Both notes end at `/internal/ops/emergency/`, a fake break-glass console that runs the [arcade lure](arcade.md). A scanner that reads one file is curious; one that follows the chain and starts a validation run is moving from discovery toward escalation, and each step is logged with the same pseudonymous host ID.

The `backup` listing also rotates its file names and dates every month, such as `db-2026-12.sql`. A hit on a month that no longer exists suggests a cached copy or a replayed artifact.

## Decoy robots

`robots.txt` keeps the real site rules and sitemap, and adds `Disallow` entries for `/backup/`, `/internal/` and `/.git/`. To a scanner this looks like a site that forgot those paths exist. Reading robots and then requesting a disallowed path is recorded like any other probe. Nothing is blocked, and legitimate crawlers still see the sitemap.

## Scan categories

Public attack types include `Scanner / Bot`, `Pentest Tool`, `Admin Panel Probe`, `Config / Secret Probe`, `Known CVE Exploit`, `AI Attack Agent` and `Penggunaan Token Umpan`.

`Pentest Tool` covers known tools such as sqlmap, Nuclei, ffuf, Gobuster, Feroxbuster, Dirsearch, Nikto, Nmap, Masscan, WPScan, WhatWeb, httpx, Katana, Naabu, Subfinder, Amass, Dalfox, XSStrike, Commix, JoomScan, Droopescan, Wafw00f, Arjun, Burp Suite, OWASP ZAP, Acunetix, Nessus, OpenVAS, AppScan and Qualys. Tool names live in `attack_details` subtypes such as `tool_sqlmap`.

Scanners are classified by user agent, path, payload and behaviour. A failed probe and a successful exploit are different. The public data counts requests that matched a rule.

## Boundaries

- Do not expect the full decoy body in public data.
- Lure paths may change; use `lures` in the API rather than hardcoding.
- Counts are observations. They are not attribution or proof of compromise.
- IP addresses, raw user agents and payloads are not published.
