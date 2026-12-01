# Embed widget

Basic embed, served as static assets:

```html
<div data-honeypot-map style="background:#070707;color:#f2f2f0;padding:0 16px;border-radius:4px;"></div>
<link rel="stylesheet" href="https://freebsd.my/assets/honeypot-map-embed-v2.css">
<script src="https://freebsd.my/assets/honeypot-map-embed-v2.js" data-endpoint="https://freebsd.my/serangan/map.php" defer data-cfasync="false"></script>
```

Static assets do not send `Access-Control-Allow-Origin`, so Subresource Integrity is not available on that URL.

## Subresource Integrity

Use the versioned shim instead. It sends `Access-Control-Allow-Origin: *`, `X-Content-Type-Options: nosniff`, and `Cache-Control: public, max-age=31536000, immutable`.

Get the current version and integrity values:

```sh
curl -sS 'https://freebsd.my/serangan/embed.php?info=1&file=js'
curl -sS 'https://freebsd.my/serangan/embed.php?info=1&file=css'
```

The response contains `version`, `integrity`, and `url`. Use them in the snippet:

```html
<div data-honeypot-map style="background:#070707;color:#f2f2f0;padding:0 16px;border-radius:4px;"></div>
<link rel="stylesheet" href="https://freebsd.my/serangan/embed.php?file=css&v=<VERSION>"
      integrity="sha384-<CSS_HASH>" crossorigin="anonymous">
<script src="https://freebsd.my/serangan/embed.php?file=js&v=<VERSION>"
        data-endpoint="https://freebsd.my/serangan/map.php"
        integrity="sha384-<JS_HASH>" crossorigin="anonymous"
        defer data-cfasync="false"></script>
```

The `v` value is the first 16 hex characters of the file SHA-256. Pinning works while that version is still served. When a widget release changes the file, the new version URL gets a new hash and old pins fail closed. If a previous version is kept in `assets/embed-history/`, the shim serves it for pinned URLs that still ask for it.

The widget derives its map endpoint from its own script URL, so `data-endpoint` is optional. It only accepts HTTPS URLs ending in `/serangan/map.php`. See `examples/widget.html` for a full page. The root dashboard reads only `API_BASE` from `config.js`.
