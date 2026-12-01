#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

curl -fsS 'https://freebsd.my/serangan/api.php' -o "$root/data/sample-api.json"
curl -fsS 'https://freebsd.my/serangan/waf-feed.php' -o "$root/data/sample-waf-feed.json"

echo 'samples updated: data/sample-api.json data/sample-waf-feed.json'
