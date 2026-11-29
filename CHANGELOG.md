# Changelog

## [0.1.1] - 29/11/2026

- Add generic Malware Artifact lure group with five upload decoys.
- Hide lure groups with no hits while keeping them in API, data docs, and downloads.
- Add lure regression test for paths, labels, rewrites, allow-list, and classifier coverage.

## [0.1.0] - 29/11/2026

- Add versioned public data contract with explicit classification metadata.
- Rename `Command Injection` counts to `Command Injection Attempt`.
- Bucket public timestamps to reduce host correlation.
- Add schema validator, malformed payload tests, and aggregator regression test.
- Harden field whitelisting for lure sources and recent events.
- Add clear fallback error state in the dashboard.
