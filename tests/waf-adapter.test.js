'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const adapter = require('../tools/waf-adapter.js');
const root = path.join(__dirname, '..');
const sample = JSON.parse(fs.readFileSync(path.join(root, 'data', 'sample-waf-feed.json'), 'utf8'));

test('maps feed actions without ever emitting block', () => {
    assert.equal(adapter.mapAction('monitor'), 'log');
    assert.equal(adapter.mapAction('challenge'), 'managed_challenge');
    assert.throws(() => adapter.mapAction('block'), /unsupported WAF action/);
});

test('maps only real HTTP fields for Cloudflare', () => {
    assert.equal(
        adapter.cloudflareExpression({ field: 'uri', operator: 'contains', value: '/wp-content/plugins/' }),
        'http.request.uri.path contains "/wp-content/plugins/"'
    );
    assert.equal(
        adapter.cloudflareExpression({ field: 'path', operator: 'contains', value: '/internal/' }),
        'http.request.uri.path contains "/internal/"'
    );
    assert.equal(
        adapter.cloudflareExpression({ field: 'country', operator: 'equals', value: 'NL' }),
        'ip.geoip.country eq "NL"'
    );
    assert.equal(adapter.cloudflareExpression({ field: 'tag', operator: 'equals', value: 'attack_type:WordPress Probe' }), '');
});

test('cloudflare adapter keeps supported rules and skips tag and block', () => {
    const feed = {
        schema_version: 1,
        generated_at: '2026-12-22T00:00:00+00:00',
        etag: 'abc123',
        rules: [
            {
                id: 'uri-rule',
                action: 'challenge',
                match: { field: 'uri', operator: 'contains', value: '/wp-content/plugins/' },
                expires_at: null,
            },
            {
                id: 'tag-rule',
                action: 'monitor',
                match: { field: 'tag', operator: 'equals', value: 'attack_type:WordPress Probe' },
                expires_at: '2026-12-22T01:00:00+00:00',
            },
            {
                id: 'country-rule',
                action: 'monitor',
                match: { field: 'country', operator: 'equals', value: 'NL' },
                expires_at: null,
            },
            {
                id: 'block-rule',
                action: 'block',
                match: { field: 'uri', operator: 'contains', value: '/x' },
            },
        ],
    };
    const mapped = adapter.toCloudflare(feed);
    assert.equal(mapped.vendor, 'cloudflare');
    assert.equal(mapped.rules.length, 2);
    assert.equal(mapped.skipped.length, 2);
    assert.equal(mapped.rules[0].rule_id, 'uri-rule');
    assert.equal(mapped.rules[0].action, 'managed_challenge');
    assert.equal(mapped.rules[1].rule_id, 'country-rule');
    assert.ok(mapped.rules.some((rule) => rule.action === 'managed_challenge'));
    assert.ok(mapped.rules.every((rule) => rule.action !== 'block'));
});

test('sample feed maps to generic and cloudflare dry-run', () => {
    const generic = adapter.toGeneric(sample);
    assert.equal(generic.vendor, 'generic');
    assert.equal(generic.rules.length, sample.rules.length);
    const cloudflare = adapter.toCloudflare(sample);
    assert.equal(cloudflare.vendor, 'cloudflare');
    assert.equal(cloudflare.rules.length + cloudflare.skipped.length, sample.rules.length);
});

test('CLI prints JSON dry-run', () => {
    const result = spawnSync(
        process.execPath,
        [path.join(root, 'tools', 'waf-adapter.js'), '--vendor', 'generic', path.join(root, 'data', 'sample-waf-feed.json')],
        { encoding: 'utf8' }
    );
    assert.equal(result.status, 0, result.stderr);
    const parsed = JSON.parse(result.stdout);
    assert.equal(parsed.vendor, 'generic');
    assert.equal(parsed.rules.length, sample.rules.length);
});
