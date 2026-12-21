#!/usr/bin/env node
'use strict';

(function (root, factory) {
    var api = factory();
    if (typeof module === 'object' && module.exports) {
        module.exports = api;
    } else {
        root.MYHONEYPOT_WAF_ADAPTER = api;
    }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
    function mapAction(action) {
        if (action === 'monitor') {
            return 'log';
        }
        if (action === 'challenge') {
            return 'managed_challenge';
        }
        throw new Error('unsupported WAF action: ' + String(action));
    }

    function quote(value) {
        return '"' + String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
    }

    function cloudflareExpression(match) {
        var field = String(match.field || '').toLowerCase();
        var operator = String(match.operator || '').toLowerCase();
        var value = match.value;
        if ((field === 'uri' || field === 'path') && operator === 'contains') {
            return 'http.request.uri.path contains ' + quote(value);
        }
        if (field === 'country' && operator === 'equals') {
            return 'ip.geoip.country eq ' + quote(value);
        }
        return '';
    }

    function toCloudflare(feed) {
        if (!feed || !Array.isArray(feed.rules)) {
            throw new Error('feed.rules must be an array');
        }
        var out = {
            vendor: 'cloudflare',
            schema_version: feed.schema_version,
            generated_at: feed.generated_at || '',
            etag: feed.etag || null,
            rules: [],
            skipped: [],
        };
        feed.rules.forEach(function (rule) {
            if (rule.action === 'block') {
                out.skipped.push({ id: rule.id, reason: 'block action is never emitted' });
                return;
            }
            var action;
            try {
                action = mapAction(rule.action);
            } catch (error) {
                out.skipped.push({ id: rule.id, reason: error.message });
                return;
            }
            var expression = cloudflareExpression(rule.match || {});
            if (!expression) {
                var field = String((rule.match || {}).field || '');
                var operator = String((rule.match || {}).operator || '');
                out.skipped.push({
                    id: rule.id,
                    reason: 'field ' + field + '/' + operator + ' is not an HTTP field',
                });
                return;
            }
            out.rules.push({
                rule_id: rule.id,
                expression: expression,
                action: action,
                expires_at: rule.expires_at || null,
                description: 'honeypot ' + rule.id + ' generated=' + (feed.generated_at || '') + ' expires=' + (rule.expires_at || 'null'),
            });
        });
        return out;
    }

    function toGeneric(feed) {
        if (!feed || !Array.isArray(feed.rules)) {
            throw new Error('feed.rules must be an array');
        }
        return {
            vendor: 'generic',
            schema_version: feed.schema_version,
            generated_at: feed.generated_at || '',
            etag: feed.etag || null,
            rules: feed.rules.map(function (rule) {
                return {
                    id: rule.id,
                    action: rule.action,
                    field: (rule.match || {}).field || '',
                    operator: (rule.match || {}).operator || '',
                    value: (rule.match || {}).value || '',
                    expires_at: rule.expires_at || null,
                    confidence: rule.confidence,
                    basis: rule.basis,
                };
            }),
        };
    }

    return {
        mapAction: mapAction,
        cloudflareExpression: cloudflareExpression,
        toCloudflare: toCloudflare,
        toGeneric: toGeneric,
    };
}));

if (require.main === module) {
    var fs = require('node:fs');
    var args = process.argv.slice(2);
    var vendor = 'cloudflare';
    var file = '';
    for (var i = 0; i < args.length; i += 1) {
        if (args[i] === '--vendor' && args[i + 1]) {
            vendor = args[i + 1];
            i += 1;
        } else if (!file) {
            file = args[i];
        }
    }
    var raw = file ? fs.readFileSync(file, 'utf8') : fs.readFileSync(0, 'utf8');
    var feed = JSON.parse(raw);
    var adapter = module.exports;
    var result = vendor === 'generic' ? adapter.toGeneric(feed) : adapter.toCloudflare(feed);
    process.stdout.write(JSON.stringify(result, null, 2) + '\n');
}
