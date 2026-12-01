(function (root, factory) {
    var api = factory();
    if (typeof module === 'object' && module.exports) {
        module.exports = api;
    } else {
        root.MYHONEYPOT_WAF_SCHEMA = api;
    }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
    'use strict';

    var REQUIRED = [
        'schema_version',
        'feed',
        'attribution',
        'generated_at',
        'generated_label',
        'ttl_seconds',
        'windows',
        'signals',
        'rules',
        'alerts',
        'revoked_rule_ids'
    ];

    var ARRAY_FIELDS = ['signals', 'rules', 'alerts', 'revoked_rule_ids'];
    var PRIVATE_FIELDS = ['ip', 'cf_ip', 'ip_salt', 'secret', 'password', 'password_raw', 'pass1', 'pass2', 'db_password', 'submission_id', 'session_id', 'session_key', 'token', 'tokens', 'user_agent', 'referer', 'body', 'body_preview', 'post', 'ptr', 'audit', 'evidence', 'credential', 'credentials', 'username', 'usernames', 'authorization', 'email', 'cookie'];
    var KINDS = ['attack_type', 'owasp', 'path', 'country'];
    var WINDOWS = ['6h', '24h', 'all'];
    var BASES = ['window', 'cumulative'];
    var ACTIONS = ['monitor', 'challenge'];
    var SEVERITIES = ['medium', 'high'];
    var MATCH_FIELDS = ['uri', 'country', 'tag'];
    var MATCH_OPERATORS = ['contains', 'equals'];
    var TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+00:00$/;
    var TIMESTAMP_KEYS = ['generated_at', 'expires_at'];

    function isObject(value) {
        return value !== null && typeof value === 'object' && !Array.isArray(value);
    }

    function isNumber(value) {
        return typeof value === 'number' && isFinite(value);
    }

    function has(obj, key) {
        return Object.prototype.hasOwnProperty.call(obj, key);
    }

    function walk(value, callback, trail) {
        if (Array.isArray(value)) {
            value.forEach(function (item, index) {
                walk(item, callback, trail + '[' + index + ']');
            });
            return;
        }
        if (isObject(value)) {
            Object.keys(value).forEach(function (key) {
                var path = trail === '' ? key : trail + '.' + key;
                callback(key, value[key], path);
                walk(value[key], callback, path);
            });
        }
    }

    function validate(data) {
        var errors = [];
        if (!isObject(data)) {
            return ['payload must be an object'];
        }

        REQUIRED.forEach(function (key) {
            if (!has(data, key)) {
                errors.push('missing field: ' + key);
            }
        });

        if (data.schema_version !== 1) {
            errors.push('schema_version must be 1');
        }
        if (data.feed !== 'waf-trends') {
            errors.push('feed must be waf-trends');
        }
        if (!isNumber(data.ttl_seconds) || data.ttl_seconds <= 0) {
            errors.push('ttl_seconds must be a positive number');
        }
        if (!isObject(data.windows) || data.windows.short !== '6h' || data.windows.long !== '24h') {
            errors.push('windows must declare short 6h and long 24h');
        }

        ARRAY_FIELDS.forEach(function (key) {
            if (has(data, key) && !Array.isArray(data[key])) {
                errors.push(key + ' must be an array');
            }
        });

        if (Array.isArray(data.signals)) {
            data.signals.forEach(function (signal, index) {
                var trail = 'signals[' + index + ']';
                if (!isObject(signal)) {
                    errors.push(trail + ' must be an object');
                    return;
                }
                ['kind', 'value', 'label', 'window'].forEach(function (key) {
                    if (typeof signal[key] !== 'string' || signal[key] === '') {
                        errors.push(trail + '.' + key + ' must be a non-empty string');
                    }
                });
                if (KINDS.indexOf(signal.kind) === -1) {
                    errors.push(trail + '.kind has an unsupported value');
                }
                if (WINDOWS.indexOf(signal.window) === -1) {
                    errors.push(trail + '.window has an unsupported value');
                }
                if (BASES.indexOf(signal.basis) === -1) {
                    errors.push(trail + '.basis has an unsupported value');
                }
                ['count', 'critical'].forEach(function (key) {
                    if (!isNumber(signal[key]) || signal[key] < 0) {
                        errors.push(trail + '.' + key + ' must be a non-negative number');
                    }
                });
                if (signal.basis === 'cumulative') {
                    if (signal.recent !== null) {
                        errors.push(trail + '.recent must be null when basis is cumulative');
                    }
                } else if (!isNumber(signal.recent) || signal.recent < 0) {
                    errors.push(trail + '.recent must be a non-negative number');
                }
                if (has(signal, 'top_countries')) {
                    if (!isObject(signal.top_countries) && !(Array.isArray(signal.top_countries) && signal.top_countries.length === 0)) {
                        errors.push(trail + '.top_countries must be an object or an empty array');
                    } else if (isObject(signal.top_countries)) {
                        Object.keys(signal.top_countries).forEach(function (code) {
                            if (!/^[A-Z]{2}$/.test(code)) {
                                errors.push(trail + '.top_countries has an invalid country code');
                            }
                            if (!isNumber(signal.top_countries[code]) || signal.top_countries[code] < 0) {
                                errors.push(trail + '.top_countries.' + code + ' must be a non-negative number');
                            }
                        });
                    }
                }
                if (signal.delta_pct !== null && !isNumber(signal.delta_pct)) {
                    errors.push(trail + '.delta_pct must be null or a number');
                }
                if (!isNumber(signal.share) || signal.share < 0 || signal.share > 1) {
                    errors.push(trail + '.share must be between 0 and 1');
                }
            });
        }

        if (Array.isArray(data.rules)) {
            data.rules.forEach(function (rule, index) {
                var trail = 'rules[' + index + ']';
                if (!isObject(rule)) {
                    errors.push(trail + ' must be an object');
                    return;
                }
                ['id', 'kind', 'reason'].forEach(function (key) {
                    if (typeof rule[key] !== 'string' || rule[key] === '') {
                        errors.push(trail + '.' + key + ' must be a non-empty string');
                    }
                });
                ['owasp', 'attack_type'].forEach(function (key) {
                    if (typeof rule[key] !== 'string') {
                        errors.push(trail + '.' + key + ' must be a string');
                    }
                });
                if (KINDS.indexOf(rule.kind) === -1) {
                    errors.push(trail + '.kind has an unsupported value');
                }
                if (ACTIONS.indexOf(rule.action) === -1) {
                    errors.push(trail + '.action has an unsupported value');
                }
                if (BASES.indexOf(rule.basis) === -1) {
                    errors.push(trail + '.basis has an unsupported value');
                }
                if (rule.basis === 'cumulative' && rule.expires_at !== null) {
                    errors.push(trail + '.expires_at must be null when basis is cumulative');
                }
                if (rule.basis === 'window' && (typeof rule.expires_at !== 'string' || rule.expires_at === '')) {
                    errors.push(trail + '.expires_at must be a timestamp when basis is window');
                }
                if (!isObject(rule.match)) {
                    errors.push(trail + '.match must be an object');
                } else {
                    if (MATCH_FIELDS.indexOf(rule.match.field) === -1) {
                        errors.push(trail + '.match.field has an unsupported value');
                    }
                    if (MATCH_OPERATORS.indexOf(rule.match.operator) === -1) {
                        errors.push(trail + '.match.operator has an unsupported value');
                    }
                    if (typeof rule.match.value !== 'string' || rule.match.value === '') {
                        errors.push(trail + '.match.value must be a non-empty string');
                    }
                }
                if (!isNumber(rule.count) || rule.count < 0) {
                    errors.push(trail + '.count must be a non-negative number');
                }
                if (!isNumber(rule.critical) || rule.critical < 0) {
                    errors.push(trail + '.critical must be a non-negative number');
                }
                if (!isNumber(rule.confidence) || rule.confidence < 0 || rule.confidence > 1) {
                    errors.push(trail + '.confidence must be between 0 and 1');
                }
                if (rule.action === 'challenge') {
                    if (!isNumber(rule.critical) || rule.critical < 1) {
                        errors.push(trail + '.challenge requires a critical signal');
                    }
                    if (!isNumber(rule.count) || rule.count < 20) {
                        errors.push(trail + '.challenge requires count >= 20');
                    }
                }
            });
        }

        if (Array.isArray(data.alerts)) {
            data.alerts.forEach(function (alert, index) {
                var trail = 'alerts[' + index + ']';
                if (!isObject(alert)) {
                    errors.push(trail + ' must be an object');
                    return;
                }
                ['id', 'signal', 'value', 'message'].forEach(function (key) {
                    if (typeof alert[key] !== 'string' || alert[key] === '') {
                        errors.push(trail + '.' + key + ' must be a non-empty string');
                    }
                });
                if (SEVERITIES.indexOf(alert.severity) === -1) {
                    errors.push(trail + '.severity has an unsupported value');
                }
                if (!isNumber(alert.count) || alert.count < 0) {
                    errors.push(trail + '.count must be a non-negative number');
                }
                if (alert.delta_pct !== null && !isNumber(alert.delta_pct)) {
                    errors.push(trail + '.delta_pct must be null or a number');
                }
                if (alert.basis !== undefined && BASES.indexOf(alert.basis) === -1) {
                    errors.push(trail + '.basis has an unsupported value');
                }
            });
        }

        if (Array.isArray(data.revoked_rule_ids)) {
            data.revoked_rule_ids.forEach(function (id, index) {
                if (typeof id !== 'string' || id === '') {
                    errors.push('revoked_rule_ids[' + index + '] must be a non-empty string');
                }
            });
        }

        walk(data, function (key, value, trail) {
            if (PRIVATE_FIELDS.indexOf(key.toLowerCase()) !== -1) {
                errors.push('private field exposed: ' + trail);
            }
            if (TIMESTAMP_KEYS.indexOf(key) !== -1 && typeof value === 'string' && value !== '' && !TIMESTAMP_RE.test(value)) {
                errors.push('invalid timestamp: ' + trail);
            }
        }, '');

        return errors;
    }

    return {
        validate: validate,
        REQUIRED: REQUIRED
    };
}));
