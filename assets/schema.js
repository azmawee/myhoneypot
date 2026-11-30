(function (root, factory) {
    var api = factory();
    if (typeof module === 'object' && module.exports) {
        module.exports = api;
    } else {
        root.MYHONEYPOT_SCHEMA = api;
    }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
    'use strict';

    var REQUIRED = [
        'schema_version',
        'attribution',
        'generated_at',
        'generated_label',
        'has_data',
        'classification_basis',
        'classification_note',
        'success_measurement',
        'impact_measurement',
        'totals',
        'owasp',
        'owasp_labels',
        'extra',
        'extra_labels',
        'top_owasp',
        'attack_types',
        'attack_details',
        'top_attack_type',
        'countries',
        'map_countries',
        'map_lines',
        'top_sources',
        'recent',
        'admin_activity',
        'lures_count',
        'lures'
    ];

    var OBJECT_FIELDS = [
        'totals',
        'owasp',
        'owasp_labels',
        'extra',
        'extra_labels',
        'countries',
        'map_countries',
        'map_lines',
        'attack_types',
        'attack_details'
    ];

    var ARRAY_FIELDS = [
        'top_sources',
        'recent',
        'admin_activity',
        'lures'
    ];

    function isObject(value) {
        return value !== null && typeof value === 'object' && !Array.isArray(value);
    }

    function isNumber(value) {
        return typeof value === 'number' && isFinite(value);
    }

    var TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+00:00$/;
    var TIMESTAMP_KEYS = ['generated_at', 'ts', 'first_seen', 'last_seen'];
    var ALLOWED_VALUES = {
        classification_basis: ['regex-signal'],
        success_measurement: ['not measured'],
        impact_measurement: ['not measured']
    };
    var PRIVATE_FIELDS = ['ip', 'cf_ip', 'ip_salt', 'secret', 'password', 'password_raw', 'pass1', 'pass2', 'db_password', 'submission_id', 'session_id', 'session_key', 'token', 'tokens', 'user_agent', 'referer', 'body', 'body_preview', 'post', 'ptr', 'audit', 'evidence', 'credential', 'credentials', 'username', 'usernames', 'authorization', 'email', 'cookie'];

    function walk(value, callback, trail) {
        if (Array.isArray(value)) {
            value.forEach(function (item, index) {
                walk(item, callback, trail.concat(String(index)));
            });
            return;
        }
        if (value !== null && typeof value === 'object') {
            Object.keys(value).forEach(function (key) {
                callback(key, value[key], trail.concat(key));
                walk(value[key], callback, trail.concat(key));
            });
        }
    }

    function validate(data) {
        var errors = [];
        if (!isObject(data)) {
            return ['payload must be an object'];
        }

        REQUIRED.forEach(function (key) {
            if (!Object.prototype.hasOwnProperty.call(data, key)) {
                errors.push('missing field: ' + key);
            }
        });

        if (data.schema_version !== 1) {
            errors.push('schema_version must be 1');
        }

        OBJECT_FIELDS.forEach(function (key) {
            if (Object.prototype.hasOwnProperty.call(data, key) && !isObject(data[key])) {
                errors.push(key + ' must be an object');
            }
        });

        ARRAY_FIELDS.forEach(function (key) {
            if (Object.prototype.hasOwnProperty.call(data, key) && !Array.isArray(data[key])) {
                errors.push(key + ' must be an array');
            }
        });

        if (Object.prototype.hasOwnProperty.call(data, 'lures_count') && !isNumber(data.lures_count)) {
            errors.push('lures_count must be a number');
        }

        if (isObject(data.totals) && !isNumber(data.totals.hits)) {
            errors.push('totals.hits must be a number');
        }

        if (isObject(data.totals) && !isNumber(data.totals.unique_sources)) {
            errors.push('totals.unique_sources must be a number');
        }

        Object.keys(ALLOWED_VALUES).forEach(function (key) {
            if (Object.prototype.hasOwnProperty.call(data, key) && ALLOWED_VALUES[key].indexOf(data[key]) === -1) {
                errors.push(key + ' has an unsupported value');
            }
        });

        if (Object.prototype.hasOwnProperty.call(data, 'classification_note') &&
            (typeof data.classification_note !== 'string' || data.classification_note.trim() === '')) {
            errors.push('classification_note must be a non-empty string');
        }

        walk(data, function (key, value, trail) {
            if (PRIVATE_FIELDS.indexOf(key.toLowerCase()) !== -1) {
                errors.push('private field exposed: ' + trail.join('.'));
            }
            if (TIMESTAMP_KEYS.indexOf(key) !== -1 && typeof value === 'string' && value !== '' && !TIMESTAMP_RE.test(value)) {
                errors.push('invalid timestamp: ' + trail.join('.'));
            }
        }, []);

        ARRAY_FIELDS.forEach(function (key) {
            if (!Array.isArray(data[key])) {
                return;
            }
            data[key].forEach(function (item, index) {
                if (!isObject(item)) {
                    errors.push(key + '[' + index + '] must be an object');
                }
            });
        });

        if (Array.isArray(data.admin_activity)) {
            data.admin_activity.forEach(function (item, index) {
                if (!isObject(item) || !Object.prototype.hasOwnProperty.call(item, 'hall_rank')) {
                    return;
                }
                var rank = item.hall_rank;
                if (!isNumber(rank) || rank < 1 || rank > 10 || Math.floor(rank) !== rank) {
                    errors.push('admin_activity[' + index + '].hall_rank must be 1..10');
                }
            });
        }

        return errors;
    }

    return {
        validate: validate,
        REQUIRED: REQUIRED
    };
}));
