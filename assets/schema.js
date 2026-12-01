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
        'attack_windows',
        'attack_details',
        'country_coverage',
        'owasp_coverage',
        'behaviour',
        'velocity'
    ];

    var ARRAY_FIELDS = [
        'top_sources',
        'recent',
        'admin_activity',
        'lures',
        'journeys',
        'repeat_offenders',
        'trend',
        'lure_health',
        'funnel',
        'attck'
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
        classification_basis: ['regex-signal', 'vector-aware-regex'],
        success_measurement: ['not measured'],
        impact_measurement: ['not measured']
    };
    var PRIVATE_FIELDS = ['ip', 'cf_ip', 'ip_salt', 'secret', 'password', 'password_raw', 'pass1', 'pass2', 'db_password', 'submission_id', 'session_id', 'session_key', 'token', 'tokens', 'user_agent', 'referer', 'body', 'body_preview', 'post', 'ptr', 'audit', 'evidence', 'credential', 'credentials', 'username', 'usernames', 'authorization', 'email', 'cookie'];

    function walk(value, callback, trail) {
        if (Array.isArray(value)) {
            value.forEach(function (item, index) {
                walk(item, callback, trail + '[' + index + ']');
            });
            return;
        }
        if (value !== null && typeof value === 'object') {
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
            if (!Object.prototype.hasOwnProperty.call(data, key)) {
                errors.push('missing field: ' + key);
            }
        });

        if (data.schema_version !== 1 && data.schema_version !== 2) {
            errors.push('schema_version must be 1 or 2');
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

        if (Object.prototype.hasOwnProperty.call(data, 'attck_version') && !isNumber(data.attck_version)) {
            errors.push('attck_version must be a number');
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
                errors.push('private field exposed: ' + trail);
            }
            if (TIMESTAMP_KEYS.indexOf(key) !== -1 && typeof value === 'string' && value !== '' && !TIMESTAMP_RE.test(value)) {
                errors.push('invalid timestamp: ' + trail);
            }
        }, '');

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

        if (Array.isArray(data.journeys)) {
            data.journeys.forEach(function (item, index) {
                if (!isObject(item)) {
                    return;
                }
                if (typeof item.host_id !== 'string' || item.host_id.trim() === '') {
                    errors.push('journeys[' + index + '].host_id must be a non-empty string');
                }
                if (!isNumber(item.hits)) {
                    errors.push('journeys[' + index + '].hits must be a number');
                }
                if (!isNumber(item.step_count)) {
                    errors.push('journeys[' + index + '].step_count must be a number');
                }
                if (!Array.isArray(item.steps)) {
                    errors.push('journeys[' + index + '].steps must be an array');
                    return;
                }
                if (item.steps.length > 10) {
                    errors.push('journeys[' + index + '].steps exceeds 10');
                }
                item.steps.forEach(function (step, stepIndex) {
                    if (typeof step !== 'string' || step === '') {
                        errors.push('journeys[' + index + '].steps[' + stepIndex + '] must be a non-empty string');
                    }
                });
            });
        }

        if (isObject(data.behaviour)) {
            if (!isNumber(data.behaviour.hosts)) {
                errors.push('behaviour.hosts must be a number');
            }
            if (!Array.isArray(data.behaviour.labels)) {
                errors.push('behaviour.labels must be an array');
            } else {
                data.behaviour.labels.forEach(function (item, index) {
                    if (!isObject(item) || typeof item.name !== 'string' || !isNumber(item.hosts) || !isNumber(item.hits)) {
                        errors.push('behaviour.labels[' + index + '] must have name, hosts, hits');
                    }
                });
            }
        }

        if (Array.isArray(data.repeat_offenders)) {
            data.repeat_offenders.forEach(function (item, index) {
                if (!isObject(item) || typeof item.host_id !== 'string' || !isNumber(item.sessions) || !isNumber(item.hits)) {
                    errors.push('repeat_offenders[' + index + '] must have host_id, sessions, hits');
                }
            });
        }

        if (Array.isArray(data.trend)) {
            data.trend.forEach(function (item, index) {
                if (!isObject(item) || typeof item.date !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(item.date) || !isNumber(item.hits)) {
                    errors.push('trend[' + index + '] must have date and hits');
                }
            });
        }

        if (Array.isArray(data.lure_health)) {
            data.lure_health.forEach(function (item, index) {
                if (!isObject(item) || typeof item.key !== 'string') {
                    errors.push('lure_health[' + index + '] must have key');
                    return;
                }
                if (item.status !== 'aktif' && item.status !== 'senyap') {
                    errors.push('lure_health[' + index + '].status must be aktif or senyap');
                }
            });
        }

        if (Array.isArray(data.funnel)) {
            data.funnel.forEach(function (item, index) {
                if (!isObject(item) || typeof item.name !== 'string' || !isNumber(item.sources) || !isNumber(item.pct)) {
                    errors.push('funnel[' + index + '] must have name, sources, pct');
                }
            });
        }

        if (isObject(data.velocity)) {
            if (!isNumber(data.velocity.hosts) || !isNumber(data.velocity.consistent_pct)) {
                errors.push('velocity must have hosts and consistent_pct');
            }
            if (data.velocity.consistent_pct < 0 || data.velocity.consistent_pct > 100) {
                errors.push('velocity.consistent_pct must be 0..100');
            }
        }

        if (Array.isArray(data.attck)) {
            data.attck.forEach(function (item, index) {
                if (!isObject(item) || typeof item.id !== 'string' || !/^T\d{4}(\.\d{3})?$/.test(item.id)) {
                    errors.push('attck[' + index + '].id must be an ATT&CK technique id');
                    return;
                }
                if (item.basis !== 'observed' && item.basis !== 'likely') {
                    errors.push('attck[' + index + '].basis must be observed or likely');
                }
                if (!isNumber(item.hits) || !isNumber(item.sources)) {
                    errors.push('attck[' + index + '].hits and sources must be numbers');
                }
                if (typeof item.name !== 'string' || typeof item.basis_note !== 'string') {
                    errors.push('attck[' + index + '].name and basis_note must be strings');
                }
                if (Object.prototype.hasOwnProperty.call(item, 'variant') && item.variant !== 'payload' && item.variant !== 'path') {
                    errors.push('attck[' + index + '].variant must be payload or path');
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
