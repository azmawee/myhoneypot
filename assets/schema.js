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

    // Allowlist ketat untuk key peringkat atas. Field baru mesti ditambah di sini
    // dengan sengaja, bukan terlepas masuk secara automatik.
    var OPTIONAL_TOP = [
        'snapshot_id',
        'attack_windows',
        'attack_hits',
        'attack_sources',
        'signal_hits',
        'benign_hits',
        'legacy_hits',
        'normal_hits',
        'classification_ledger',
        'classifier_version',
        'granularity',
        'data_age_seconds',
        'stale',
        'checks',
        'source_concentration',
        'country_coverage',
        'owasp_coverage',
        'behaviour',
        'ai_agents',
        'canary',
        'velocity',
        'journeys',
        'repeat_offenders',
        'trend',
        'lure_health',
        'funnel',
        'attck',
        'attck_version',
        'admin_sessions',
        'lure_active',
        'lure_total'
    ];

    var TOP_LEVEL = {};
    REQUIRED.concat(OPTIONAL_TOP).forEach(function (key) {
        TOP_LEVEL[key] = true;
    });

    var MAX_DEPTH = 10;
    var MAX_NODES = 50000;
    var MAX_KEY_LENGTH = 80;
    var FORBIDDEN_KEYS = ['__proto__', 'constructor', 'prototype'];

    var TOTALS_KEYS = ['hits', 'unique_sources', 'weak_logins', 'weak_logins_attack', 'panel_access', 'attack_sources', 'attack_hits', 'signal_hits', 'benign_hits', 'legacy_hits', 'normal_hits'];
    var LEDGER_KEYS = ['attack', 'signal', 'benign', 'legacy', 'normal'];
    var CHECK_KEYS = ['attack_details_cover_attack_types', 'coverage_consistent', 'legacy_zero', 'top_source_share', 'weak_logins_match'];
    var SOURCE_CONCENTRATION_KEYS = ['top_host_id', 'top_share_pct'];
    var COVERAGE_KEYS = ['with_country', 'without_country'];
    var OWASP_COVERAGE_KEYS = ['with_owasp', 'without_owasp'];
    var TOP_ATTACK_KEYS = ['count', 'name'];
    var TOP_OWASP_KEYS = ['code', 'count', 'label'];
    var BEHAVIOUR_KEYS = ['hosts', 'labels', 'features', 'ai_named_hosts', 'ai_behavior_hosts'];
    var BEHAVIOUR_FEATURE_KEYS = ['consistent_pct', 'interval_hosts', 'median_interval_s'];
    var VELOCITY_KEYS = ['hosts', 'consistent_pct', 'median_interval_s', 'buckets'];
    var VELOCITY_BUCKETS = ['0-5s', '6-10s', '11-60s', '61-600s', '>600s'];
    var MAP_ENTRY_KEYS = ['attack_type', 'count', 'critical', 'crowdsec', 'event', 'last_seen', 'network', 'severity'];
    var ATTACK_WINDOW_KEYS = ['count', 'critical', 'last_seen', 'countries'];
    var ATTACK_DETAIL_KEYS = ['classes', 'confidence', 'rules', 'subtypes', 'vectors'];
    var ATTACK_DETAIL_ROW_KEYS = ['critical', 'hits', 'value'];
    var TOP_SOURCE_KEYS = ['attack_type', 'country', 'critical', 'first_seen', 'hits', 'host_id', 'last_seen', 'owasp'];
    var RECENT_KEYS = ['attack_class', 'attack_classes', 'attack_subtype', 'attack_subtypes', 'attack_type', 'attack_vector', 'attack_vectors', 'classification_reason', 'classifier_version', 'country', 'disposition', 'event', 'lure', 'owasp', 'rule_id', 'rule_ids', 'severity', 'signal_confidence', 'ts'];
    var ADMIN_ACTIVITY_KEYS = ['behavior', 'behavior_confidence', 'country', 'events', 'hall_rank', 'host_id', 'intent_counts', 'sessions', 'severity', 'summary', 'ts'];
    var JOURNEY_KEYS = ['country', 'first_seen', 'hits', 'host_id', 'last_seen', 'pattern', 'step_count', 'steps'];
    var REPEAT_KEYS = ['country', 'first_seen', 'hits', 'host_id', 'last_seen', 'sessions'];
    var TREND_KEYS = ['critical', 'date', 'hits', 'top_types'];
    var LURE_HEALTH_KEYS = ['group', 'hits', 'key', 'label', 'last_seen', 'silent_days', 'status'];
    var FUNNEL_KEYS = ['name', 'pct', 'sources'];
    var ATTCK_KEYS = ['basis', 'basis_note', 'crowdsec', 'hits', 'id', 'name', 'network', 'sources', 'variant'];
    var BEHAVIOUR_LABEL_KEYS = ['hits', 'hosts', 'name'];
    var AI_AGENT_KEYS = ['confidence', 'country', 'families', 'first_seen', 'hits', 'host_id', 'last_seen', 'rules'];
    var CANARY_KEYS = ['events', 'fetch', 'hits', 'hosts', 'keys', 'last_seen', 'trend', 'use'];
    var CANARY_EVENT_KEYS = ['body_bytes', 'content_type', 'country', 'family', 'followup', 'host_id', 'method', 'source', 'token', 'ts', 'type', 'via'];
    var CANARY_TOKEN_KEYS = ['fetch', 'first_use', 'last_seen', 'source', 'time_to_use_s', 'token', 'use'];
    var CANARY_TREND_KEYS = ['date', 'fetch', 'hits', 'use'];
    var LURE_KEYS = ['countries', 'critical', 'cve', 'first_seen', 'first_seen_hour', 'group', 'hits', 'key', 'label', 'last_seen', 'last_seen_hour', 'owasp', 'path', 'paths_public', 'product', 'recent', 'sources', 'top_attack', 'top_sources'];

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
        'source_concentration',
        'country_coverage',
        'owasp_coverage',
        'behaviour',
        'canary',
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
        'attck',
        'ai_agents'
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
    var PRIVATE_FIELDS = ['ip', 'cf_ip', 'ip_salt', 'secret', 'password', 'password_raw', 'pass1', 'pass2', 'db_password', 'submission_id', 'session_id', 'session_key', 'token', 'tokens', 'user_agent', 'referer', 'body', 'body_preview', 'post', 'ptr', 'audit', 'evidence', 'credential', 'credentials', 'username', 'usernames', 'authorization', 'email', 'cookie', 'payload', 'payload_preview', 'client_ip', 'remote_addr', 'x_forwarded_for', 'xff', 'api_key', 'apikey', 'private_key', 'secret_key', 'raw_path', 'raw_uri', 'request_uri', 'request_body'];
    var PRIVATE_NORMALIZED = {};
    PRIVATE_FIELDS.forEach(function (field) {
        PRIVATE_NORMALIZED[field.replace(/[^a-z0-9]/g, '')] = true;
    });

    function walk(value, callback, trail, depth, state) {
        if (depth > MAX_DEPTH) {
            if (!state.tooDeep) {
                state.tooDeep = trail;
            }
            return;
        }
        if (Array.isArray(value)) {
            state.nodes += value.length;
            if (state.nodes > MAX_NODES) {
                state.tooMany = true;
                return;
            }
            value.forEach(function (item, index) {
                walk(item, callback, trail + '[' + index + ']', depth + 1, state);
            });
            return;
        }
        if (value !== null && typeof value === 'object') {
            Object.keys(value).forEach(function (key) {
                state.nodes += 1;
                if (state.nodes > MAX_NODES) {
                    state.tooMany = true;
                    return;
                }
                var path = trail === '' ? key : trail + '.' + key;
                callback(key, value[key], path);
                walk(value[key], callback, path, depth + 1, state);
            });
        }
    }

    function checkKeys(obj, allowed, trail, errors) {
        if (!isObject(obj)) {
            return;
        }
        Object.keys(obj).forEach(function (key) {
            if (allowed.indexOf(key) === -1) {
                errors.push('unknown field: ' + trail + '.' + key);
            }
        });
    }

    function checkItems(list, allowed, trail, errors) {
        if (!Array.isArray(list)) {
            return;
        }
        list.forEach(function (item, index) {
            checkKeys(item, allowed, trail + '[' + index + ']', errors);
        });
    }

    function checkDynamicMap(obj, keyRe, trail, errors, valueType) {
        if (!isObject(obj)) {
            return;
        }
        Object.keys(obj).forEach(function (key) {
            if (keyRe && !keyRe.test(key)) {
                errors.push('invalid key: ' + trail + '.' + key);
                return;
            }
            if (valueType === 'number' && !isNumber(obj[key])) {
                errors.push(trail + '.' + key + ' must be a number');
            }
            if (valueType === 'string' && typeof obj[key] !== 'string') {
                errors.push(trail + '.' + key + ' must be a string');
            }
        });
    }

    function checkInvariants(data, errors) {
        var totals = isObject(data.totals) ? data.totals : null;
        var ledger = isObject(data.classification_ledger) ? data.classification_ledger : null;

        if (totals && isNumber(totals.hits)) {
            if (typeof data.has_data === 'boolean' && data.has_data !== (totals.hits > 0)) {
                errors.push('has_data must match totals.hits');
            }
            if (isNumber(totals.legacy_hits) && totals.legacy_hits !== 0) {
                errors.push('legacy_hits must be 0');
            }
            if (isNumber(totals.attack_sources) && isNumber(totals.unique_sources) && totals.attack_sources > totals.unique_sources) {
                errors.push('attack_sources cannot exceed unique_sources');
            }
        }

        if (ledger && totals && isNumber(totals.hits)) {
            var ledgerSum = 0;
            var ledgerExact = true;
            ['attack', 'signal', 'benign', 'legacy', 'normal'].forEach(function (bucket) {
                var value = ledger[bucket];
                if (!isNumber(value) || value < 0) {
                    errors.push('classification_ledger.' + bucket + ' must be a non-negative number');
                    ledgerExact = false;
                    return;
                }
                ledgerSum += value;
                var bucketTotal = totals[bucket + '_hits'];
                if (isNumber(bucketTotal) && bucketTotal !== value) {
                    errors.push('classification_ledger.' + bucket + ' must equal totals.' + bucket + '_hits');
                    ledgerExact = false;
                }
                if (bucket === 'legacy' && value !== 0) {
                    errors.push('legacy bucket must be 0');
                    ledgerExact = false;
                }
            });
            if (ledgerExact && ledgerSum !== totals.hits) {
                errors.push('classification_ledger must sum to totals.hits');
            }
        }

        if (isNumber(data.lures_count) && Array.isArray(data.lures) && data.lures_count !== data.lures.length) {
            errors.push('lures_count must equal lures length');
        }

        if (totals && isNumber(totals.attack_hits)) {
            if (isObject(data.attack_types)) {
                var typeSum = 0;
                Object.keys(data.attack_types).forEach(function (key) {
                    typeSum += Number(data.attack_types[key] || 0);
                });
                if (typeSum !== totals.attack_hits) {
                    errors.push('attack_types must sum to totals.attack_hits');
                }
            }
            if (isObject(data.owasp)) {
                var owaspSum = 0;
                Object.keys(data.owasp).forEach(function (key) {
                    owaspSum += Number(data.owasp[key] || 0);
                });
                if (owaspSum > totals.attack_hits) {
                    errors.push('owasp must not exceed totals.attack_hits');
                }
            }
            if (isObject(data.top_owasp) && isNumber(data.top_owasp.count) && data.top_owasp.count > totals.attack_hits) {
                errors.push('top_owasp.count cannot exceed totals.attack_hits');
            }
            if (isObject(data.top_attack_type) && isNumber(data.top_attack_type.count) && data.top_attack_type.count > totals.attack_hits) {
                errors.push('top_attack_type.count cannot exceed totals.attack_hits');
            }
        }

        if (Array.isArray(data.lures)) {
            data.lures.forEach(function (lure, index) {
                if (!isObject(lure)) {
                    return;
                }
                if (isNumber(lure.hits) && isNumber(lure.critical) && lure.critical > lure.hits) {
                    errors.push('lures[' + index + '].critical cannot exceed hits');
                }
                if (Array.isArray(lure.top_sources)) {
                    lure.top_sources.forEach(function (source, sourceIndex) {
                        if (isObject(source) && isNumber(source.hits) && isNumber(source.critical) && source.critical > source.hits) {
                            errors.push('lures[' + index + '].top_sources[' + sourceIndex + '].critical cannot exceed hits');
                        }
                    });
                }
            });
        }

        if (Array.isArray(data.top_sources)) {
            data.top_sources.forEach(function (source, index) {
                if (isObject(source) && isNumber(source.hits) && isNumber(source.critical) && source.critical > source.hits) {
                    errors.push('top_sources[' + index + '].critical cannot exceed hits');
                }
            });
        }

        if (Array.isArray(data.trend)) {
            data.trend.forEach(function (row, index) {
                if (isObject(row) && isNumber(row.hits) && isNumber(row.critical) && row.critical > row.hits) {
                    errors.push('trend[' + index + '].critical cannot exceed hits');
                }
            });
        }

        if (Array.isArray(data.funnel)) {
            data.funnel.forEach(function (row, index) {
                if (isObject(row) && isNumber(row.pct) && (row.pct < 0 || row.pct > 100)) {
                    errors.push('funnel[' + index + '].pct must be 0..100');
                }
            });
        }

        if (Array.isArray(data.journeys)) {
            data.journeys.forEach(function (row, index) {
                if (isObject(row) && isNumber(row.step_count) && Array.isArray(row.steps) && row.step_count !== row.steps.length) {
                    errors.push('journeys[' + index + '].step_count must equal steps length');
                }
            });
        }

        ['map_countries', 'map_lines'].forEach(function (name) {
            if (!isObject(data[name])) {
                return;
            }
            Object.keys(data[name]).forEach(function (cc) {
                var row = data[name][cc];
                if (isObject(row) && isNumber(row.count) && isNumber(row.critical) && row.critical > row.count) {
                    errors.push(name + '.' + cc + '.critical cannot exceed count');
                }
            });
        });

        if (isObject(data.attack_windows)) {
            ['1h', '6h', '24h'].forEach(function (window) {
                var win = data.attack_windows[window];
                if (!isObject(win)) {
                    return;
                }
                Object.keys(win).forEach(function (type) {
                    var row = win[type];
                    if (isObject(row) && isNumber(row.count) && isNumber(row.critical) && row.critical > row.count) {
                        errors.push('attack_windows.' + window + '.' + type + '.critical cannot exceed count');
                    }
                });
            });
        }

        if (Array.isArray(data.attck) && totals && isNumber(totals.unique_sources)) {
            data.attck.forEach(function (row, index) {
                if (isObject(row) && isNumber(row.sources) && row.sources > totals.unique_sources) {
                    errors.push('attck[' + index + '].sources cannot exceed unique_sources');
                }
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

        Object.keys(data).forEach(function (key) {
            if (!Object.prototype.hasOwnProperty.call(TOP_LEVEL, key)) {
                errors.push('unknown field: ' + key);
            }
        });

        if (data.schema_version !== 1 && data.schema_version !== 2) {
            errors.push('schema_version must be 1 or 2');
        }

        if (Object.prototype.hasOwnProperty.call(data, 'snapshot_id') && !/^[a-f0-9]{16}$/.test(String(data.snapshot_id))) {
            errors.push('snapshot_id must be 16 lowercase hex characters');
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

        var walkState = { nodes: 0, tooDeep: '', tooMany: false };
        walk(data, function (key, value, trail) {
            var lower = key.toLowerCase();
            var normalized = lower.replace(/[^a-z0-9]/g, '');
            var isCanaryToken = lower === 'token' && /^canary\.(events|keys)\[\d+\]\.token$/.test(trail);
            if (!isCanaryToken && (PRIVATE_FIELDS.indexOf(lower) !== -1 || PRIVATE_NORMALIZED[normalized])) {
                errors.push('private field exposed: ' + trail);
            }
            if (FORBIDDEN_KEYS.indexOf(lower) !== -1) {
                errors.push('forbidden key: ' + trail);
            }
            if (key.length > MAX_KEY_LENGTH) {
                errors.push('key too long: ' + trail);
            }
            if (/[\x00-\x1F\x7F]/.test(key)) {
                errors.push('invalid key: ' + trail);
            }
            if (TIMESTAMP_KEYS.indexOf(key) !== -1 && typeof value === 'string' && value !== '' && !TIMESTAMP_RE.test(value)) {
                errors.push('invalid timestamp: ' + trail);
            }
        }, '', 0, walkState);
        if (walkState.tooDeep !== '') {
            errors.push('payload nesting too deep: ' + walkState.tooDeep);
        }
        if (walkState.tooMany) {
            errors.push('payload too large');
        }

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

        // Allowlist per objek untuk struktur tetap.
        checkKeys(data.totals, TOTALS_KEYS, 'totals', errors);
        checkKeys(data.classification_ledger, LEDGER_KEYS, 'classification_ledger', errors);
        checkKeys(data.checks, CHECK_KEYS, 'checks', errors);
        checkKeys(data.source_concentration, SOURCE_CONCENTRATION_KEYS, 'source_concentration', errors);
        if (isObject(data.source_concentration) && isNumber(data.source_concentration.top_share_pct) &&
            (data.source_concentration.top_share_pct < 0 || data.source_concentration.top_share_pct > 100)) {
            errors.push('source_concentration.top_share_pct must be 0..100');
        }
        checkKeys(data.country_coverage, COVERAGE_KEYS, 'country_coverage', errors);
        checkKeys(data.owasp_coverage, OWASP_COVERAGE_KEYS, 'owasp_coverage', errors);
        checkKeys(data.top_attack_type, TOP_ATTACK_KEYS, 'top_attack_type', errors);
        checkKeys(data.top_owasp, TOP_OWASP_KEYS, 'top_owasp', errors);
        checkKeys(data.behaviour, BEHAVIOUR_KEYS, 'behaviour', errors);
        checkKeys(data.canary, CANARY_KEYS, 'canary', errors);
        if (isObject(data.canary)) {
            checkItems(data.canary.events, CANARY_EVENT_KEYS, 'canary.events', errors);
            checkItems(data.canary.keys, CANARY_TOKEN_KEYS, 'canary.keys', errors);
            checkItems(data.canary.trend, CANARY_TREND_KEYS, 'canary.trend', errors);
        }
        if (isObject(data.behaviour)) {
            checkKeys(data.behaviour.features, BEHAVIOUR_FEATURE_KEYS, 'behaviour.features', errors);
            checkItems(data.behaviour.labels, BEHAVIOUR_LABEL_KEYS, 'behaviour.labels', errors);
        }
        checkKeys(data.velocity, VELOCITY_KEYS, 'velocity', errors);
        if (isObject(data.velocity)) {
            checkKeys(data.velocity.buckets, VELOCITY_BUCKETS, 'velocity.buckets', errors);
        }

        checkDynamicMap(data.countries, /^[A-Z]{2}$/, 'countries', errors, 'number');
        checkDynamicMap(data.attack_types, /^[\x20-\x7E]{1,80}$/, 'attack_types', errors, 'number');
        checkDynamicMap(data.owasp, /^A\d{2}$/, 'owasp', errors, 'number');
        checkDynamicMap(data.extra, /^X\d{2}$/, 'extra', errors, 'number');
        checkDynamicMap(data.owasp_labels, /^A\d{2}$/, 'owasp_labels', errors, 'string');
        checkDynamicMap(data.extra_labels, /^X\d{2}$/, 'extra_labels', errors, 'string');

        ['map_countries', 'map_lines'].forEach(function (name) {
            if (!isObject(data[name])) {
                return;
            }
            Object.keys(data[name]).forEach(function (cc) {
                if (!/^[A-Z]{2}$/.test(cc)) {
                    errors.push('invalid key: ' + name + '.' + cc);
                    return;
                }
                checkKeys(data[name][cc], MAP_ENTRY_KEYS, name + '.' + cc, errors);
            });
        });

        if (isObject(data.attack_windows)) {
            checkKeys(data.attack_windows, ['1h', '6h', '24h'], 'attack_windows', errors);
            ['1h', '6h', '24h'].forEach(function (window) {
                var win = data.attack_windows[window];
                if (!isObject(win)) {
                    return;
                }
                Object.keys(win).forEach(function (type) {
                    var trail = 'attack_windows.' + window + '.' + type;
                    checkKeys(win[type], ATTACK_WINDOW_KEYS, trail, errors);
                    if (isObject(win[type]) && isObject(win[type].countries)) {
                        checkDynamicMap(win[type].countries, /^[A-Z]{2}$/, trail + '.countries', errors, 'number');
                    }
                });
            });
        }

        if (isObject(data.attack_details)) {
            Object.keys(data.attack_details).forEach(function (type) {
                var detail = data.attack_details[type];
                var trail = 'attack_details.' + type;
                checkKeys(detail, ATTACK_DETAIL_KEYS, trail, errors);
                ATTACK_DETAIL_KEYS.forEach(function (key) {
                    checkItems(isObject(detail) ? detail[key] : null, ATTACK_DETAIL_ROW_KEYS, trail + '.' + key, errors);
                });
            });
        }

        checkItems(data.top_sources, TOP_SOURCE_KEYS, 'top_sources', errors);
        checkItems(data.recent, RECENT_KEYS, 'recent', errors);
        checkItems(data.admin_activity, ADMIN_ACTIVITY_KEYS, 'admin_activity', errors);
        checkItems(data.journeys, JOURNEY_KEYS, 'journeys', errors);
        checkItems(data.repeat_offenders, REPEAT_KEYS, 'repeat_offenders', errors);
        checkItems(data.trend, TREND_KEYS, 'trend', errors);
        checkItems(data.lure_health, LURE_HEALTH_KEYS, 'lure_health', errors);
        checkItems(data.funnel, FUNNEL_KEYS, 'funnel', errors);
        checkItems(data.attck, ATTCK_KEYS, 'attck', errors);
        checkItems(data.ai_agents, AI_AGENT_KEYS, 'ai_agents', errors);

        checkItems(data.lures, LURE_KEYS, 'lures', errors);
        if (Array.isArray(data.lures)) {
            data.lures.forEach(function (item, index) {
                if (!isObject(item)) {
                    return;
                }
                var trail = 'lures[' + index + ']';
                checkDynamicMap(item.countries, /^[A-Z]{2}$/, trail + '.countries', errors, 'number');
                checkDynamicMap(item.paths_public, /^.{1,120}$/, trail + '.paths_public', errors, 'number');
                checkItems(item.top_sources, TOP_SOURCE_KEYS, trail + '.top_sources', errors);
                checkItems(item.recent, RECENT_KEYS, trail + '.recent', errors);
            });
        }

        if (Array.isArray(data.admin_activity)) {
            data.admin_activity.forEach(function (item, index) {
                if (!isObject(item) || !isObject(item.intent_counts)) {
                    return;
                }
                Object.keys(item.intent_counts).forEach(function (key) {
                    var trail = 'admin_activity[' + index + '].intent_counts.' + key;
                    if (!/^[a-z][a-z0-9_]{0,40}$/.test(key)) {
                        errors.push('invalid key: ' + trail);
                    } else if (!isNumber(item.intent_counts[key])) {
                        errors.push(trail + ' must be a number');
                    }
                });
            });
        }

        checkInvariants(data, errors);

        return errors;
    }

    return {
        validate: validate,
        REQUIRED: REQUIRED
    };
}));
