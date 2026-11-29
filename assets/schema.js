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
        'attack_types'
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

        return errors;
    }

    return {
        validate: validate,
        REQUIRED: REQUIRED
    };
}));
