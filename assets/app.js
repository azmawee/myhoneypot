(function () {
    var config = window.MYHONEYPOT_CONFIG || {};
    var apiBase = config.API_BASE || 'https://freebsd.my/serangan/api.php';
    var sampleUrl = 'data/sample-api.json';

    function el(id) {
        return document.getElementById(id);
    }

    function put(id, value) {
        var node = el(id);
        if (node) node.textContent = value === null || value === undefined ? '-' : String(value);
    }

    function num(value) {
        return new Intl.NumberFormat('en-MY').format(Number(value || 0));
    }

    function tone(value) {
        return document.createTextNode(value === null || value === undefined ? '-' : String(value));
    }

    function pairs(value, limit) {
        var rows = [];
        if (value && typeof value === 'object' && !Array.isArray(value)) {
            Object.keys(value).forEach(function (key) {
                rows.push([key, Number(value[key] || 0)]);
            });
        }
        rows.sort(function (a, b) { return b[1] - a[1]; });
        return limit ? rows.slice(0, limit) : rows;
    }

    function make(className, value) {
        var node = document.createElement('span');
        if (className) node.className = className;
        node.appendChild(tone(value));
        return node;
    }

    function clear(name) {
        var node = el(name);
        if (node) node.textContent = '';
        return node;
    }

    function bar(label, value, max) {
        var row = document.createElement('div');
        row.className = 'bar-row';
        var head = document.createElement('div');
        head.className = 'bar-head';
        head.appendChild(make('', label));
        head.appendChild(make('count', num(value)));
        var track = document.createElement('div');
        track.className = 'bar-track';
        var fill = document.createElement('i');
        var width = max > 0 ? Math.max(2, Math.round((value / max) * 100)) : 0;
        fill.style.width = width + '%';
        track.appendChild(fill);
        row.appendChild(head);
        row.appendChild(track);
        return row;
    }

    function bars(name, value, limit) {
        var node = clear(name);
        if (!node) return;
        var rows = pairs(value, limit);
        if (!rows.length) {
            node.appendChild(make('empty', 'Belum ada data.'));
            return;
        }
        var max = rows[0][1];
        rows.forEach(function (row) {
            node.appendChild(bar(row[0], row[1], max));
        });
    }

    function rowNode(cells) {
        var row = document.createElement('div');
        row.className = 'row';
        cells.forEach(function (cell, index) {
            row.appendChild(make(index === 0 ? 'row-key' : '', cell));
        });
        return row;
    }

    function rows(name, values, map) {
        var node = clear(name);
        if (!node) return;
        if (!Array.isArray(values) || !values.length) {
            node.appendChild(make('empty', 'Belum ada data.'));
            return;
        }
        values.slice(0, 10).forEach(function (value) {
            node.appendChild(rowNode(map(value)));
        });
    }

    function render(data, sourceLabel) {
        var totals = data && typeof data.totals === 'object' ? data.totals : {};
        put('hits', num(totals.hits));
        put('sources', num(totals.unique_sources));
        put('lures', num(data.lures_count));
        put('weak', num(totals.weak_logins));
        put('schema', data.schema_version);
        put('generated', data.generated_label || data.generated_at);
        put('source-note', sourceLabel + '. Public aggregated data. No full IP, PTR, evidence, credential, or token.');

        bars('owasp-list', data.owasp, 8);
        bars('attack-list', data.attack_types, 8);
        bars('country-list', data.countries, 8);

        rows('sources-list', data.top_sources, function (item) {
            return [item.host_id, item.country, num(item.hits), num(item.critical), item.last_seen];
        });

        rows('recent-list', data.recent, function (item) {
            return [item.ts, item.country, item.lure, item.attack_type, item.event];
        });

        rows('lures-list', data.lures, function (item) {
            return [item.path, item.label, num(item.hits), item.top_attack, item.group];
        });

        rows('journey-list', data.journeys, function (item) {
            var steps = Array.isArray(item.steps) ? item.steps.join(' > ') : '';
            return [item.host_id, item.country, steps, item.pattern];
        });

        var patterns = {};
        var labels = data.behaviour && Array.isArray(data.behaviour.labels) ? data.behaviour.labels : [];
        labels.forEach(function (item) {
            patterns[item.name] = item.hosts;
        });
        bars('behaviour-list', patterns, 10);

        rows('ai-agent-list', data.ai_agents, function (item) {
            var families = Array.isArray(item.families) ? item.families.join(', ') : '';
            return [item.host_id, item.country, families || 'unknown', item.confidence, num(item.hits), item.last_seen];
        });

        var canary = data.canary && typeof data.canary === 'object' ? data.canary : {};
        bars('canary-list', {
            'Baca token': Number(canary.fetch || 0),
            'Guna token': Number(canary.use || 0)
        }, 5);
        rows('canary-keys', canary.keys, function (item) {
            var ttu = item.time_to_use_s === null || item.time_to_use_s === undefined ? '-' : item.time_to_use_s + 's';
            return [item.token, item.source || '-', num(item.fetch), num(item.use), ttu, item.first_use || '-', item.last_seen];
        });
        rows('canary-events', canary.events, function (item) {
            return [item.ts, item.host_id, item.country, item.type, item.source || '-', item.token, item.method, item.family || '-', item.via || '-', item.content_type || '-', num(item.body_bytes)];
        });

        rows('repeat-list', data.repeat_offenders, function (item) {
            return [item.host_id, item.country, num(item.sessions), num(item.hits), item.last_seen];
        });

        var trend = {};
        (Array.isArray(data.trend) ? data.trend : []).forEach(function (item) {
            trend[item.date] = item.hits;
        });
        bars('trend-list', trend, 30);

        var funnel = {};
        (Array.isArray(data.funnel) ? data.funnel : []).forEach(function (item) {
            funnel[item.name] = item.sources;
        });
        bars('funnel-list', funnel, 10);

        rows('health-list', data.lure_health, function (item) {
            return [item.key, item.status, num(item.hits), item.silent_days === null ? '-' : item.silent_days + ' hari'];
        });
    }

    function validPayload(data) {
        var schema = window.MYHONEYPOT_SCHEMA;
        if (!schema || typeof schema.validate !== 'function') {
            return false;
        }
        return schema.validate(data).length === 0;
    }

    async function load() {
        try {
            var res = await fetch(apiBase, { cache: 'no-store' });
            if (!res.ok) throw new Error('HTTP ' + res.status);
            var data = await res.json();
            if (!validPayload(data)) throw new Error('Invalid payload');
            render(data, 'API live');
        } catch (error) {
            try {
                var fallback = await fetch(sampleUrl);
                if (!fallback.ok) throw new Error('HTTP ' + fallback.status);
                var sample = await fallback.json();
                if (!validPayload(sample)) throw new Error('Invalid sample');
                render(sample, 'Sample snapshot');
                put('source-note', 'API live tidak tersedia, guna sample snapshot. Tiada IP penuh, PTR, evidence, credential, atau token.');
            } catch (fallbackError) {
                put('source-note', 'Data tidak sah. Sila cuba lagi kemudian.');
            }
        }
    }

    document.addEventListener('DOMContentLoaded', load);
}());
