(function () {
    var roots = document.querySelectorAll('[data-honeypot-map]');
    if (!roots.length || !window.fetch) return;

    var scriptNode = document.currentScript || (function () {
        var scripts = document.scripts;
        return scripts.length ? scripts[scripts.length - 1] : null;
    }());
    var endpoint = scriptNode && scriptNode.src ? new URL('/serangan/map.php', scriptNode.src).href : 'https://freebsd.my/serangan/map.php';
    var endpointOverride = scriptNode ? scriptNode.getAttribute('data-endpoint') : null;
    if (endpointOverride) {
        try {
            var endpointUrl = new URL(endpointOverride, window.location.href);
            if (endpointUrl.protocol === 'https:' && /\/serangan\/map\.php$/.test(endpointUrl.pathname)) {
                endpoint = endpointUrl.href;
            }
        } catch (_) {}
    }
    var svgNS = 'http://www.w3.org/2000/svg';
    var reduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    var mobile = window.matchMedia && window.matchMedia('(max-width: 720px)').matches;
    var limit = mobile ? 10 : 20;
    var widgets = [];

    function make(tag, className, text) {
        var node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    function asObject(value) {
        return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
    }

    function asArray(value) {
        return Array.isArray(value) ? value : [];
    }

    function attackLabel(value) {
        var text = String(value == null ? '' : value);
        return /command\s+injection/i.test(text) ? 'Injection Signal' : text;
    }

    function project(lat, lon) {
        var scale = 159.15494309189532;
        var lambda = (Number(lon) * Math.PI) / 180;
        var phi = (Number(lat) * Math.PI) / 180;
        return {
            x: scale * lambda + 500,
            y: -scale * phi + 241.17379166666666
        };
    }

    function curve(from, to) {
        var midX = (from.x + to.x) / 2;
        var midY = Math.min(from.y, to.y) - 55;
        return 'M ' + from.x + ' ' + from.y + ' Q ' + midX + ' ' + midY + ' ' + to.x + ' ' + to.y;
    }

    function relativeTime(iso) {
        var ts = Date.parse(iso || '');
        if (!ts) return 'belum';
        var diff = Math.max(0, Math.round((Date.now() - ts) / 1000));
        if (diff < 60) return 'baru';
        if (diff < 3600) return Math.floor(diff / 60) + ' min';
        if (diff < 86400) return Math.floor(diff / 3600) + ' jam';
        return Math.floor(diff / 86400) + ' hari';
    }

    function addCircle(svg, point, radius, className) {
        var dot = document.createElementNS(svgNS, 'circle');
        dot.setAttribute('cx', String(point.x));
        dot.setAttribute('cy', String(point.y));
        dot.setAttribute('r', String(radius));
        dot.setAttribute('class', className);
        svg.appendChild(dot);
        return dot;
    }

    function hideTooltip(widget) {
        widget.tooltip.hidden = true;
    }

    function placeTooltip(widget, x, y) {
        var rect = widget.map.getBoundingClientRect();
        var left = Math.max(8, Math.min(rect.width - 230, x - rect.left + 12));
        var top = Math.max(8, Math.min(rect.height - 100, y - rect.top + 12));
        widget.tooltip.style.left = left + 'px';
        widget.tooltip.style.top = top + 'px';
    }

    function showTooltip(widget, dot, x, y) {
        var country = dot.getAttribute('data-country') || '';
        var count = dot.getAttribute('data-count') || '0';
        var last = dot.getAttribute('data-last') || '';
        var attack = dot.getAttribute('data-attack') || '';
        widget.tooltip.textContent = '';
        widget.tooltip.appendChild(make('strong', '', country));
        widget.tooltip.appendChild(make('span', '', count + ' hits 24j'));
        widget.tooltip.appendChild(make('span', '', attack ? attackLabel(attack) + ' · ' + relativeTime(last) : 'Tiada event terbaru'));
        widget.tooltip.hidden = false;
        placeTooltip(widget, x, y);
    }

    function bindTooltip(widget) {
        function targetFrom(event) {
            return event.target && event.target.closest ? event.target.closest('.hpw-dot-base') : null;
        }
        widget.map.addEventListener('mouseover', function (event) {
            var dot = targetFrom(event);
            if (dot) showTooltip(widget, dot, event.clientX, event.clientY);
        });
        widget.map.addEventListener('mousemove', function (event) {
            var dot = targetFrom(event);
            if (dot) placeTooltip(widget, event.clientX, event.clientY);
        });
        widget.map.addEventListener('mouseout', function (event) {
            var to = event.relatedTarget;
            if (!to || !to.closest || !to.closest('.hpw-dot-base')) hideTooltip(widget);
        });
        widget.map.addEventListener('focusin', function (event) {
            var dot = targetFrom(event);
            if (!dot) return;
            var rect = dot.getBoundingClientRect();
            showTooltip(widget, dot, rect.left + rect.width / 2, rect.top + rect.height / 2);
        });
        widget.map.addEventListener('focusout', function () {
            hideTooltip(widget);
        });
        widget.map.addEventListener('click', function (event) {
            var dot = targetFrom(event);
            if (dot) showTooltip(widget, dot, event.clientX, event.clientY);
        });
    }

    function init(root) {
        root.textContent = '';
        root.className = root.className ? root.className + ' hpw' : 'hpw';

        var shell = make('div', 'hpw-shell');
        var head = make('div', 'hpw-head');
        head.appendChild(make('span', 'hpw-kicker', 'HONEYPOT / LIVE MAP'));
        var status = make('span', 'hpw-status', 'Menunggu data');
        head.appendChild(status);
        head.appendChild(make('span', 'hpw-cache', 'Cache 5 min'));

        var map = make('div', 'hpw-map');
        var svg = document.createElementNS(svgNS, 'svg');
        svg.setAttribute('viewBox', '0 0 1000 500');
        svg.setAttribute('class', 'hpw-svg');
        svg.setAttribute('aria-hidden', 'true');
        map.appendChild(svg);
        var tooltip = make('div', 'hpw-tooltip');
        tooltip.hidden = true;
        map.appendChild(tooltip);

        var mapColumn = make('div', 'hpw-map-column');
        mapColumn.appendChild(map);

        var sources = make('div', 'hpw-sources');
        var sourcesHead = make('div', 'hpw-block-head');
        sourcesHead.appendChild(make('span', '', 'Top 8 sumber'));
        sourcesHead.appendChild(make('span', '', 'Host ID'));
        sources.appendChild(sourcesHead);
        var sourcesScroll = make('div', 'hpw-sources-scroll');
        var sourcesTable = make('div', 'hpw-source-table');
        var sourcesHeadRow = make('div', 'hpw-source-head');
        ['#', 'Sumber (ID daripada IP)', 'Negara', 'Hit', 'Critical', 'Terakhir'].forEach(function (label) {
            sourcesHeadRow.appendChild(make('span', '', label));
        });
        var sourcesBody = make('div', 'hpw-source-body');
        var sourcesEmpty = make('div', 'hpw-empty', 'Belum ada sumber serangan direkod.');
        sourcesTable.appendChild(sourcesHeadRow);
        sourcesTable.appendChild(sourcesBody);
        sourcesScroll.appendChild(sourcesTable);
        sources.appendChild(sourcesScroll);
        sources.appendChild(sourcesEmpty);

        var mapRow = make('div', 'hpw-map-row');
        mapRow.appendChild(mapColumn);
        mapRow.appendChild(sources);

        var stats = make('div', 'hpw-stats');
        var ticker = make('div', 'hpw-ticker');
        var legend = make('div', 'hpw-legend');
        [
            ['Sumber', 'hpw-key-dot'],
            ['Critical', 'hpw-key-dot critical'],
            ['Laluan baru', 'hpw-key-line new'],
            ['Laluan lama', 'hpw-key-line old'],
            ['Server', 'hpw-key-dot server']
        ].forEach(function (entry) {
            var key = make('span', 'hpw-key');
            key.appendChild(make('i', entry[1]));
            key.appendChild(document.createTextNode(entry[0]));
            legend.appendChild(key);
        });
        var empty = make('div', 'hpw-empty', 'Menunggu data serangan.');
        var note = make('div', 'hpw-note', 'Lokasi ialah anggaran negara, bukan lokasi tepat. Tiada IP penuh dipaparkan.');

        shell.appendChild(head);
        shell.appendChild(mapRow);
        shell.appendChild(stats);
        shell.appendChild(ticker);
        shell.appendChild(legend);
        shell.appendChild(empty);
        shell.appendChild(note);
        root.appendChild(shell);

        var widget = {
            root: root,
            map: map,
            svg: svg,
            tooltip: tooltip,
            status: status,
            stats: stats,
            ticker: ticker,
            sourcesBody: sourcesBody,
            sourcesEmpty: sourcesEmpty,
            empty: empty,
            bases: {},
            pulses: [],
            queueIndex: 0,
            nextAt: 0,
            active: 0,
            interval: 320,
            paused: Boolean(document.hidden),
            inView: true
        };

        bindTooltip(widget);
        if ('IntersectionObserver' in window) {
            new IntersectionObserver(function (items) {
                widget.inView = items[0] ? items[0].isIntersecting : true;
            }, { threshold: 0.15 }).observe(map);
        }
        if (!reduced) {
            window.setInterval(function () {
                tick(widget);
            }, 320);
        }
        return widget;
    }

    function launchPulse(widget, item, serverPoint) {
        var base = widget.bases[item.country];
        if (!base) return;

        if (item.country === 'MY') {
            var local = addCircle(widget.svg, serverPoint, 4, 'hpw-dot hpw-dot-active' + (item.critical ? ' critical' : ''));
            window.setTimeout(function () {
                if (local.parentNode) local.parentNode.removeChild(local);
                widget.active = Math.max(0, widget.active - 1);
            }, 2400);
            return;
        }

        var path = document.createElementNS(svgNS, 'path');
        path.setAttribute('d', base.d);
        path.setAttribute('class', 'hpw-arc hpw-arc-pulse' + (item.critical ? ' critical' : ''));
        path.style.strokeWidth = (1.4 + Math.min(2.4, item.score / 8)).toFixed(2);
        path.style.opacity = '0.95';
        widget.svg.appendChild(path);

        var dot = addCircle(widget.svg, base.from, item.critical ? 4.4 : 3.8, 'hpw-dot hpw-dot-active' + (item.critical ? ' critical' : ''));
        var length = 0;
        try {
            length = path.getTotalLength();
        } catch (err) {
            length = 0;
        }
        if (length > 0) {
            path.style.strokeDasharray = String(length);
            path.style.strokeDashoffset = String(length);
            window.requestAnimationFrame(function () {
                path.style.transition = 'stroke-dashoffset 1.1s ease-out, opacity 0.4s ease-out 1.6s';
                path.style.strokeDashoffset = '0';
                path.style.opacity = '0';
            });
        }
        window.setTimeout(function () {
            if (path.parentNode) path.parentNode.removeChild(path);
            if (dot.parentNode) dot.parentNode.removeChild(dot);
            widget.active = Math.max(0, widget.active - 1);
        }, 2400);
    }

    function tick(widget) {
        if (widget.paused || !widget.inView || !widget.pulses.length) return;
        var now = Date.now();
        if (now < widget.nextAt) return;
        if (widget.queueIndex >= widget.pulses.length) {
            if (widget.active === 0) {
                widget.queueIndex = 0;
                widget.nextAt = now + (widget.pulses.length < 4 ? 3500 : 6000);
            }
            return;
        }
        if (widget.active >= 6) return;
        widget.active++;
        launchPulse(widget, widget.pulses[widget.queueIndex++], widget.serverPoint);
        widget.nextAt = now + widget.interval;
    }

    function renderSources(widget, data) {
        widget.sourcesBody.textContent = '';
        widget.sourcesEmpty.textContent = 'Belum ada sumber serangan direkod.';
        var sources = asArray(data.top_sources).slice(0, 8);
        widget.sourcesEmpty.hidden = sources.length > 0;
        if (!sources.length) return;

        sources.forEach(function (source, index) {
            var row = make('div', 'hpw-source-row');
            var tip = 'OWASP ' + String(source.owasp || '-') + ' · ' + attackLabel(source.attack_type) + ' · first ' + relativeTime(source.first_seen);
            row.setAttribute('title', tip);
            row.setAttribute('aria-label', tip);
            row.appendChild(make('span', 'hpw-source-index', ('0' + (index + 1)).slice(-2)));
            var host = make('span', 'hpw-source-host');
            host.appendChild(document.createTextNode(String(source.host_id || '-')));
            var owasp = String(source.owasp || '');
            if (owasp !== '') host.appendChild(make('span', 'hpw-owasp-tag', owasp));
            row.appendChild(host);
            row.appendChild(make('span', '', String(source.country || '-')));
            row.appendChild(make('span', '', Number(source.hits) || 0));
            row.appendChild(make('span', '', Number(source.critical) || 0));
            row.appendChild(make('span', '', relativeTime(source.last_seen)));
            widget.sourcesBody.appendChild(row);
        });
    }

    function renderTicker(widget, data) {
        widget.ticker.textContent = '';
        var recent = asArray(data.recent).slice(0, 5);
        if (!recent.length) {
            widget.ticker.appendChild(make('span', '', 'Menunggu event terbaru.'));
            return;
        }
        recent.forEach(function (event) {
            var country = String(event.country || 'XX').toUpperCase();
            widget.ticker.appendChild(make('span', '', country + ' · ' + (event.attack_type ? attackLabel(event.attack_type) : 'Probe') + ' · ' + relativeTime(event.ts)));
        });
    }

    function render(widget, data) {
        while (widget.svg.firstChild) {
            widget.svg.removeChild(widget.svg.firstChild);
        }
        hideTooltip(widget);
        renderSources(widget, data);
        renderTicker(widget, data);

        var centroids = asObject(data.centroids);
        var countries = asObject(data.countries);
        var mapCountries = asObject(data.map_countries);
        var mapLines = asObject(data.map_lines);
        var recent = asArray(data.recent);
        var server = asObject(data.server);
        var serverLat = Number(server.lat) || 4.2;
        var serverLon = Number(server.lon) || 101.98;
        var serverPoint = project(serverLat, serverLon);
        widget.serverPoint = serverPoint;
        widget.bases = {};
        widget.pulses = [];
        widget.queueIndex = 0;
        widget.nextAt = 0;
        widget.active = 0;

        addCircle(widget.svg, serverPoint, 3.8, 'hpw-dot-server');

        var generated = String(data.generated_label || '');
        widget.status.textContent = generated ? 'Data sehingga ' + generated : 'Menunggu cron pertama';

        var recentByCountry = {};
        recent.forEach(function (event) {
            var country = String(event.country || '').toUpperCase();
            if (!country) return;
            var ts = Date.parse(event.ts || '') || 0;
            var currentTs = Date.parse(recentByCountry[country] ? recentByCountry[country].ts : '') || 0;
            if (!recentByCountry[country] || ts >= currentTs) {
                recentByCountry[country] = event;
            }
        });

        var sourceRows = Object.keys(mapLines).length ? mapLines : mapCountries;
        var mapEntries = Object.keys(sourceRows).map(function (country) {
            var row = sourceRows[country] || {};
            return {
                country: country,
                count: Number(row.count) || 0,
                last_seen: String(row.last_seen || ''),
                attack_type: attackLabel(row.attack_type),
                severity: String(row.severity || ''),
                critical: Number(row.critical) || 0,
                score: Number(row.score) || 0
            };
        }).filter(function (row) {
            return /^[A-Z]{2}$/.test(row.country) && row.count > 0;
        });

        if (!mapEntries.length) {
            mapEntries = Object.keys(countries).map(function (country) {
                var last = recentByCountry[country] || {};
                return {
                    country: country,
                    count: Number(countries[country]) || 0,
                    last_seen: String(last.ts || ''),
                    attack_type: attackLabel(last.attack_type),
                    severity: String(last.severity || ''),
                    critical: 0,
                    score: Number(last.score) || 0
                };
            }).filter(function (row) {
                return /^[A-Z]{2}$/.test(row.country) && row.count > 0;
            });
        }

        mapEntries.sort(function (a, b) {
            return b.count - a.count;
        });
        mapEntries = mapEntries.slice(0, limit);

        function addBase(row, dim) {
            if (widget.bases[row.country]) return widget.bases[row.country];
            var centroid = centroids[row.country];
            if (!centroid) return null;
            var from = project(centroid[0], centroid[1]);
            var lastTs = Date.parse(row.last_seen || '') || 0;
            var ageHours = lastTs ? (Date.now() - lastTs) / 3600000 : 999;
            var ageOpacity = ageHours <= 6 ? 1 : (ageHours <= 12 ? 0.65 : (ageHours <= 24 ? 0.35 : 0));
            var weight = 1 + Math.min(2.8, Math.log2((Number(row.count) || 1) + 1) * 0.65);
            var baseOpacity = 0.12 + Math.min(0.38, Math.log2((Number(row.count) || 1) + 1) * 0.12);
            var opacity = dim ? 0.06 : Math.min(0.82, baseOpacity * (0.55 + ageOpacity * 0.45));
            var path = document.createElementNS(svgNS, 'path');
            path.setAttribute('d', curve(from, serverPoint));
            path.setAttribute('class', 'hpw-arc hpw-arc-base' + (dim ? ' dim' : ''));
            path.style.strokeWidth = weight.toFixed(2);
            path.style.opacity = opacity.toFixed(2);
            widget.svg.appendChild(path);

            var dot = addCircle(widget.svg, from, 2.8 + Math.min(2, Math.log2((Number(row.count) || 1) + 1) * 0.5), 'hpw-dot-base');
            dot.setAttribute('data-country', row.country);
            dot.setAttribute('data-count', String(row.count || 0));
            dot.setAttribute('data-last', row.last_seen || '');
            dot.setAttribute('data-attack', attackLabel(row.attack_type));
            dot.setAttribute('tabindex', '0');
            dot.setAttribute('role', 'img');
            dot.setAttribute('aria-label', row.country + ', ' + (row.count || 0) + ' hits, ' + (row.last_seen ? relativeTime(row.last_seen) : 'tiada event terbaru'));
            widget.bases[row.country] = {
                d: curve(from, serverPoint),
                from: from,
                count: Number(row.count) || 0
            };
            return widget.bases[row.country];
        }

        mapEntries.forEach(function (row) {
            addBase(row, false);
        });

        Object.keys(countries)
            .filter(function (country) {
                return /^[A-Z]{2}$/.test(country) && !widget.bases[country] && Number(countries[country]) > 0;
            })
            .sort(function (a, b) {
                return Number(countries[b]) - Number(countries[a]);
            })
            .slice(0, 10)
            .forEach(function (country) {
                var last = recentByCountry[country] || {};
                addBase({
                    country: country,
                    count: Number(countries[country]) || 1,
                    last_seen: String(last.ts || ''),
                    attack_type: attackLabel(last.attack_type),
                    severity: String(last.severity || ''),
                    score: Number(last.score) || 0
                }, true);
            });

        recent.forEach(function (event) {
            var country = String(event.country || '').toUpperCase();
            if (country && !widget.bases[country]) {
                addBase({
                    country: country,
                    count: Number(countries[country]) || 1,
                    last_seen: String(event.ts || ''),
                    attack_type: attackLabel(event.attack_type),
                    severity: String(event.severity || ''),
                    score: Number(event.score) || 0
                }, false);
            }
        });

        if (Object.keys(mapCountries).length) {
            Object.keys(mapCountries).forEach(function (country) {
                var row = mapCountries[country] || {};
                if (!widget.bases[country]) return;
                widget.pulses.push({
                    country: country,
                    ts: Date.parse(row.last_seen || '') || 0,
                    count: Number(row.count) || 1,
                    score: Number(row.score) || 0,
                    critical: Number(row.critical) > 0 || String(row.severity || '').toLowerCase() === 'critical',
                    attack_type: String(row.attack_type || '')
                });
            });
        } else {
            recent.slice().sort(function (a, b) {
                return (Date.parse(a.ts || '') || 0) - (Date.parse(b.ts || '') || 0);
            }).forEach(function (event) {
                var country = String(event.country || '').toUpperCase();
                if (!widget.bases[country]) return;
                var ts = Date.parse(event.ts || '') || 0;
                var last = widget.pulses.length ? widget.pulses[widget.pulses.length - 1] : null;
                if (last && last.country === country && Math.abs(ts - last.ts) <= 2000) {
                    last.count++;
                    last.score = Math.max(last.score, Number(event.score) || 0);
                    last.critical = last.critical || String(event.severity || '').toLowerCase() === 'critical';
                    last.attack_type = attackLabel(last.attack_type || event.attack_type);
                    last.ts = ts;
                    return;
                }
                widget.pulses.push({
                    country: country,
                    ts: ts,
                    count: 1,
                    score: Number(event.score) || 0,
                    critical: String(event.severity || '').toLowerCase() === 'critical',
                    attack_type: String(event.attack_type || '')
                });
            });
        }

        widget.pulses.sort(function (a, b) {
            return a.ts - b.ts;
        });

        var hits = 0;
        var critical = 0;
        Object.keys(mapCountries).forEach(function (country) {
            var row = mapCountries[country] || {};
            hits += Number(row.count) || 0;
            critical += Number(row.critical) || 0;
        });
        widget.interval = hits >= 20 ? 320 : (hits >= 5 ? 450 : 650);
        widget.stats.textContent = hits + ' hit 6j · ' + Object.keys(mapCountries).length + ' negara · ' + critical + ' critical';
        widget.empty.hidden = Boolean(widget.pulses.length || Object.keys(widget.bases).length);
    }

    function fetchData() {
        fetch(endpoint, { credentials: 'omit', cache: 'no-store' })
            .then(function (response) {
                if (!response.ok) throw new Error('HTTP ' + response.status);
                return response.json();
            })
            .then(function (data) {
                widgets.forEach(function (widget) {
                    render(widget, data || {});
                });
            })
            .catch(function () {
                widgets.forEach(function (widget) {
                    widget.status.textContent = 'Data tidak tersedia';
                    widget.sourcesBody.textContent = '';
                    widget.sourcesEmpty.textContent = 'Data tidak tersedia';
                    widget.sourcesEmpty.hidden = false;
                    widget.ticker.textContent = '';
                    widget.ticker.appendChild(make('span', '', 'Data tidak tersedia'));
                    widget.empty.hidden = false;
                });
            });
    }

    widgets = Array.prototype.map.call(roots, init);
    document.addEventListener('visibilitychange', function () {
        widgets.forEach(function (widget) {
            widget.paused = Boolean(document.hidden);
        });
    });
    fetchData();
    window.setInterval(fetchData, 300000);
})();
