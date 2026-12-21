/* The page around the 3D map: window.CM (model, index, events, layers, icons) plus the header, toolbar, search and
   details panel. No network, no globals other than CM. stack3d.js adds CM.stack3d, which draws the map itself. */
(function () {
  'use strict';

  var LAYERS = {
    accounts: 'the organization, its OUs and accounts', network: 'VPCs, subnets, gateways and workloads', identity: 'users, roles and who can assume them',
    outside: 'the internet, vendors and everything else outside the organization', data: 'buckets, databases, queues, keys',
    findings: 'severity badges', recon: 'DNS records and how well an outside party is known',
    detail: 'everything else that was collected, one token per account and service, and every other recorded relation'
  };
  var PRESETS = {
    overview: ['accounts', 'network', 'identity', 'outside', 'data', 'findings', 'recon'],
    network: ['network', 'outside', 'findings', 'detail'],
    identity: ['identity', 'outside', 'findings', 'detail'],
    accounts: ['accounts', 'findings'],
    outside: ['outside', 'recon', 'network', 'identity', 'data'],
    data: ['data', 'identity', 'outside', 'findings']
  };
  var SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3 };

  var CM = window.CM = {};
  var $ = function (id) { return document.getElementById(id); };

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  CM.esc = esc;
  function plural(n, word) { return n.toLocaleString('en') + ' ' + word + (n === 1 ? '' : 's'); }

  /* ------------------------------------------------------------------ model and index */
  var model = CM.model = JSON.parse($('cmap-view').textContent);
  function push(map, k, v) { var a = map.get(k); if (a) a.push(v); else map.set(k, [v]); }
  function byId(list) { return new Map(list.map(function (x) { return [x.id, x]; })); }

  var ix = CM.index = (function (m) {
    var root = { id: m.org.root.id, name: 'Root', parent: null, policies: m.org.root.policies || [], isRoot: true };
    var ix = {
      node: byId(m.nodes), edge: byId(m.edges), region: byId(m.globe.regions), finding: byId(m.findings), path: byId(m.paths),
      account: byId(m.org.accounts), ou: byId([root].concat(m.org.ous)), globe: byId([m.globe]), onprem: byId(m.onprem ? [m.onprem] : []),
      edgesAt: new Map(), findingsAt: new Map(), pathsAt: new Map(), nodesIn: new Map(), accountsIn: new Map(), ousIn: new Map()
    };
    m.edges.forEach(function (e) { push(ix.edgesAt, e.from, e); push(ix.edgesAt, e.to, e); });
    m.findings.forEach(function (f) { push(ix.findingsAt, f.node, f); });
    m.paths.forEach(function (p) { new Set(p.steps.concat(p.edges)).forEach(function (x) { push(ix.pathsAt, x, p); }); });
    m.nodes.forEach(function (n) { if (n.account) push(ix.nodesIn, n.account, n); });
    m.org.accounts.forEach(function (a) { push(ix.accountsIn, a.ou, a); });
    m.org.ous.forEach(function (o) { push(ix.ousIn, o.parent, o); });
    return ix;
  })(model);

  CM.get = function (kind, id) { return ix[kind] && ix[kind].get(id); };
  // the kind of a bare id, as used by edges, path steps and findings; accounts and OUs are nodes with the same id
  var ENDS = ['node', 'region', 'globe', 'onprem', 'account', 'ou', 'edge'];
  CM.kindOf = function (id) { return ENDS.filter(function (k) { return ix[k].has(id); })[0]; };
  CM.nameOf = function (kind, id) {
    var it = CM.get(kind, id);
    if (!it) return id;
    if (kind === 'edge') return it.label || it.kind.replace(/_/g, ' ') + ' ' + CM.nameOf(CM.kindOf(it.from), it.from) + ' → ' + CM.nameOf(CM.kindOf(it.to), it.to);
    return it.name || it.title || it.label || id;
  };

  CM.icon = function (key, size) {
    if (!$('ic-' + key)) key = 'generic-app';
    return '<svg class="cm-ic" width="' + size + '" height="' + size + '" aria-hidden="true" focusable="false"><use href="#ic-' + esc(key) + '"/></svg>';
  };

  /* ------------------------------------------------------------------ events: select, focus, layers */
  var listeners = {};
  CM.bus = {
    on: function (type, fn) { (listeners[type] = listeners[type] || []).push(fn); },
    emit: function (type, detail) { (listeners[type] || []).forEach(function (fn) { fn(detail); }); }
  };

  /* ------------------------------------------------------------------ layers: an item shows when all of its layers are on */
  CM.layers = new Set();
  CM.setLayers = function (list, preset) {
    CM.layers = new Set(list);
    Array.prototype.forEach.call(document.querySelectorAll('[data-layer]'), function (b) { b.setAttribute('aria-pressed', String(CM.layers.has(b.dataset.layer))); });
    Array.prototype.forEach.call(document.querySelectorAll('[data-preset]'), function (b) {
      var p = PRESETS[b.dataset.preset];
      b.setAttribute('aria-pressed', String(p.length === CM.layers.size && p.every(function (t) { return CM.layers.has(t); })));
    });
    CM.bus.emit('layers', preset);
  };
  function layersOf(kind, id) {
    var it = CM.get(kind, id);
    if (!it) return [];
    if (kind === 'finding') return ['findings'].concat(layersOf(CM.kindOf(it.node), it.node));
    if (kind === 'path') return [].concat.apply([], it.steps.concat(it.edges).map(function (x) { return layersOf(CM.kindOf(x), x); }));
    if (kind === 'edge') return it.layers.concat(layersOf(CM.kindOf(it.from), it.from), layersOf(CM.kindOf(it.to), it.to));
    return (it.layers || ['accounts']).concat(it.plane || []);
  }
  // Bring an item into view, with the layers it needs. Only an explicit request does this: selecting never moves the map.
  function reveal(kind, id) {
    var need = layersOf(kind, id).filter(function (t) { return !CM.layers.has(t); });
    if (need.length) CM.setLayers(Array.from(CM.layers).concat(need));
    CM.bus.emit('select', { kind: kind, id: id });
    CM.bus.emit('focus', { kind: kind, id: id });
  }

  /* ------------------------------------------------------------------ header, coverage note, toolbar */
  function buildHeader() {
    var s = model.scan, gaps = model.coverage.filter(function (c) { return c.status !== 'ok'; }), all = s.regions_read.length + s.regions_unknown.length;
    function item(label, val, title) { return '<span' + (title ? ' title="' + esc(title) + '"' : '') + '>' + label + ' <b>' + esc(val) + '</b></span>'; }
    $('cm-org').textContent = s.org_id;
    $('cm-prov').innerHTML = item('scan', s.scan_id, s.inventory_scan_id) + item('at', s.scanned_at) + item('partition', s.partition) +
      item('accounts', s.accounts_scanned + ' of ' + s.accounts_total) + item('Regions', s.regions_read.length + ' of ' + all, s.regions_read.join(', ')) +
      item('resources', s.rows.toLocaleString('en')) + item('inventory', s.inventory_sha256.slice(0, 12), 'sha256 ' + s.inventory_sha256) +
      item('non-AWS requests', s.recon.non_aws_requests);
    $('cm-cover').innerHTML = gaps.length ? '<b>Not everything was read.</b> <span>' +
      (s.regions_unknown.length ? plural(s.regions_unknown.length, 'Region') + ' of ' + all + ' not read. ' : '') +
      'What is missing here is unknown, not safe.</span> <button type="button" class="cm-btn" id="cm-cov-btn">' + plural(gaps.length, 'coverage note') + '</button>' : '';
    if (gaps.length) $('cm-cov-btn').addEventListener('click', function () { show({ title: 'Scan coverage', html: coverage() }); });
  }
  function buildToolbar() {
    $('cm-presets').innerHTML = '<span class="cm-lbl">Preset</span>' + Object.keys(PRESETS).map(function (p) {
      return '<button type="button" class="cm-pre" data-preset="' + p + '" title="' + PRESETS[p].join(', ') + '">' + p + '</button>';
    }).join('');
    $('cm-layers').innerHTML = '<span class="cm-lbl">Layers</span>' + Object.keys(LAYERS).map(function (t) {
      return '<button type="button" class="cm-chip" data-layer="' + t + '" title="' + esc(LAYERS[t]) + '">' + t + '</button>';
    }).join('');
    document.querySelector('.cm-bar').addEventListener('click', function (ev) {
      var b = ev.target.closest('[data-preset],[data-layer]');
      if (!b) return;
      if (b.dataset.preset) { CM.setLayers(PRESETS[b.dataset.preset], b.dataset.preset); return; }
      var on = new Set(CM.layers);
      if (!on.delete(b.dataset.layer)) on.add(b.dataset.layer);
      CM.setLayers(Array.from(on));
    });
  }

  /* ------------------------------------------------------------------ search: every token, and every name listed under one */
  function buildSearch() {
    var items = [], results = [], cur = -1, q = $('cm-q'), ul = $('cm-results');
    function add(kind, id, label, extra, icon, where) {
      items.push({ kind: kind, id: id, label: label, icon: icon, where: where || kind, hay: (label + ' ' + id + ' ' + extra).toLowerCase() });
    }
    function inside(kind, x, icon) {
      var name = CM.nameOf(kind, x.id);
      (x.members || []).forEach(function (m) { add(kind, x.id, m.name, m.id, icon, 'in ' + name); });
      (x.holds || []).forEach(function (h) { h[2].forEach(function (n) { add(kind, x.id, n, h[0], icon, h[0].split('::').slice(1).join(' ')); }); });
    }
    model.nodes.forEach(function (n) { add('node', n.id, n.name, [n.type, n.cidr, CM.nameOf('account', n.account)].join(' '), n.icon); });
    model.globe.regions.forEach(function (r) { add('region', r.id, r.label, [r.party, r.recon_class].join(' '), r.icon); });
    model.findings.forEach(function (f) { add('finding', f.id, f.title, f.check + ' ' + f.severity); });
    model.paths.forEach(function (p) { add('path', p.id, p.title, p.severity); });
    model.nodes.forEach(function (n) { inside('node', n, n.icon); });
    model.globe.regions.forEach(function (r) { inside('region', r, r.icon); });

    function find(text) {
      var s = text.trim().toLowerCase(), words = s.split(/\s+/), hits = [];
      items.forEach(function (it, i) {
        if (!words.every(function (w) { return it.hay.indexOf(w) >= 0; })) return;
        var l = it.label.toLowerCase();
        hits.push({ it: it, i: i, s: it.id.toLowerCase() === s || l === s ? 0 : l.indexOf(s) === 0 ? 1 : l.indexOf(s) >= 0 ? 2 : 3 });
      });
      return hits.sort(function (a, b) { return a.s - b.s || a.i - b.i; }).map(function (h) { return h.it; });
    }
    function close() { ul.hidden = true; q.setAttribute('aria-expanded', 'false'); q.removeAttribute('aria-activedescendant'); cur = -1; }
    function mark() {
      Array.prototype.forEach.call(ul.querySelectorAll('[data-i]'), function (li, i) { li.setAttribute('aria-selected', String(i === cur)); if (i === cur) li.scrollIntoView({ block: 'nearest' }); });
      if (cur >= 0) q.setAttribute('aria-activedescendant', 'cm-res-' + cur); else q.removeAttribute('aria-activedescendant');
    }
    function render() {
      if (!q.value.trim()) { close(); return; }
      var hits = find(q.value);
      results = hits.slice(0, 50); cur = results.length ? 0 : -1;
      ul.innerHTML = results.map(function (r, i) {
        return '<li role="option" id="cm-res-' + i + '" data-i="' + i + '">' + (r.icon ? CM.icon(r.icon, 16) : '') + '<span class="n">' + esc(r.label) + '</span><span class="k">' + esc(r.where) + '</span></li>';
      }).join('') + (hits.length > results.length ? '<li class="none" role="presentation">' + (hits.length - results.length).toLocaleString('en') + ' more: type on to narrow it down</li>' :
        hits.length ? '' : '<li class="none" role="presentation">No match in what the scan read</li>');
      ul.hidden = false; q.setAttribute('aria-expanded', 'true'); mark();
    }
    function pick(i) { var r = results[i]; if (r) { close(); reveal(r.kind, r.id); } }
    q.addEventListener('input', render);
    q.addEventListener('focus', render);
    q.addEventListener('blur', close);
    q.addEventListener('keydown', function (ev) {
      var d = ev.key === 'ArrowDown' ? 1 : ev.key === 'ArrowUp' ? -1 : 0;
      if (d && results.length) { ev.preventDefault(); if (ul.hidden) render(); else { cur = (cur + d + results.length) % results.length; mark(); } }
      else if (ev.key === 'Enter') { ev.preventDefault(); if (ul.hidden) render(); pick(cur); }
      else if (ev.key === 'Escape') { ev.stopPropagation(); if (ul.hidden) q.value = ''; else { ev.preventDefault(); close(); } }
    });
    ul.addEventListener('mousedown', function (ev) { ev.preventDefault(); });
    ul.addEventListener('click', function (ev) { var li = ev.target.closest('[data-i]'); if (li) pick(+li.dataset.i); });
  }

  /* ------------------------------------------------------------------ details panel */
  var shown = null;       // the {kind, id} in the panel, if any
  function show(o) {
    shown = o.ref || null;
    $('cm-panel-title').textContent = o.title;
    $('cm-panel-body').innerHTML = o.html;
    $('cm-panel-body').scrollTop = 0;
    $('cm-find').hidden = !shown;
    $('cm-panel-close').hidden = !!o.home;
  }
  CM.show = show;

  function link(kind, id, label, icon) {
    if (ix.node.has(id)) kind = 'node';     // accounts and OUs are nodes too, with more to show
    var it = CM.get(kind, id), text = esc(label || CM.nameOf(kind, id));
    if (!it) return '<span class="cm-link">' + text + '</span>';
    icon = icon || it.icon;
    return '<button type="button" class="cm-link" data-kind="' + kind + '" data-id="' + esc(id) + '" title="' + esc(id) + '">' + (icon ? CM.icon(icon, 14) : '') + '<span>' + text + '</span></button>';
  }
  CM.link = link;
  function linkAny(id, label) { return link(CM.kindOf(id), id, label); }
  function links(list) { return '<div class="cm-links">' + list.join('') + '</div>'; }
  function fmt(v) { return Array.isArray(v) ? v.map(fmt).join(', ') : v && typeof v === 'object' ? JSON.stringify(v) : String(v); }
  function kv(pairs) {        // [term, value] or [term, html, true]
    return '<dl class="cm-kv">' + pairs.filter(function (p) { return p[1] != null && p[1] !== ''; }).map(function (p) {
      return '<dt>' + esc(p[0]) + '</dt><dd>' + (p[2] ? p[1] : esc(fmt(p[1]))) + '</dd>';
    }).join('') + '</dl>';
  }
  function attrs(o) { return kv(Object.keys(o || {}).map(function (k) { return [k, o[k]]; })); }
  function sev(s) { return '<span class="cm-sev ' + esc(s) + '">' + esc(s) + '</span>'; }
  function sec(title, list, html) { return list && list.length ? '<h4>' + esc(title) + ' (' + list.length.toLocaleString('en') + ')</h4>' + (html || links(list)) : ''; }
  function bySev(a, b) { return SEV_RANK[a.severity] - SEV_RANK[b.severity]; }
  function rated(kind, list) { return (list || []).slice().sort(bySev).map(function (x) { return link(kind, x.id, x.severity.toUpperCase() + ' · ' + x.title); }); }
  function findings(list) { return sec('Findings', rated('finding', list)); }
  function paths(list) { return sec('Attack paths', rated('path', list)); }
  function around(id) {      // what every item has: findings, connections, paths
    return findings(ix.findingsAt.get(id)) + sec('Connections', (ix.edgesAt.get(id) || []).map(function (e) {
      var other = e.from === id ? e.to : e.from, arrow = e.directed === false ? '↔' : e.from === id ? '→' : '←';
      return link('edge', e.id, e.kind.replace(/_/g, ' ') + ' ' + arrow + ' ' + CM.nameOf(CM.kindOf(other), other));
    })) + paths(ix.pathsAt.get(id));
  }
  function list(texts) { return '<p class="cm-names">' + texts.map(esc).join('<br>') + '</p>'; }
  function names(title, texts) { return sec(title, texts, list(texts || [])); }
  function more(summary, html) { return '<details><summary>' + esc(summary) + '</summary>' + html + '</details>'; }
  function inside(x) {       // the rest of the scan that this token stands for
    return sec('Stands for', x.members, (x.members || []).map(function (m) { return more(m.name, kv([['id', m.id], ['type', m.type]]) + attrs(m.attrs)); }).join('')) +
      (x.holds ? '<h4>Also here</h4>' + x.holds.map(function (h) {
        return more(h[1].toLocaleString('en') + ' × ' + h[0], list(h[2].concat(h[1] > h[2].length ? '… and ' + (h[1] - h[2].length).toLocaleString('en') + ' more in the inventory' : [])));
      }).join('') : '') +
      (x.shared ? '<h4>The same in several accounts</h4><p>Defaults and AWS-owned items that every account returns, counted only.</p>' + kv(x.shared) : '');
  }

  var R = {
    node: function (n) {
      return '<p>' + CM.icon(n.icon, 28) + ' <b>' + esc(n.type) + '</b></p>' + (n.detail || []).map(function (d) { return '<p>' + esc(d) + '</p>'; }).join('') +
        kv([['id', !n.members && n.id], ['account', n.account && link('account', n.account), true], ['region', n.region], ['vpc', n.vpc && link('node', n.vpc), true],
          ['subnet', n.subnet && link('node', n.subnet), true], ['cidr', n.cidr], ['resources', n.rows]]) + attrs(n.attrs) +
        (ix.account.has(n.id) ? R.account(ix.account.get(n.id)) : ix.ou.has(n.id) ? R.ou(ix.ou.get(n.id)) : '') + around(n.id) + inside(n);
    },
    edge: function (e) {
      var g = e.gate;
      return kv([['kind', e.kind.replace(/_/g, ' ')], ['from', linkAny(e.from), true], ['to', linkAny(e.to), true],
        ['control', g && ({ pass: 'present', fail: 'missing' }[g.state] || 'not visible to the scanner') + (g.text ? ': ' + g.text : '')],
        ['tunnel', e.tunnel], ['state', e.unused && 'not used']]) + (e.labels ? '' : '<p>' + esc(e.label) + '</p>') +
        names('One line for', e.labels) +
        sec('Routes', e.routes, '<table class="cm-tbl"><thead><tr><th>destination</th><th>target</th></tr></thead><tbody>' + (e.routes || []).map(function (r) { return '<tr><td>' + esc(r.dest) + '</td><td>' + esc(r.target) + '</td></tr>'; }).join('') + '</tbody></table>') +
        paths(ix.pathsAt.get(e.id));
    },
    region: function (r) {
      return '<p>' + CM.icon(r.icon, 28) + ' <b>' + esc(r.party) + '</b></p>' + kv([['known as', r.recon_class.toLowerCase()], ['footprint', r.footprint], ['why this size', r.footprint_why], ['resources', r.rows]]) +
        attrs(r.attrs) + around(r.id) + inside(r);
    },
    onprem: function (o) {
      return kv([['networks', o.cidrs], ['status', 'not scanned: only what AWS knows about it']]) +
        sec('VPN', (o.vpn || []).map(function (v) { return linkAny(v.to_node, plural(v.tunnels || 1, 'tunnel') + ' → ' + CM.nameOf('node', v.to_node)); })) + around(o.id) + inside(o);
    },
    globe: function (g) {
      return kv([['size of a region', g.size_rule]]) + around(g.id) + sec('Outside parties', g.regions.slice().sort(function (a, b) { return b.footprint - a.footprint; }).map(function (r) { return link('region', r.id); }));
    },
    path: function (p) {
      return '<p>' + sev(p.severity) + '</p>' + (p.story ? '<p class="cm-story">' + esc(p.story) + '</p>' : '') + names('Paths drawn the same way', p.also) +
        sec('Steps', p.steps, '<ol class="cm-steps">' + p.steps.map(function (s) { return '<li>' + linkAny(s) + '</li>'; }).join('') + '</ol>') + sec('Lines', p.edges.map(function (e) { return link('edge', e); }));
    },
    finding: function (f) {
      return '<p>' + sev(f.severity) + ' <code>' + esc(f.check) + '</code></p><p>' + esc(f.detail) + '</p>' + links([linkAny(f.node)]) + paths(ix.pathsAt.get(f.node));
    },
    account: function (a) {
      return kv([['OU', link('ou', a.ou), true], ['role', a.is_management && 'management account'], ['delegated admin', (a.delegated_admin || []).join(', ')]]) + attrs(a.tags) + policies(a.policies) +
        sec('On the map', (ix.nodesIn.get(a.id) || []).filter(function (n) { return n.id !== a.id; }).map(function (n) { return link('node', n.id); }));
    },
    ou: function (o) {
      return kv([['parent', o.parent && link('ou', o.parent), true],
        ['missing guardrails', o.missing === null ? 'not known: the policies were not read' : (o.missing || []).join(', ')]]) + policies(o.policies) +
        sec('OUs', (ix.ousIn.get(o.id) || []).map(function (k) { return link('ou', k.id, null, 'ou'); })) +
        sec('Accounts', (ix.accountsIn.get(o.id) || []).map(function (a) { return link('account', a.id, null, a.is_management ? 'management-account' : 'account'); }));
    }
  };
  function policies(pol) {
    return sec('Policies', pol, '<table class="cm-tbl"><thead><tr><th>name</th><th>kind</th><th>effect</th></tr></thead><tbody>' + (pol || []).map(function (p) {
      return '<tr><td>' + esc(p.name) + (p.summary ? '<br><span class="cm-empty">' + esc(p.summary) + '</span>' : '') + '</td><td>' + esc(p.kind) + '</td><td>' + esc(p.effect) + '</td></tr>';
    }).join('') + '</tbody></table>');
  }
  function coverage() {
    return '<p>What the scan could not read is unknown, not safe.</p><table class="cm-tbl"><thead><tr><th>scope</th><th>status</th><th>what is known</th></tr></thead><tbody>' + model.coverage.map(function (c) {
      return '<tr><td>' + esc(c.scope) + '</td><td>' + esc(c.status.replace(/_/g, ' ')) + '</td><td>' + esc(c.detail) + (c.names.some(function (x) { return c.detail.indexOf(x) < 0; }) ? more('all ' + c.names.length, list(c.names)) : '') + '</td></tr>';
    }).join('') + '</tbody></table>';
  }
  function onSelect(d) {
    var it = d && CM.get(d.kind, d.id);
    if (it) show({ title: CM.nameOf(d.kind, d.id), html: R[d.kind](it), ref: d });
    else show({ title: 'Overview', home: true, html: '<p>Select anything on the map, or search, to see its details here.</p>' + more('Legend: lines, badges and symbols', CM.legend()) +
      paths(model.paths) + findings(model.findings) });
  }

  /* ------------------------------------------------------------------ start */
  CM.boot = function () {
    buildHeader(); buildToolbar(); buildSearch();
    CM.bus.on('select', onSelect);
    document.querySelector('.cm-panel').addEventListener('click', function (ev) {
      var b = ev.target.closest('[data-kind]');
      if (b) CM.bus.emit('select', { kind: b.dataset.kind, id: b.dataset.id });
    });
    $('cm-find').addEventListener('click', function () { reveal(shown.kind, shown.id); });
    $('cm-panel-close').addEventListener('click', function () { CM.bus.emit('select', null); });
    document.addEventListener('keydown', function (ev) { if (ev.key === 'Escape' && !ev.defaultPrevented) CM.bus.emit('select', null); });
    onSelect(null);
    CM.setLayers(PRESETS.overview);
    try { CM.stack3d($('cm-map')); } catch (e) {
      $('cm-map').innerHTML = '<p class="cm-err" role="alert">The map could not be drawn in this browser: ' + esc(e.message) + '</p>';
      throw e;
    }
    document.documentElement.setAttribute('data-cm-ready', '1');
  };
})();
