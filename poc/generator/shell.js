/* cloudmap map shell: window.CM (model, index, bus, views, layers, panel, icon) plus the page chrome.
   Runtime contract: POC/CONTRACT.md section 3. No network, no storage, no globals other than CM. */
(function () {
  'use strict';

  var LAYER_TOKENS = ['accounts', 'network', 'identity', 'outside', 'data', 'findings', 'recon', 'resolver', 'detail'];
  // Preset table from design/LAYERS_BRIEF.md ("all" is called overview here).
  var PRESETS = {
    overview: ['accounts', 'network', 'identity', 'outside', 'data', 'findings', 'recon'],
    network: ['network', 'outside', 'findings', 'detail'],
    identity: ['identity', 'outside', 'findings', 'detail'],
    accounts: ['accounts', 'findings'],
    outside: ['outside', 'recon', 'network', 'identity', 'data'],
    data: ['data', 'identity', 'outside', 'findings'],
    resolver: ['accounts', 'network', 'identity', 'outside', 'data', 'resolver']
  };
  var PRESET_ORDER = ['overview', 'network', 'identity', 'accounts', 'outside', 'data', 'resolver'];
  var KINDS = ['node', 'edge', 'region', 'path', 'finding', 'cell', 'account', 'ou'];
  var SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3 };

  var CM = window.CM = {};
  var $ = function (id) { return document.getElementById(id); };

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  CM.esc = esc;

  /* ------------------------------------------------------------------ model and index */
  var model;
  try {
    model = JSON.parse($('cmap-view').textContent);
  } catch (e) {
    model = null;
    document.body.insertAdjacentHTML('afterbegin', '<p class="cm-view-err">The embedded view model could not be parsed: ' + esc(e.message) + '</p>');
  }
  CM.model = model;
  CM.PRESETS = PRESETS;
  CM.LAYER_TOKENS = LAYER_TOKENS;

  function push(map, k, v) { var a = map.get(k); if (!a) { a = []; map.set(k, a); } a.push(v); }

  function buildIndex(m) {
    var ix = {
      nodesById: new Map(), edgesById: new Map(), edgesByNode: new Map(), regionsById: new Map(),
      findingsByNode: new Map(), pathsByNode: new Map(), accountsById: new Map(), ousById: new Map(),
      // extras
      findingsById: new Map(), pathsById: new Map(), pathsByEdge: new Map(), decisionsById: new Map(),
      nodesByAccount: new Map(), accountsByOu: new Map(), ousByParent: new Map(),
      rowsById: new Map(), colsById: new Map(), cellsById: new Map(), cellsByRef: new Map(), planesById: new Map()
    };
    if (!m) return ix;
    (m.planes || []).forEach(function (p) { ix.planesById.set(p.id, p); });
    (m.nodes || []).forEach(function (n) { ix.nodesById.set(n.id, n); if (n.account) push(ix.nodesByAccount, n.account, n); });
    (m.edges || []).forEach(function (e) {
      ix.edgesById.set(e.id, e);
      push(ix.edgesByNode, e.from, e);
      if (e.to !== e.from) push(ix.edgesByNode, e.to, e);
    });
    ((m.globe && m.globe.regions) || []).forEach(function (r) { ix.regionsById.set(r.id, r); });
    var org = m.org || { root: { id: 'root', policies: [] }, ous: [], accounts: [] };
    // The root is reachable as kind 'ou' with its own id (parent null).
    ix.ousById.set(org.root.id, { id: org.root.id, name: 'Root', parent: null, policies: org.root.policies || [], missing: [], isRoot: true });
    (org.ous || []).forEach(function (o) { ix.ousById.set(o.id, o); push(ix.ousByParent, o.parent, o); });
    (org.accounts || []).forEach(function (a) { ix.accountsById.set(a.id, a); push(ix.accountsByOu, a.ou, a); });
    (m.findings || []).forEach(function (f) { ix.findingsById.set(f.id, f); push(ix.findingsByNode, f.node, f); });
    (m.paths || []).forEach(function (p) {
      ix.pathsById.set(p.id, p);
      var seen = {};
      (p.steps || []).forEach(function (s) { if (!seen[s]) { seen[s] = 1; push(ix.pathsByNode, s, p); } });
      (p.edges || []).forEach(function (e) { push(ix.pathsByEdge, e, p); });
    });
    (m.decisions || []).forEach(function (d) { ix.decisionsById.set(d.id, d); });
    var mx = m.matrix || { rows: [], cols: [], cells: [] };
    mx.rows.forEach(function (r) { ix.rowsById.set(r.id, r); push(ix.cellsByRef, r.ref, { axis: 'row', item: r }); });
    mx.cols.forEach(function (c) { ix.colsById.set(c.id, c); push(ix.cellsByRef, c.ref, { axis: 'col', item: c }); });
    mx.cells.forEach(function (c) { ix.cellsById.set(cellId(c.row, c.col), c); });
    // Every id an edge, path step, finding or decision set may name -> {kind, id, item}.
    // Precedence: node > region > globe > onprem > account > ou (accounts and OUs also exist as same-id nodes).
    ix.entitiesById = new Map();
    function ent(kind, id, item) { if (id != null && !ix.entitiesById.has(id)) ix.entitiesById.set(id, { kind: kind, id: id, item: item }); }
    ix.nodesById.forEach(function (n) { ent('node', n.id, n); });
    ix.regionsById.forEach(function (r) { ent('region', r.id, r); });
    if (m.globe && m.globe.id) ent('globe', m.globe.id, m.globe);
    if (m.onprem && m.onprem.id) ent('onprem', m.onprem.id, m.onprem);
    ix.accountsById.forEach(function (a) { ent('account', a.id, a); });
    ix.ousById.forEach(function (o) { ent('ou', o.id, o); });
    return ix;
  }
  function cellId(row, col) { return row + '|' + col; }
  CM.cellId = cellId;
  CM.index = buildIndex(model);

  // Resolve a bare id (as used in edges, steps, findings) to {kind, id, item}.
  CM.resolve = function (id) {
    var e = CM.index.entitiesById.get(id);
    if (e) return e;
    if (CM.index.edgesById.has(id)) return { kind: 'edge', id: id, item: CM.index.edgesById.get(id) };
    return null;
  };
  // Look up an item by kind and id.
  CM.get = function (kind, id) {
    var ix = CM.index;
    switch (kind) {
      case 'node': return ix.nodesById.get(id);
      case 'edge': return ix.edgesById.get(id);
      case 'region': return ix.regionsById.get(id);
      case 'path': return ix.pathsById.get(id);
      case 'finding': return ix.findingsById.get(id);
      case 'cell': return ix.cellsById.get(id);
      case 'account': return ix.accountsById.get(id);
      case 'ou': return ix.ousById.get(id);
      case 'onprem': return model && model.onprem && model.onprem.id === id ? model.onprem : undefined;
      case 'decision': return ix.decisionsById.get(id);
      case 'globe': return model && model.globe && model.globe.id === id ? model.globe : undefined;
    }
    return undefined;
  };
  function nameOf(kind, id) {
    var it = CM.get(kind, id);
    if (!it) return id;
    switch (kind) {
      case 'node': case 'account': case 'ou': case 'onprem': return it.name || id;
      case 'globe': return it.label || 'Internet';
      case 'region': return it.label || it.party || id;
      case 'path': case 'finding': return it.title || id;
      case 'edge': return it.label || (it.kind + ' ' + nameOf((CM.resolve(it.from) || {}).kind, it.from) + ' → ' + nameOf((CM.resolve(it.to) || {}).kind, it.to));
      case 'cell':
        var r = CM.index.rowsById.get(it.row), c = CM.index.colsById.get(it.col);
        return (r ? r.label : it.row) + ' → ' + (c ? c.label : it.col);
      case 'decision': return it.question || id;
    }
    return id;
  }
  CM.nameOf = nameOf;

  /* ------------------------------------------------------------------ icons */
  CM.icon = function (key, size) {
    size = size || 16;
    var ok = key && document.getElementById('ic-' + key);
    if (!ok) {
      return '<svg class="cm-ic" width="' + size + '" height="' + size + '" viewBox="0 0 16 16" aria-hidden="true" focusable="false">' +
        '<rect x="1.5" y="1.5" width="13" height="13" rx="2" fill="none" stroke="currentColor" stroke-dasharray="2 2"/></svg>';
    }
    return '<svg class="cm-ic" width="' + size + '" height="' + size + '" aria-hidden="true" focusable="false"><use href="#ic-' + esc(key) + '"/></svg>';
  };

  /* ------------------------------------------------------------------ bus */
  var listeners = {};
  var dispatching = [];
  CM.state = { select: null, focus: null, layers: null, preset: null, decision: null, view: null };
  CM.bus = {
    on: function (type, fn) { (listeners[type] = listeners[type] || []).push(fn); return function () { CM.bus.off(type, fn); }; },
    off: function (type, fn) { var a = listeners[type]; if (a) { var i = a.indexOf(fn); if (i >= 0) a.splice(i, 1); } },
    emit: function (type, detail) {
      detail = detail || {};
      // Re-entrancy guard: a handler that re-emits the same event with the same detail is ignored.
      var key = type + '\u0000' + JSON.stringify(detail);
      if (dispatching.indexOf(key) >= 0) return;
      if (type in CM.state) CM.state[type] = detail;
      dispatching.push(key);
      try {
        (listeners[type] || []).slice().forEach(function (fn) {
          try { fn(detail, type); } catch (e) { reportHandlerError(fn, type, e); }
        });
        (listeners['*'] || []).slice().forEach(function (fn) {
          try { fn(detail, type); } catch (e) { reportHandlerError(fn, type, e); }
        });
      } finally { dispatching.pop(); }
    }
  };
  function reportHandlerError(fn, type, e) {
    var owner = fn && fn.__cmView;
    if (owner) viewError(owner, 'while handling "' + type + '"', e);
    else console.warn('cloudmap: a "' + type + '" handler failed:', e);
  }
  // Each view gets its own bus wrapper so a failing handler is reported in that view's tab.
  function viewBus(name) {
    return {
      on: function (type, fn) { var w = function (d, t) { return fn(d, t); }; w.__cmView = name; return CM.bus.on(type, w); },
      off: CM.bus.off,
      emit: CM.bus.emit
    };
  }

  /* ------------------------------------------------------------------ layers */
  CM.layers = { on: new Set(PRESETS.overview) };
  CM.setLayers = function (arr) {
    var clean = LAYER_TOKENS.filter(function (t) { return arr.indexOf(t) >= 0; });
    CM.bus.emit('layers', { on: clean });
  };
  // The intersection rule: an item is visible only when every token it carries is on.
  CM.visible = function (tokens) {
    if (!tokens || !tokens.length) return true;
    for (var i = 0; i < tokens.length; i++) if (!CM.layers.on.has(tokens[i])) return false;
    return true;
  };
  CM.bus.on('layers', function (d) { CM.layers.on = new Set(d.on || []); syncLayerChips(); });
  CM.bus.on('preset', function (d) {
    var p = PRESETS[d.name];
    if (!p) return;
    CM.setLayers(p);
    if (d.name === 'resolver' && !(CM.state.decision && CM.state.decision.id)) {
      var dd = defaultDecision();
      if (dd) CM.bus.emit('decision', { id: dd });
    }
  });
  function defaultDecision() {
    var ds = (model && model.decisions) || [];
    if (!ds.length) return null;
    var hint = model.layout_hints && model.layout_hints.default_decision;
    if (hint && CM.index.decisionsById.has(hint)) return hint;
    return (ds[2] || ds[0]).id;
  }

  /* ------------------------------------------------------------------ views */
  var registry = {};
  var order = [];
  var loadErrors = {};
  var currentLoading = null;
  CM.views = {
    register: function (name, def) {
      if (!def || typeof def.mount !== 'function') throw new Error('CM.views.register("' + name + '"): mount(el, model, bus) is required');
      registry[name] = def;
    },
    get: function (name) { return registry[name]; },
    list: function () { return order.slice(); },
    active: function () { return activeView; },
    el: function (name) { return $('cm-view-' + name); }
  };
  CM._loading = function (name) { currentLoading = name; };
  CM._loadError = function (name, e) { loadErrors[name] = e; console.warn('cloudmap: view "' + name + '" failed to load:', e); };

  var activeView = null;
  var booted = false;
  var mounted = {};
  var errored = {};

  function viewError(name, when, e) {
    errored[name] = true;
    console.warn('cloudmap: view "' + name + '" failed ' + when + ':', e);
    var el = $('cm-view-' + name);
    var tab = $('cm-tab-' + name);
    if (tab) tab.classList.add('err');
    if (!el) return;
    var box = el.querySelector(':scope > .cm-view-err');
    var msg = (e && (e.stack || e.message)) || String(e);
    var html = '<h3>This view failed ' + esc(when) + '</h3><p>The other views still work. Error:</p><pre>' + esc(msg) + '</pre>';
    if (!box) {
      box = document.createElement('div');
      box.className = 'cm-view-err';
      box.setAttribute('role', 'alert');
      el.insertBefore(box, el.firstChild);
    }
    box.innerHTML = html;
  }
  CM._viewError = viewError;

  function titleOf(name) {
    var d = registry[name];
    return (d && d.title) || { stack3d: '3D stack', explorer: 'Explorer', matrix: 'Matrix' }[name] || name;
  }

  function buildTabs(names) {
    var tabs = $('cm-tabs'), host = $('cm-views');
    names.forEach(function (name) {
      var b = document.createElement('button');
      b.type = 'button'; b.className = 'cm-tab'; b.id = 'cm-tab-' + name;
      b.setAttribute('role', 'tab'); b.setAttribute('aria-controls', 'cm-view-' + name);
      b.setAttribute('aria-selected', 'false'); b.tabIndex = -1; b.dataset.view = name;
      b.textContent = titleOf(name);
      tabs.appendChild(b);
      var s = document.createElement('section');
      s.className = 'cm-view'; s.id = 'cm-view-' + name; s.dataset.view = name;
      s.setAttribute('role', 'tabpanel'); s.setAttribute('aria-labelledby', b.id); s.hidden = true;
      host.appendChild(s);
    });
    tabs.addEventListener('click', function (ev) {
      var b = ev.target.closest('.cm-tab');
      if (b) showView(b.dataset.view, true);
    });
    tabs.addEventListener('keydown', function (ev) {
      var i = order.indexOf(activeView), n = order.length, j = -1;
      if (ev.key === 'ArrowRight' || ev.key === 'ArrowDown') j = (i + 1) % n;
      else if (ev.key === 'ArrowLeft' || ev.key === 'ArrowUp') j = (i - 1 + n) % n;
      else if (ev.key === 'Home') j = 0;
      else if (ev.key === 'End') j = n - 1;
      if (j < 0) return;
      ev.preventDefault();
      showView(order[j], true);
      $('cm-tab-' + order[j]).focus();
    });
  }

  function showView(name, user) {
    if (order.indexOf(name) < 0 || name === activeView) return;
    activeView = name;
    order.forEach(function (n) {
      var on = n === name;
      var b = $('cm-tab-' + n), s = $('cm-view-' + n);
      b.setAttribute('aria-selected', on ? 'true' : 'false');
      b.tabIndex = on ? 0 : -1;
      s.hidden = !on;
    });
    syncStackBtn();
    resizeView(name);
    // Keep the URL hash in step with the tab, without adding history entries.
    if (booted && location.hash !== '#' + name) {
      try { history.replaceState(null, '', '#' + name); } catch (e) { /* some file:// contexts refuse; harmless */ }
    }
    CM.bus.emit('view', { name: name, user: !!user });
  }
  CM.showView = function (name) { showView(name, false); };

  function resizeView(name) {
    var d = registry[name];
    if (d && mounted[name] && typeof d.resize === 'function') {
      try { d.resize($('cm-view-' + name)); } catch (e) { viewError(name, 'to resize', e); }
    }
  }

  function mountAll() {
    order.forEach(function (name) {
      var el = $('cm-view-' + name);
      if (loadErrors[name]) { viewError(name, 'to load', loadErrors[name]); return; }
      var d = registry[name];
      if (!d) { viewError(name, 'to load', new Error('view.js did not call CM.views.register("' + name + '", …)')); return; }
      try {
        d.mount(el, model, viewBus(name));
        mounted[name] = true;
      } catch (e) { viewError(name, 'to mount', e); }
    });
  }

  /* ------------------------------------------------------------------ header and banners */
  function shortSha(s) { return s ? String(s).slice(0, 12) : ''; }
  function buildHeader() {
    var s = model.scan || {};
    $('cm-org').textContent = s.org_id || '';
    var prov = [];
    function item(label, val, title) { prov.push('<span' + (title ? ' title="' + esc(title) + '"' : '') + '>' + esc(label) + ' <b>' + esc(val) + '</b></span>'); }
    item('scan', s.scan_id || '?');
    item('at', s.scanned_at || '?');
    if (s.partition) item('partition', s.partition);
    item('accounts', (s.accounts_scanned != null ? s.accounts_scanned : '?') + '/' + (s.accounts_total != null ? s.accounts_total : '?'));
    var rr = (s.regions_read || []).length, ru = (s.regions_unknown || []).length;
    item('regions', rr + (ru ? ' (+' + ru + ' unknown)' : ''), (s.regions_read || []).join(', ') + (ru ? '; unknown: ' + s.regions_unknown.join(', ') : ''));
    if (s.inventory_sha256) item('inventory', shortSha(s.inventory_sha256), 'sha256 ' + s.inventory_sha256);
    $('cm-prov').innerHTML = prov.join('');

    var st = [];
    var rc = s.recon || {};
    var n = rc.non_aws_requests;
    var ds = (rc.datasets || []).map(function (d) { return d.name + (d.date ? ' (' + d.date + ')' : ''); }).join(', ');
    st.push('<span class="cm-stamp' + (n === 0 ? '' : ' warn') + '" title="recon tier ' + esc(rc.tier || '?') + (ds ? '; offline datasets: ' + esc(ds) : '') + '">' +
      esc(n == null ? '?' : n) + ' non-AWS requests</span>');
    var cov = model.coverage || [];
    var bad = cov.filter(function (c) { return c.status !== 'ok'; });
    st.push('<button type="button" class="cm-stamp' + (bad.length ? ' warn' : '') + '" id="cm-cov-btn" title="Show scan coverage">coverage ' +
      (bad.length ? bad.length + ' gap' + (bad.length > 1 ? 's' : '') : 'ok') + '</button>');
    $('cm-stamps').innerHTML = st.join('');
    $('cm-cov-btn').addEventListener('click', function () { CM.panel.show(renderCoverage()); });

    var bn = [];
    var fr = s.fallback_roles || [];
    if (fr.length) {
      bn.push('<div class="cm-banner warn" role="status"><span><b>Fallback role used in ' + fr.length + ' account' + (fr.length > 1 ? 's' : '') + ':</b> ' +
        fr.map(function (f) {
          var a = CM.index.accountsById.get(f.account_id);
          return esc((a ? a.name : f.account_id) + ' → ' + (f.role || '?') + (f.session_policy ? ' (session policy ' + f.session_policy + ')' : ''));
        }).join('; ') + '. Some reads may be incomplete there.</span></div>');
    }
    var eo = s.edge_ops || [];
    if (eo.length) {
      bn.push('<div class="cm-banner" role="status"><span><b>Edge operations (' + eo.length + '):</b> ' + eo.map(esc).join(', ') + '</span></div>');
    }
    $('cm-banners').innerHTML = bn.join('');
  }

  /* ------------------------------------------------------------------ toolbar */
  function sameSet(a, b) {
    if (a.size !== b.length) return false;
    for (var i = 0; i < b.length; i++) if (!a.has(b[i])) return false;
    return true;
  }
  function buildToolbar() {
    var pre = $('cm-presets');
    pre.innerHTML = '<span class="cm-lbl">Preset</span>' + PRESET_ORDER.map(function (p) {
      return '<button type="button" class="cm-pre" data-preset="' + p + '" aria-pressed="false" title="' + esc(PRESETS[p].join(', ')) + '">' + p + '</button>';
    }).join('');
    pre.addEventListener('click', function (ev) {
      var b = ev.target.closest('[data-preset]');
      if (b) CM.bus.emit('preset', { name: b.dataset.preset });
    });
    var lay = $('cm-layers');
    lay.innerHTML = '<span class="cm-lbl">Layers</span>' + LAYER_TOKENS.map(function (t) {
      return '<button type="button" class="cm-chip" data-layer="' + t + '" aria-pressed="false">' + t + '</button>';
    }).join('');
    lay.addEventListener('click', function (ev) {
      var b = ev.target.closest('[data-layer]');
      if (!b) return;
      var on = new Set(CM.layers.on);
      if (on.has(b.dataset.layer)) on.delete(b.dataset.layer); else on.add(b.dataset.layer);
      CM.setLayers(Array.from(on));
    });
    var sel = $('cm-decision');
    var ds = model.decisions || [];
    sel.innerHTML = '<option value="">none</option>' + ds.map(function (d) {
      var q = d.question || d.id;
      return '<option value="' + esc(d.id) + '">' + esc(d.id + ' · ' + (q.length > 60 ? q.slice(0, 58) + '…' : q)) + '</option>';
    }).join('');
    if (!ds.length) sel.disabled = true;
    sel.addEventListener('change', function () { CM.bus.emit('decision', { id: sel.value || null }); });
    CM.bus.on('decision', function (d) {
      sel.value = d.id || '';
      if (d.id) {
        if (!CM.layers.on.has('resolver')) CM.setLayers(Array.from(CM.layers.on).concat(['resolver']));
        var dec = CM.index.decisionsById.get(d.id);
        if (dec) CM.panel.show(renderDecision(dec));
      }
    });
    buildSearch();
  }
  function syncLayerChips() {
    var lay = $('cm-layers'), pre = $('cm-presets');
    if (!lay) return;
    Array.prototype.forEach.call(lay.querySelectorAll('[data-layer]'), function (b) {
      b.setAttribute('aria-pressed', CM.layers.on.has(b.dataset.layer) ? 'true' : 'false');
    });
    var match = null;
    PRESET_ORDER.forEach(function (p) { if (!match && sameSet(CM.layers.on, PRESETS[p])) match = p; });
    Array.prototype.forEach.call(pre.querySelectorAll('[data-preset]'), function (b) {
      b.setAttribute('aria-pressed', b.dataset.preset === match ? 'true' : 'false');
    });
    CM.state.preset = match ? { name: match } : null;
  }

  /* ------------------------------------------------------------------ search */
  var searchItems = [];
  function buildSearchIndex() {
    var ix = CM.index, out = [];
    function add(kind, id, label, extra, icon) {
      out.push({ kind: kind, id: id, label: label || id, icon: icon, hay: (label + ' ' + id + ' ' + (extra || '')).toLowerCase() });
    }
    ix.nodesById.forEach(function (n) { add('node', n.id, n.name, [n.type, n.cidr, n.account && (ix.accountsById.get(n.account) || {}).name].join(' '), n.icon); });
    ix.regionsById.forEach(function (r) { add('region', r.id, r.label, [r.party, r.recon_class, r.kind].join(' '), r.icon || 'globe'); });
    ix.findingsById.forEach(function (f) { add('finding', f.id, f.title, f.check + ' ' + f.severity); });
    ix.pathsById.forEach(function (p) { add('path', p.id, p.title, p.severity); });
    ix.accountsById.forEach(function (a) { if (ix.nodesById.has(a.id)) return; add('account', a.id, a.name, '', a.is_management ? 'management-account' : 'account'); });
    ix.ousById.forEach(function (o) { if (ix.nodesById.has(o.id)) return; add('ou', o.id, o.name, '', o.isRoot ? 'organization' : 'ou'); });
    searchItems = out;
  }
  function search(q) {
    q = q.trim().toLowerCase();
    if (!q) return [];
    var words = q.split(/\s+/);
    var hits = [];
    searchItems.forEach(function (it, i) {
      for (var k = 0; k < words.length; k++) if (it.hay.indexOf(words[k]) < 0) return;
      var score = it.id.toLowerCase() === q ? 0 : it.label.toLowerCase() === q ? 1 : it.label.toLowerCase().indexOf(q) === 0 ? 2 : it.hay.indexOf(q) >= 0 ? 3 : 4;
      hits.push({ it: it, s: score, i: i });
    });
    hits.sort(function (a, b) { return a.s - b.s || a.i - b.i; });
    return hits.slice(0, 14).map(function (h) { return h.it; });
  }
  CM.search = search;
  function buildSearch() {
    buildSearchIndex();
    var q = $('cm-q'), ul = $('cm-results');
    var results = [], cur = -1;
    function close() { ul.hidden = true; q.setAttribute('aria-expanded', 'false'); q.removeAttribute('aria-activedescendant'); cur = -1; }
    function render() {
      results = search(q.value);
      cur = results.length ? 0 : -1;
      if (!q.value.trim()) { close(); return; }
      ul.innerHTML = results.length ? results.map(function (r, i) {
        return '<li role="option" id="cm-res-' + i + '" data-i="' + i + '" aria-selected="' + (i === cur) + '">' +
          (r.icon ? CM.icon(r.icon, 16) : '') + '<span class="n">' + esc(r.label) + '</span><span class="k">' + esc(r.kind) + '</span></li>';
      }).join('') : '<li class="none" role="option" aria-disabled="true">No match</li>';
      ul.hidden = false; q.setAttribute('aria-expanded', 'true');
      if (cur >= 0) q.setAttribute('aria-activedescendant', 'cm-res-' + cur);
    }
    function move(d) {
      if (!results.length) return;
      cur = (cur + d + results.length) % results.length;
      Array.prototype.forEach.call(ul.children, function (li, i) { li.setAttribute('aria-selected', i === cur ? 'true' : 'false'); });
      q.setAttribute('aria-activedescendant', 'cm-res-' + cur);
      var li = ul.children[cur]; if (li && li.scrollIntoView) li.scrollIntoView({ block: 'nearest' });
    }
    function pick(i) {
      var r = results[i];
      if (!r) return;
      close();
      CM.bus.emit('select', { kind: r.kind, id: r.id });
      CM.bus.emit('focus', { kind: r.kind, id: r.id });
    }
    q.addEventListener('input', render);
    q.addEventListener('focus', function () { if (q.value.trim()) render(); });
    q.addEventListener('keydown', function (ev) {
      if (ev.key === 'ArrowDown') { ev.preventDefault(); if (ul.hidden) render(); else move(1); }
      else if (ev.key === 'ArrowUp') { ev.preventDefault(); move(-1); }
      else if (ev.key === 'Enter') { ev.preventDefault(); if (ul.hidden) render(); pick(cur); }
      else if (ev.key === 'Escape') { if (!ul.hidden) { ev.preventDefault(); ev.stopPropagation(); close(); } else if (q.value) { q.value = ''; } }
    });
    ul.addEventListener('mousedown', function (ev) { ev.preventDefault(); });
    ul.addEventListener('click', function (ev) { var li = ev.target.closest('[data-i]'); if (li) pick(+li.dataset.i); });
    q.addEventListener('blur', function () { setTimeout(close, 0); });
  }

  /* ------------------------------------------------------------------ panel */
  var panelFor = null; // the {kind,id} the panel currently shows, if any
  CM.panel = {
    show: function (o) {
      o = o || {};
      $('cm-panel-title').textContent = o.title || 'Details';
      $('cm-panel-body').innerHTML = o.html || '';
      panelFor = o.ref || null;
      syncStackBtn();
    },
    clear: function () {
      $('cm-panel-title').textContent = 'Details';
      $('cm-panel-body').innerHTML = '<p class="cm-empty">Select anything on the map, or search, to see its details here.</p>';
      panelFor = null;
      syncStackBtn();
    }
  };
  function syncStackBtn() {
    var b = $('cm-stack-btn');
    if (!b) return;
    b.hidden = !(panelFor && registry.stack3d && order.indexOf('stack3d') >= 0 && !errored.stack3d);
  }

  function link(kind, id, label, icon) {
    var it = CM.get(kind, id);
    var lab = label != null ? label : nameOf(kind, id);
    var ic = icon !== undefined ? icon : !it ? null : kind === 'node' ? it.icon : kind === 'region' || kind === 'globe' ? (it.icon || 'globe') : kind === 'onprem' ? it.icon : null;
    if (!it) return '<span class="cm-link" title="not in this model">' + esc(lab) + ' <i>' + esc(kind) + '</i></span>';
    return '<button type="button" class="cm-link" data-kind="' + esc(kind) + '" data-id="' + esc(id) + '" title="' + esc(kind + ' ' + id) + '">' +
      (ic ? CM.icon(ic, 14) : '') + '<span>' + esc(lab) + '</span></button>';
  }
  function linkAny(id, label) {
    var r = CM.resolve(id);
    if (!r) return '<span class="cm-link">' + esc(label || id) + '</span>';
    return link(r.kind, r.id, label);
  }
  CM.link = link;
  function links(arr) { return arr.length ? '<div class="cm-links">' + arr.join('') + '</div>' : '<p class="cm-empty">none</p>'; }
  function kv(pairs) {
    var rows = pairs.filter(function (p) { return p[1] !== undefined && p[1] !== null && p[1] !== ''; });
    if (!rows.length) return '';
    return '<dl class="cm-kv">' + rows.map(function (p) { return '<dt>' + esc(p[0]) + '</dt><dd>' + (p[2] ? p[1] : esc(fmt(p[1]))) + '</dd>'; }).join('') + '</dl>';
  }
  function fmt(v) {
    if (Array.isArray(v)) return v.map(fmt).join(', ');
    if (v && typeof v === 'object') return JSON.stringify(v);
    return String(v);
  }
  function sev(s) { return '<span class="cm-sev ' + esc(s) + '">' + esc(s) + '</span>'; }
  function sec(title, html) { return '<h4>' + esc(title) + '</h4>' + html; }
  function bySev(a, b) { return (SEV_RANK[a.severity] || 9) - (SEV_RANK[b.severity] || 9); }

  function findingsBlock(id) {
    var fs = (CM.index.findingsByNode.get(id) || []).slice().sort(bySev);
    if (!fs.length) return '';
    return sec('Findings (' + fs.length + ')', links(fs.map(function (f) { return link('finding', f.id, f.severity.toUpperCase() + ' · ' + f.title); })));
  }
  function pathsBlock(list) {
    list = (list || []).slice().sort(bySev);
    if (!list.length) return '';
    return sec('Attack paths (' + list.length + ')', links(list.map(function (p) { return link('path', p.id, p.severity.toUpperCase() + ' · ' + p.title); })));
  }
  function edgesBlock(id) {
    var es = CM.index.edgesByNode.get(id) || [];
    if (!es.length) return '';
    return sec('Connections (' + es.length + ')', links(es.map(function (e) {
      var other = e.from === id ? e.to : e.from;
      var arrow = e.directed === false ? '↔' : (e.from === id ? '→' : '←');
      return link('edge', e.id, e.kind + ' ' + arrow + ' ' + nameOf((CM.resolve(other) || {}).kind, other), null);
    })));
  }
  function decisionsBlock(id) {
    var out = [];
    ((model && model.decisions) || []).forEach(function (d) {
      var s = d.sets || {}, es = d.edge_sets || {};
      var merged = {};
      Object.keys(s).forEach(function (k) { merged[k] = (s[k] || []).concat(es[k] || []); });
      Object.keys(es).forEach(function (k) { if (!merged[k]) merged[k] = es[k] || []; });
      s = merged;
      Object.keys(s).sort().forEach(function (k) {
        if ((s[k] || []).indexOf(id) >= 0) out.push('<button type="button" class="cm-link" data-decision="' + esc(d.id) + '"><span>' + esc(d.id + ': ' + k.replace('_', ' ')) + '</span></button>');
      });
    });
    return out.length ? sec('Resolver decisions', links(out)) : '';
  }
  function matrixBlock(ref) {
    var hits = CM.index.cellsByRef.get(ref) || [];
    if (!hits.length) return '';
    var cells = [];
    (model.matrix.cells || []).forEach(function (c) {
      hits.forEach(function (h) {
        if ((h.axis === 'row' && c.row === h.item.id) || (h.axis === 'col' && c.col === h.item.id)) {
          if (c.verdict !== 'none') cells.push(link('cell', cellId(c.row, c.col), c.verdict + ' · ' + nameOf('cell', cellId(c.row, c.col))));
        }
      });
    });
    return cells.length ? sec('Matrix cells (' + cells.length + ')', links(cells.slice(0, 40))) : '';
  }
  function layersLine(ls) { return (ls || []).join(' + '); }

  var R = {};
  R.node = function (n) {
    var ix = CM.index;
    var acct = n.account ? ix.accountsById.get(n.account) : null;
    var attrs = n.attrs || {};
    var akeys = Object.keys(attrs);
    var h = '<p>' + CM.icon(n.icon, 28) + ' <b>' + esc(n.type) + '</b></p>' + kv([
      ['id', n.id], ['account', acct ? link('account', acct.id) : n.account, !!acct], ['region', n.region],
      ['vpc', n.vpc && ix.nodesById.has(n.vpc) ? link('node', n.vpc) : n.vpc, !!(n.vpc && ix.nodesById.has(n.vpc))],
      ['subnet', n.subnet && ix.nodesById.has(n.subnet) ? link('node', n.subnet) : n.subnet, !!(n.subnet && ix.nodesById.has(n.subnet))],
      ['cidr', n.cidr], ['plane', (ix.planesById.get(n.plane) || {}).name || n.plane], ['label', n.short && n.short !== n.name ? n.short : ''],
      ['layers', layersLine(n.layers)]
    ]);
    if (n.detail && n.detail.length) h += sec('Detail', '<p>' + [].concat(n.detail).map(esc).join('<br>') + '</p>');
    if (akeys.length) h += sec('Attributes', kv(akeys.map(function (k) { return [k, attrs[k]]; })));
    h += findingsBlock(n.id) + edgesBlock(n.id) + pathsBlock(ix.pathsByNode.get(n.id)) + decisionsBlock(n.id) + matrixBlock(n.id);
    if (n.evidence) h += sec('Evidence', kv([['table', n.evidence.table], ['rowid', n.evidence.rowid]]));
    // A node may stand for an account or OU with the same id (the accounts plane): show that too.
    if (ix.accountsById.has(n.id)) h += sec('Account', R.account(ix.accountsById.get(n.id), true).html);
    else if (ix.ousById.has(n.id)) h += sec('OU', R.ou(ix.ousById.get(n.id), true).html);
    return { title: n.name || n.id, html: h };
  };
  R.edge = function (e) {
    var h = kv([['id', e.id], ['kind', e.kind], ['label', e.label], ['directed', e.directed === false ? 'no' : 'yes'],
      ['tunnel', e.tunnel], ['unused', e.unused === true ? 'yes (no traffic seen / not used)' : e.unused === false ? '' : e.unused], ['layers', layersLine(e.layers)]]);
    h += sec('From → to', links([linkAny(e.from), linkAny(e.to)]));
    if (e.gate) h += sec('Gate', '<p>' + esc(e.gate.state || '?') + (e.gate.text ? ' · ' + esc(e.gate.text) : '') + '</p>');
    if (e.routes && e.routes.length) {
      h += sec('Routes', '<table class="cm-tbl"><thead><tr><th>destination</th><th>target</th></tr></thead><tbody>' +
        e.routes.map(function (r) { return '<tr><td>' + esc(r.dest) + '</td><td>' + esc(r.target) + '</td></tr>'; }).join('') + '</tbody></table>');
    }
    h += pathsBlock(CM.index.pathsByEdge.get(e.id)) + decisionsBlock(e.id);
    return { title: nameOf('edge', e.id), html: h };
  };
  R.region = function (r) {
    var h = '<p>' + CM.icon(r.icon || 'globe', 28) + ' <b>' + esc(r.party) + '</b></p>' + kv([
      ['id', r.id], ['kind', r.kind], ['recon class', r.recon_class], ['footprint', r.footprint],
      ['connector', r.connector], ['layers', layersLine(r.layers)]
    ]);
    if (r.footprint_why) h += sec('Why this size', '<p>' + esc(r.footprint_why) + '</p>');
    var ra = r.attrs || {}, rk = Object.keys(ra);
    if (rk.length) h += sec('Attributes', kv(rk.map(function (k) { return [k, ra[k]]; })));
    h += findingsBlock(r.id) + edgesBlock(r.id) + pathsBlock(CM.index.pathsByNode.get(r.id)) + decisionsBlock(r.id) + matrixBlock(r.id);
    return { title: r.label || r.id, html: h };
  };
  R.onprem = function (o) {
    var h = kv([['id', o.id], ['CIDRs', o.cidrs], ['status', o.future ? 'future (not scanned)' : '']]);
    if (o.vpn && o.vpn.length) h += sec('VPN', links(o.vpn.map(function (v) { return linkAny(v.to_node, (v.id || 'vpn') + ' · ' + (v.tunnels || '?') + ' tunnels → ' + nameOf('node', v.to_node)); })));
    h += findingsBlock(o.id) + edgesBlock(o.id) + pathsBlock(CM.index.pathsByNode.get(o.id)) + decisionsBlock(o.id) + matrixBlock(o.id);
    return { title: o.name || o.id, html: h };
  };
  R.globe = function (g) {
    var regs = (g.regions || []).slice().sort(function (a, b) { return (b.footprint || 0) - (a.footprint || 0); });
    var h = '<p>' + CM.icon(g.icon || 'globe', 28) + '</p>' + kv([['id', g.id], ['regions', regs.length], ['size rule', g.size_rule]]);
    h += edgesBlock(g.id) + findingsBlock(g.id) + pathsBlock(CM.index.pathsByNode.get(g.id)) + decisionsBlock(g.id);
    h += sec('Outside parties (' + regs.length + ')', links(regs.map(function (r) { return link('region', r.id); })));
    return { title: g.label || 'Internet', html: h };
  };
  R.path = function (p) {
    var h = '<p>' + sev(p.severity) + ' <code>' + esc(p.id) + '</code></p>';
    if (p.story) h += '<p class="cm-story">' + esc(p.story) + '</p>';
    h += sec('Steps', '<ol class="cm-steps">' + (p.steps || []).map(function (s) { return '<li>' + linkAny(s) + '</li>'; }).join('') + '</ol>');
    if (p.edges && p.edges.length) h += sec('Edges', links(p.edges.map(function (e) { return link('edge', e); })));
    var cells = (model.matrix.cells || []).filter(function (c) { return (c.paths || []).indexOf(p.id) >= 0; });
    if (cells.length) h += sec('Matrix cells', links(cells.map(function (c) { return link('cell', cellId(c.row, c.col)); })));
    return { title: p.title || p.id, html: h };
  };
  R.finding = function (f) {
    var h = '<p>' + sev(f.severity) + ' <code>' + esc(f.check) + '</code></p>' + kv([['id', f.id]]);
    if (f.detail) h += '<p>' + esc(f.detail) + '</p>';
    h += sec('On', links([linkAny(f.node)]));
    h += pathsBlock(CM.index.pathsByNode.get(f.node));
    return { title: f.title || f.id, html: h };
  };
  R.cell = function (c) {
    var ix = CM.index, r = ix.rowsById.get(c.row), col = ix.colsById.get(c.col);
    var h = '<p><span class="cm-verdict ' + esc(c.verdict) + '">' + esc(c.verdict.toUpperCase()) + '</span></p>';
    h += kv([['row', r ? linkAny(r.ref, r.label) : esc(c.row), true], ['row kind', r && r.kind], ['recon class', r && r.recon_class],
      ['column', col ? linkAny(col.ref, col.label) : esc(c.col), true], ['column kind', col && col.kind],
      ['OU', col && col.ou ? link('ou', col.ou) : '', true]]);
    h += kv([['glyph', c.glyph], ['tag', c.tag], ['severity', c.severity ? sev(c.severity) : '', true]]);
    if (c.note) h += '<p>' + esc(c.note) + '</p>';
    if (c.decision && ix.decisionsById.has(c.decision)) h += sec('Resolver decision', links(['<button type="button" class="cm-link" data-decision="' + esc(c.decision) + '"><span>' + esc(nameOf('decision', c.decision)) + '</span></button>']));
    if (r && r.findings && r.findings.length) h += sec('Row findings', links(r.findings.map(function (f) { var fi = ix.findingsById.get(f); return link('finding', f, fi ? fi.severity.toUpperCase() + ' · ' + fi.title : f); })));
    if (c.paths && c.paths.length) h += pathsBlock(c.paths.map(function (p) { return ix.pathsById.get(p); }).filter(Boolean));
    return { title: nameOf('cell', cellId(c.row, c.col)), html: h };
  };
  R.account = function (a, embedded) {
    var ix = CM.index;
    var h = '<p>' + CM.icon(a.is_management ? 'management-account' : 'account', 28) + (a.is_management ? ' <b>management account</b>' : '') + '</p>';
    h += kv([['id', a.id], ['OU', link('ou', a.ou), true], ['email', a.email_fp], ['delegated admin', a.delegated_admin && a.delegated_admin.length ? a.delegated_admin : '']]);
    var tags = a.tags || {}, tk = Object.keys(tags);
    if (tk.length) h += sec('Tags', kv(tk.map(function (k) { return [k, tags[k]]; })));
    var fr = ((model.scan || {}).fallback_roles || []).filter(function (f) { return f.account_id === a.id; });
    if (fr.length) h += sec('Fallback role', '<p>' + fr.map(function (f) { return esc(f.role + (f.session_policy ? ' (session policy ' + f.session_policy + ')' : '')); }).join('<br>') + '</p>');
    var ns = ix.nodesByAccount.get(a.id) || [];
    if (ns.length) h += sec('Resources (' + ns.length + ')', links(ns.slice(0, 60).map(function (n) { return link('node', n.id); })));
    if (!embedded) h += findingsBlock(a.id) + edgesBlock(a.id) + pathsBlock(ix.pathsByNode.get(a.id)) + matrixBlock(a.id);
    return { title: a.name || a.id, html: h };
  };
  R.ou = function (o, embedded) {
    var ix = CM.index;
    var h = kv([['id', o.id], ['parent', o.parent ? link('ou', o.parent) : '', true]]);
    var pol = o.policies || [];
    if (pol.length) {
      h += sec('Policies (' + pol.length + ')', '<table class="cm-tbl"><thead><tr><th>name</th><th>kind</th><th>effect</th></tr></thead><tbody>' +
        pol.map(function (p) { return '<tr><td>' + esc(p.name) + (p.summary ? '<br><span class="cm-empty">' + esc(p.summary) + '</span>' : '') + '</td><td>' + esc(p.kind) + '</td><td>' + esc(p.effect) + '</td></tr>'; }).join('') + '</tbody></table>');
    }
    if (o.missing && o.missing.length) h += sec('Missing guardrails', '<p>' + o.missing.map(esc).join(', ') + '</p>');
    var kids = ix.ousByParent.get(o.id) || [];
    if (kids.length) h += sec('Child OUs', links(kids.map(function (k) { return link('ou', k.id, null, 'ou'); })));
    var accts = ix.accountsByOu.get(o.id) || [];
    if (accts.length) h += sec('Accounts (' + accts.length + ')', links(accts.map(function (a) { return link('account', a.id, null, a.is_management ? 'management-account' : 'account'); })));
    if (!embedded) h += findingsBlock(o.id) + edgesBlock(o.id) + pathsBlock(ix.pathsByNode.get(o.id)) + matrixBlock(o.id);
    return { title: o.name || o.id, html: h };
  };
  function renderDecision(d) {
    var h = '<p><span class="cm-verdict ' + (d.verdict === 'ALLOW' ? 'allow' : d.verdict === 'DENY' ? 'deny' : 'conditional') + '">' + esc(d.verdict) + '</span> <code>' + esc(d.id) + '</code></p>';
    h += '<p>' + esc(d.question) + '</p>' + kv([['principal', d.principal ? linkAny(d.principal) : '', true], ['action', d.action], ['resource', d.resource ? linkAny(d.resource) : '', true], ['condition', d.condition]]);
    if (d.layers && d.layers.length) {
      h += sec('Permission stack', '<table class="cm-tbl"><thead><tr><th>#</th><th>layer</th><th>effect</th></tr></thead><tbody>' +
        d.layers.slice().sort(function (a, b) { return (a.order || 0) - (b.order || 0); }).map(function (l) {
          return '<tr><td>' + esc(l.order) + '</td><td>' + esc(l.name) + (l.level ? ' · ' + esc(l.level) : '') + (l.statement ? '<br><span class="cm-empty">' + esc(l.statement) + '</span>' : '') + '</td><td>' + esc(l.effect) + '</td></tr>';
        }).join('') + '</tbody></table>');
    }
    var s = d.sets || {};
    [['satisfies', 'Satisfies'], ['does_not', 'Does not satisfy'], ['unknown', 'Unknown'], ['not_bound', 'Not bound'], ['involved', 'Involved']].forEach(function (k) {
      if (s[k[0]] && s[k[0]].length) h += sec(k[1] + ' (' + s[k[0]].length + ')', links(s[k[0]].map(function (id) { return linkAny(id); })));
    });
    var es = d.edge_sets || {};
    [['satisfies', 'Edges that satisfy'], ['does_not', 'Edges that do not'], ['unknown', 'Edges unknown'], ['not_bound', 'Edges not bound'], ['involved', 'Edges involved']].forEach(function (k) {
      if (es[k[0]] && es[k[0]].length) h += sec(k[1] + ' (' + es[k[0]].length + ')', links(es[k[0]].map(function (id) { return link('edge', id); })));
    });
    var notes = d.notes || {}, nk = Object.keys(notes);
    if (nk.length) h += sec('Notes', '<table class="cm-tbl"><tbody>' + nk.map(function (k) { return '<tr><td>' + linkAny(k) + '</td><td>' + esc(notes[k]) + '</td></tr>'; }).join('') + '</tbody></table>');
    if (d.explanation) h += '<p class="cm-story">' + esc(d.explanation) + '</p>';
    return { title: 'Decision ' + d.id, html: h, ref: d.principal ? (function () { var r = CM.resolve(d.principal); return r ? { kind: r.kind, id: r.id } : null; })() : null };
  }
  function renderCoverage() {
    var cov = model.coverage || [];
    var h = cov.length ? '<table class="cm-tbl"><thead><tr><th>scope</th><th>status</th><th>reason</th></tr></thead><tbody>' + cov.map(function (c) {
      return '<tr><td>' + esc(c.scope) + '</td><td>' + esc(c.status) + '</td><td>' + esc(c.reason || '') + (c.detail ? '<br><span class="cm-empty">' + esc(c.detail) + '</span>' : '') + '</td></tr>';
    }).join('') + '</tbody></table>' : '<p class="cm-empty">No coverage records.</p>';
    return { title: 'Scan coverage', html: h };
  }
  // Public: the shell's details renderer, usable by views.
  CM.details = function (kind, id) {
    if (kind === 'decision') { var d = CM.get('decision', id); return d ? renderDecision(d) : null; }
    var it = CM.get(kind, id);
    if (!it || !R[kind]) return null;
    var o = R[kind](it);
    o.ref = { kind: kind, id: id };
    return o;
  };

  function onSelect(d) {
    if (!d || d.id == null) { CM.panel.clear(); return; }
    var o = CM.details(d.kind, d.id);
    if (o) CM.panel.show(o);
    else CM.panel.show({ title: d.id, html: '<p class="cm-empty">"' + esc(d.kind) + '" ' + esc(d.id) + ' is not in this model.</p>' });
  }

  function wirePanel() {
    var body = $('cm-panel-body');
    body.addEventListener('click', function (ev) {
      var b = ev.target.closest('[data-kind][data-id]');
      if (b) { CM.bus.emit('select', { kind: b.dataset.kind, id: b.dataset.id }); return; }
      var dd = ev.target.closest('[data-decision]');
      if (dd) CM.bus.emit('decision', { id: dd.dataset.decision });
    });
    $('cm-panel-close').addEventListener('click', function () { CM.bus.emit('select', { kind: null, id: null }); });
    $('cm-stack-btn').addEventListener('click', function () {
      if (!panelFor) return;
      var ref = { kind: panelFor.kind, id: panelFor.id };
      showView('stack3d', true);
      CM.bus.emit('focus', ref);
    });
    CM.panel.clear();
  }

  /* ------------------------------------------------------------------ boot */
  CM._boot = function (cfg) {
    if (!model) return;
    order = (cfg.views || []).slice();
    buildHeader();
    buildTabs(order);
    buildToolbar();
    wirePanel();
    CM.bus.on('select', onSelect);
    // Esc anywhere outside a view's own handling clears the selection.
    document.addEventListener('keydown', function (ev) {
      if (ev.key !== 'Escape' || ev.defaultPrevented) return;
      if (ev.target && ev.target.id === 'cm-q') return;
      if (CM.state.select && CM.state.select.id != null) CM.bus.emit('select', { kind: null, id: null });
    });
    var initial = cfg['default'];
    var h = (location.hash || '').replace(/^#/, '');
    if (order.indexOf(h) >= 0) initial = h;
    if (order.indexOf(initial) < 0) initial = order[0];
    // Show the default tab first so it has its final geometry, then mount every view (hidden ones keep their size).
    showView(initial, false);
    mountAll();
    syncStackBtn();
    CM.bus.emit('preset', { name: 'overview' });
    CM.bus.emit('view', { name: activeView, user: false });
    booted = true;
    window.addEventListener('hashchange', function () {
      var hv = (location.hash || '').replace(/^#/, '');
      if (order.indexOf(hv) >= 0) showView(hv, true);
    });
    var rt = 0;
    window.addEventListener('resize', function () { clearTimeout(rt); rt = setTimeout(function () { resizeView(activeView); }, 80); });
    document.documentElement.setAttribute('data-cm-ready', '1');
  };
})();
