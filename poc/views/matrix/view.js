/* cloudmap map PoC · Reachability matrix view.
 * A real <table role="grid">: rows = model.matrix.rows (outside parties, principals, workloads),
 * columns = model.matrix.cols (accounts grouped by OU, then crown jewels). Everything comes from CM.model. */
(function () {
  'use strict';
  var CM = window.CM;
  if (!CM || !CM.views) { return; }

  var SEVW = { critical: 4, high: 3, medium: 2, low: 1 };
  var VRANK = { allow: 3, conditional: 2, deny: 1, none: 0 };
  var VWORD = { allow: 'allow', conditional: 'conditional', deny: 'denied', none: 'no path' };
  var KINDS = [['party', 'Outside parties'], ['principal', 'Principals'], ['workload', 'Workloads']];
  var RECON_ABBR = { OURS: 'OURS', NAMED: 'NAMED', VENDOR: 'VEND', CLOUD_RANGE: 'CLOUD', SPECIAL: 'SPEC', UNIDENTIFIED: 'UNID' };
  var LENS = {
    satisfies: ['ok', '\u2713', 'satisfies the condition'],
    does_not: ['no', '\u2717', 'does not satisfy'],
    unknown: ['unk', '?', 'unknown'],
    not_bound: ['nb', '\u2013', 'not bound']
  };
  var GLYPH = { transit: 'transit only', home: 'home account', unknown: 'unknown', latent: 'latent: rule, no route' };
  var COVW = { partial: 'partial read', denied: 'denied', unknown: 'unknown', not_enabled: 'not enabled' };
  function covWord(c) { return c ? (COVW[c.status] || c.status) : ''; }
  var uidSeq = 0;

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function icon(key, size) {
    if (!key) return '';
    try { return CM.icon(key, size) || ''; } catch (e) { return ''; }
  }
  function mapBy(arr, k) { var m = new Map(); (arr || []).forEach(function (x) { m.set(x[k || 'id'], x); }); return m; }
  function sevMax(a, b) { return (SEVW[a] || 0) >= (SEVW[b] || 0) ? a : b; }
  function cellKey(r, c) { return r + '|' + c; }

  /* ------------------------------------------------------------------ model digest */
  function digest(model) {
    var idx = CM.index || {};
    var D = {};
    D.model = model;
    D.nodes = idx.nodesById || mapBy(model.nodes);
    D.edges = idx.edgesById || mapBy(model.edges);
    D.regions = idx.regionsById || mapBy((model.globe || {}).regions);
    D.accounts = idx.accountsById || mapBy((model.org || {}).accounts);
    D.ous = idx.ousById || mapBy((model.org || {}).ous);
    D.paths = mapBy(model.paths);
    D.findingsByNode = new Map();
    (model.findings || []).forEach(function (f) {
      if (!D.findingsByNode.has(f.node)) D.findingsByNode.set(f.node, []);
      D.findingsByNode.get(f.node).push(f);
    });
    D.degree = new Map();
    (model.edges || []).forEach(function (e) {
      D.degree.set(e.from, (D.degree.get(e.from) || 0) + 1);
      D.degree.set(e.to, (D.degree.get(e.to) || 0) + 1);
    });
    var mx = model.matrix || { rows: [], cols: [], cells: [] };
    D.rows = mx.rows || [];
    D.cols = mx.cols || [];
    D.rowsById = mapBy(D.rows);
    D.colsById = mapBy(D.cols);
    D.cells = new Map();
    D.pathCells = new Map(); D.nodeCells = new Map(); D.edgeCells = new Map();
    function add(m, k, v) { if (!m.has(k)) m.set(k, new Set()); m.get(k).add(v); }
    (mx.cells || []).forEach(function (c) {
      var key = cellKey(c.row, c.col);
      var sev = null;
      (c.paths || []).forEach(function (pid) {
        var p = D.paths.get(pid);
        add(D.pathCells, pid, key);
        if (p) {
          sev = sev ? sevMax(sev, p.severity) : p.severity;
          (p.steps || []).forEach(function (n) { add(D.nodeCells, n, key); });
          (p.edges || []).forEach(function (e) { add(D.edgeCells, e, key); });
        }
      });
      if (c.severity) sev = sev ? sevMax(sev, c.severity) : c.severity;
      D.cells.set(key, { c: c, sev: sev });
    });
    // coverage: a row or column is "not read" when a non-ok coverage scope names it
    D.cov = (model.coverage || []).filter(function (c) { return c.status && c.status !== 'ok'; }).map(function (c) {
      var s = String(c.scope || '');
      var parts = s.split(/[\s:/,=\u00b7]+/).filter(Boolean);
      var toks = new Set([s, c.ref].concat(parts).filter(Boolean).map(function (t) { return String(t).toLowerCase(); }));
      // reach-relevant: the gap is about the account or its regions, not about one service inside it
      var first = (parts[0] || '').toLowerCase();
      return { c: c, toks: toks, first: first, gap: c.status === 'partial' || c.status === 'denied' || c.status === 'unknown' };
    });
    function covFor(names, strict) {
      var hit = null;
      for (var i = 0; i < D.cov.length; i++) {
        var x = D.cov[i];
        for (var j = 0; j < names.length; j++) {
          var nm = names[j] && String(names[j]).toLowerCase();
          if (!nm || !x.toks.has(nm)) continue;
          var relevant = x.gap && (x.first === 'regions' || x.first === nm || names.some(function (n) { return n && String(n).toLowerCase() === x.first; }));
          if (strict && !relevant) continue;
          if (relevant) return x.c;
          hit = hit || x.c;
        }
      }
      return strict ? null : hit;
    }
    D.covFor = covFor;
    D.rowMeta = new Map();
    D.rows.forEach(function (r) {
      var node = D.nodes.get(r.ref), reg = D.regions.get(r.ref);
      var recon = r.recon_class || (reg && reg.recon_class) || (node && node.attrs && node.attrs.recon_class) || '';
      var fp = reg && typeof reg.footprint === 'number' ? reg.footprint : (D.degree.get(r.ref) || 0);
      var ic = (reg && reg.icon) || (node && node.icon) || ({ party: 'globe', principal: 'iam-role', workload: 'ec2-instance' })[r.kind];
      var acct = node && node.account ? D.accounts.get(node.account) : null;
      var layers = (reg && reg.layers) || (node && node.layers) || [];
      var cov = covFor([r.id, r.ref, r.label], false);
      var sev = null, score = 0, reach = 0, admin = false, crit = 0;
      var rowFind = (r.findings || []).map(function (fid) { return (model.findings || []).filter(function (f) { return f.id === fid; })[0]; }).filter(Boolean);
      if (!rowFind.length && node) rowFind = D.findingsByNode.get(node.id) || [];
      rowFind.forEach(function (f) { sev = sev ? sevMax(sev, f.severity) : f.severity; score += (SEVW[f.severity] || 0) * 3; });
      D.cols.forEach(function (col) {
        var x = D.cells.get(cellKey(r.id, col.id));
        if (!x) return;
        if (x.sev) { sev = sev ? sevMax(sev, x.sev) : x.sev; if (x.sev === 'critical') crit++; }
        score += (x.sev ? SEVW[x.sev] * 10 : 0) + VRANK[x.c.verdict] + (x.c.paths || []).length;
        if (x.c.verdict === 'allow' || x.c.verdict === 'conditional') reach++;
        if (x.c.verdict === 'allow') {
          var txt = (x.c.note || '') + ' ' + (x.c.paths || []).map(function (p) { var pp = D.paths.get(p); return pp ? pp.title + ' ' + (pp.story || '') : ''; }).join(' ');
          if (x.c.tag === 'ADM' || /\badmin/i.test(txt)) admin = true;
        }
      });
      D.rowMeta.set(r.id, { node: node, reg: reg, recon: recon, fp: fp, icon: ic, acct: acct, layers: layers, cov: cov, find: rowFind, sev: sev, crit: crit, score: score, reach: reach, admin: admin });
    });
    D.colMeta = new Map();
    D.cols.forEach(function (col) {
      var acct = col.kind === 'account' ? (D.accounts.get(col.ref) || null) : null;
      var node = D.nodes.get(col.ref);
      var ou = col.ou || (acct && acct.ou) || (node && node.account && D.accounts.get(node.account) ? D.accounts.get(node.account).ou : '');
      var ic = col.kind === 'account' ? (acct && acct.is_management ? 'management-account' : 'account') : ((node && node.icon) || 's3-bucket');
      var names = [col.id, col.ref, col.label];
      if (acct) names.push(acct.id, acct.name);
      if (node && node.account && col.kind === 'jewel') { var ja = D.accounts.get(node.account); if (ja) names.push(ja.id, ja.name); }
      D.colMeta.set(col.id, { acct: acct, node: node, ou: ou, icon: ic, cov: covFor(names, true), note: col.kind === 'jewel' ? covFor(names, true) : covFor(names, false), layers: (node && node.layers) || [] });
    });
    // column groups: consecutive accounts by OU, then crown jewels
    D.groups = [];
    var gmap = new Map();
    D.cols.forEach(function (col) {
      var gid = col.kind === 'jewel' ? '__jewels' : (D.colMeta.get(col.id).ou || '__root');
      var g = gmap.get(gid);
      if (!g) {
        var ou = D.ous.get(gid);
        var root = (model.org || {}).root || {};
        var isRoot = gid === root.id || gid === '__root';
        g = {
          id: gid, kind: col.kind === 'jewel' ? 'jewel' : 'ou', cols: [],
          name: col.kind === 'jewel' ? 'Crown jewels' : (ou && ou.name ? ou.name : (isRoot ? 'Root' : gid)),
          policies: ou ? (ou.policies || []) : (isRoot ? (root.policies || []) : []),
          missing: ou ? (ou.missing || []) : [],
          isRoot: isRoot, collapsed: false
        };
        gmap.set(gid, g); D.groups.push(g);
      }
      g.cols.push(col);
    });
    D.groupsById = gmap;
    return D;
  }

  /* ------------------------------------------------------------------ connection palette (shared, validated) */
  var CONN = {
    tgw_attachment: ['tgw', 'TGW attachment', 'dot'],
    internet: ['inet', 'internet path', 'arrow'],
    vpn: ['vpn', 'VPN', 'bar'],
    endpoint: ['vpce', 'endpoint path', 'diamond'],
    nat_egress: ['nat', 'NAT egress', 'arrow'],
    latent: ['latent', 'latent rule', 'bar'],
    route_assoc: ['assoc', 'route association', 'none']
  };

  /* ------------------------------------------------------------------ inset topology (SVG, from nodes and edges) */
  function insetSvg(D, uid) {
    var m = D.model, W = 300, H = 220, cx = 140, cy = 124;
    var nodes = (m.nodes || []);
    function is(n, keys) { return keys.indexOf(n.type) >= 0 || keys.indexOf(n.icon) >= 0; }
    var tgw = nodes.filter(function (n) { return is(n, ['tgw', 'transit_gateway', 'transit-gateway']); })[0];
    var vpcs = nodes.filter(function (n) { return is(n, ['vpc', 'vpc-group']); });
    if (!tgw && !vpcs.length) return '';
    var pos = new Map(); // node id -> {x,y}
    var glob = { x: W - 26, y: 26 }, onp = { x: 18, y: cy };
    if (tgw) pos.set(tgw.id, { x: cx, y: cy, hub: true });
    // VPCs that own an internet gateway sit on the side facing the globe
    var outward = new Map();
    nodes.forEach(function (n) { if (n.vpc && is(n, ['igw', 'nat', 'internet-gateway', 'nat-gateway'])) outward.set(n.vpc, (outward.get(n.vpc) || 0) + 1); });
    var gA = Math.atan2(glob.y - cy, glob.x - cx);
    var slots = vpcs.map(function (v, i) { return -Math.PI / 2 + i * (2 * Math.PI / vpcs.length) + 0.35; });
    slots.sort(function (a, b) { return angDist(a, gA) - angDist(b, gA); });
    function angDist(a, b) { var d = Math.abs(a - b) % (2 * Math.PI); return d > Math.PI ? 2 * Math.PI - d : d; }
    vpcs.map(function (v, i) { return [v, i]; }).sort(function (a, b) { return (outward.get(b[0].id) || 0) - (outward.get(a[0].id) || 0) || a[1] - b[1]; })
      .forEach(function (vi, k) {
        var a = slots[k];
        var nm = String(vi[0].name).replace(/\s*VPC$/i, '').slice(0, 12), bw = 24 + nm.length * 5.6;
        var x = Math.max(bw / 2 + 2, Math.min(W - bw / 2 - 2, cx + Math.cos(a) * 92));
        pos.set(vi[0].id, { x: x, y: cy + Math.sin(a) * 74, vpc: true, nm: nm, bw: bw });
      });
    function vpcOf(n) {
      if (!n) return null;
      if (n.vpc && pos.has(n.vpc)) return n.vpc;
      if (n.subnet) { var s = D.nodes.get(n.subnet); if (s && s.vpc && pos.has(s.vpc)) return s.vpc; }
      return null;
    }
    var gws = nodes.filter(function (n) { return is(n, ['igw', 'nat', 'eip', 'internet_gateway', 'nat_gateway']); });
    gws.forEach(function (n, i) {
      var v = vpcOf(n); var p = v ? pos.get(v) : { x: cx, y: cy };
      var t = is(n, ['nat', 'nat_gateway']) ? 0.3 : (is(n, ['eip']) ? 0.75 : 0.55);
      pos.set(n.id, { x: p.x + (glob.x - p.x) * t, y: p.y + (glob.y - p.y) * t, gw: true });
    });
    var vpns = nodes.filter(function (n) { return is(n, ['vpn', 'vpn-connection', 'vpn-gateway', 'vpn_connection']); });
    vpns.forEach(function (n, i) { pos.set(n.id, { x: (onp.x + cx) / 2 - 10, y: cy + 4 + i * 18, gw: true }); });
    var vpces = nodes.filter(function (n) { return is(n, ['vpc-endpoint', 'vpc_endpoint', 'endpoint']); });
    vpces.forEach(function (n) {
      var v = vpcOf(n); if (!v) return; var p = pos.get(v);
      var dx = p.x - cx, dy = p.y - cy, l = Math.hypot(dx, dy) || 1;
      pos.set(n.id, { x: Math.max(14, Math.min(W - 14, p.x + dx / l * 30)), y: Math.max(14, Math.min(H - 10, p.y + dy / l * 26)), gw: true });
    });
    var regIds = new Set((m.globe && m.globe.regions || []).map(function (r) { return r.id; }));
    var opId = m.onprem && m.onprem.id;
    function resolve(id) {
      if (pos.has(id)) return id;
      var n = D.nodes.get(id);
      var v = vpcOf(n); if (v) return v;
      if (n && /tgw/i.test(n.type + ' ' + n.icon) && tgw) return tgw.id;
      if (regIds.has(id) || id === 'www' || (n && /^(internet|www)$/i.test(n.type))) return '__www';
      if (id === opId) return '__onprem';
      return null;
    }
    var seen = new Set(), lines = [];
    (m.edges || []).forEach(function (e) {
      var cc = CONN[e.kind]; if (!cc || e.kind === 'route_assoc') return;
      var a = resolve(e.from), b = resolve(e.to);
      if (!a && e.kind === 'internet') a = '__www';
      if (!b && e.kind === 'internet') b = '__www';
      if (!a && e.kind === 'vpn') a = '__onprem';
      if (!b && e.kind === 'vpn') b = '__onprem';
      if (!a || !b || a === b) return;
      var k = [a, b, e.kind].join('>');
      if (seen.has(k)) return; seen.add(k);
      lines.push({ a: a, b: b, e: e, cc: cc });
    });
    function P(id) { return id === '__www' ? glob : id === '__onprem' ? onp : pos.get(id); }
    var hasWww = lines.some(function (l) { return l.a === '__www' || l.b === '__www'; });
    var hasOnp = lines.some(function (l) { return l.a === '__onprem' || l.b === '__onprem'; }) || vpns.length;
    var s = '<svg class="cmx-inset-svg" viewBox="0 0 ' + W + ' ' + H + '" role="group" aria-label="Network topology inset">';
    s += '<defs>' + ['tgw', 'inet', 'vpn', 'vpce', 'nat', 'latent'].map(function (k) {
      var shape = (k === 'inet' || k === 'nat') ? '<path d="M0 0L8 4L0 8Z"/>' : k === 'tgw' ? '<circle cx="4" cy="4" r="3"/>' : k === 'vpce' ? '<path d="M4 0L8 4L4 8L0 4Z"/>' : '<rect x="3" y="0" width="2.4" height="8"/>';
      return '<marker id="cmx-' + uid + '-m-' + k + '" class="cmx-mk-' + k + '" viewBox="0 0 8 8" refX="' + ((k === 'inet' || k === 'nat') ? 7 : 4) + '" refY="4" markerWidth="6" markerHeight="6" markerUnits="userSpaceOnUse" orient="auto">' + shape + '</marker>';
    }).join('') + '</defs>';
    if (hasWww) s += '<g class="cmx-in-node" data-kind="region" data-id="__www" tabindex="-1"><title>WWW · the internet</title><circle cx="' + glob.x + '" cy="' + glob.y + '" r="18" class="cmx-www"/><ellipse cx="' + glob.x + '" cy="' + glob.y + '" rx="8" ry="18" class="cmx-www-l"/><line x1="' + (glob.x - 18) + '" y1="' + glob.y + '" x2="' + (glob.x + 18) + '" y2="' + glob.y + '" class="cmx-www-l"/><text x="' + glob.x + '" y="' + (glob.y + 4) + '" class="cmx-in-www">WWW</text></g>';
    if (hasOnp && m.onprem) s += '<g class="cmx-in-node" data-kind="node" data-id="' + esc(m.onprem.id) + '"><title>' + esc(m.onprem.name + ' · ' + (m.onprem.cidrs || []).join(', ')) + '</title><svg x="' + (onp.x - 12) + '" y="' + (onp.y - 12) + '" width="24" height="24">' + icon(m.onprem.icon || 'datacenter-group', 24).replace(/^<svg/, '<svg width="24" height="24"') + '</svg></g>';
    lines.forEach(function (l) {
      var A = P(l.a), B = P(l.b); if (!A || !B) return;
      var mk = l.cc[2] === 'none' ? '' : ' marker-end="url(#cmx-' + uid + '-m-' + l.cc[0] + ')"';
      s += '<line x1="' + A.x.toFixed(1) + '" y1="' + A.y.toFixed(1) + '" x2="' + B.x.toFixed(1) + '" y2="' + B.y.toFixed(1) + '" class="cmx-c cmx-c-' + l.cc[0] + (l.e.unused ? ' cmx-unused' : '') + '" data-edge="' + esc(l.e.id) + '"' + mk + '><title>' + esc(l.cc[1] + (l.e.label ? ' · ' + l.e.label : '')) + '</title></line>';
    });
    function iconAt(n, p, sz) {
      return '<g class="cmx-in-node" data-kind="node" data-id="' + esc(n.id) + '"><title>' + esc(n.name + (n.cidr ? ' · ' + n.cidr : '')) + '</title><rect x="' + (p.x - sz / 2 - 2) + '" y="' + (p.y - sz / 2 - 2) + '" width="' + (sz + 4) + '" height="' + (sz + 4) + '" rx="4" class="cmx-in-bg"/><svg x="' + (p.x - sz / 2) + '" y="' + (p.y - sz / 2) + '" width="' + sz + '" height="' + sz + '">' + icon(n.icon, sz).replace(/^<svg/, '<svg width="' + sz + '" height="' + sz + '"') + '</svg></g>';
    }
    vpcs.forEach(function (v) {
      var p = pos.get(v.id);
      var nm = p.nm, bw = p.bw, bx = p.x - bw / 2;
      s += '<g class="cmx-in-node" data-kind="node" data-id="' + esc(v.id) + '"><title>' + esc(v.name + (v.cidr ? ' · ' + v.cidr : '')) + '</title><rect x="' + bx.toFixed(1) + '" y="' + (p.y - 10) + '" width="' + bw.toFixed(1) + '" height="20" rx="4" class="cmx-in-vpc"/><svg x="' + (bx + 3).toFixed(1) + '" y="' + (p.y - 7) + '" width="14" height="14">' + icon('vpc-group', 14).replace(/^<svg/, '<svg width="14" height="14"') + '</svg><text x="' + (bx + 20).toFixed(1) + '" y="' + (p.y + 4) + '" class="cmx-in-t">' + esc(nm) + '</text></g>';
    });
    if (tgw) s += iconAt(tgw, pos.get(tgw.id), 26);
    gws.concat(vpns, vpces).forEach(function (n) { if (pos.has(n.id)) s += iconAt(n, pos.get(n.id), 16); });
    s += '</svg>';
    return s;
  }

  /* ------------------------------------------------------------------ the view */
  function mount(el, model, bus) {
    var uid = 'm' + (++uidSeq);
    var D = digest(model);
    var S = {
      q: '', kinds: new Set(KINDS.map(function (k) { return k[0]; })), recon: null, sort: 'model',
      sel: null, hl: new Set(), hlRows: new Set(), hlCols: new Set(), hlGroups: new Set(),
      decision: null, layers: null, preset: null, fr: 0, fc: 0, drows: [], dcols: []
    };
    // collapse OU groups for scale
    var accountCols = D.cols.filter(function (c) { return c.kind === 'account'; }).length;
    if (accountCols > 60) D.groups.forEach(function (g) { if (g.kind === 'ou' && g.cols.length > 6) g.collapsed = true; });
    var reconClasses = [];
    D.rowMeta.forEach(function (m) { if (m.recon && reconClasses.indexOf(m.recon) < 0) reconClasses.push(m.recon); });
    S.recon = new Set(reconClasses.concat(['']));

    el.classList.add('cmx-root');
    el.innerHTML =
      '<div class="cmx-banner" aria-live="polite"></div>' +
      '<div class="cmx-tools" role="toolbar" aria-label="Matrix filters">' +
        '<label class="cmx-search"><span class="cmx-sr">Search rows and columns</span><input type="search" placeholder="filter rows / accounts" autocomplete="off"></label>' +
        '<label class="cmx-sort">sort <select><option value="model">model order</option><option value="severity">severity</option><option value="name">name</option></select></label>' +
        '<span class="cmx-chips cmx-kinds" role="group" aria-label="Row kind"></span>' +
        '<span class="cmx-chips cmx-recons" role="group" aria-label="Recon class"></span>' +
        '<button type="button" class="cmx-btn cmx-collapse-all">collapse OUs</button>' +
        '<button type="button" class="cmx-btn cmx-expand-all">expand OUs</button>' +
        '<a class="cmx-btn cmx-csv" href="#" download="cloudmap-matrix.csv">CSV</a>' +
        '<button type="button" class="cmx-btn cmx-copy">copy CSV</button>' +
      '</div>' +
      '<div class="cmx-body">' +
        '<div class="cmx-scroll" tabindex="-1"><table class="cmx-grid" role="grid"></table></div>' +
        '<aside class="cmx-side">' +
          '<figure class="cmx-inset"><figcaption>Network · hub and spoke</figcaption><div class="cmx-inset-box"></div></figure>' +
          '<div class="cmx-legend"></div>' +
        '</aside>' +
      '</div>' +
      '<div class="cmx-foot"></div>';
    var $ = function (s) { return el.querySelector(s); };
    var table = $('.cmx-grid'), scroller = $('.cmx-scroll');

    /* ---------- static parts */
    function chip(group, val, label, pressed, title) {
      return '<button type="button" class="cmx-chip" data-group="' + group + '" data-val="' + esc(val) + '" aria-pressed="' + pressed + '"' + (title ? ' title="' + esc(title) + '"' : '') + '>' + esc(label) + '</button>';
    }
    $('.cmx-kinds').innerHTML = KINDS.filter(function (k) { return D.rows.some(function (r) { return r.kind === k[0]; }); })
      .map(function (k) { return chip('kind', k[0], k[1].split(' ').pop().toLowerCase(), true, 'show ' + k[1].toLowerCase()); }).join('');
    $('.cmx-recons').innerHTML = reconClasses.map(function (c) { return chip('recon', c, RECON_ABBR[c] || c, true, 'recon class ' + c); }).join('');

    function banner() {
      var parties = D.rows.filter(function (r) { return r.kind === 'party'; });
      var admin = parties.filter(function (r) { return D.rowMeta.get(r.id).admin; }).length;
      var reach = parties.filter(function (r) { return D.rowMeta.get(r.id).reach > 0; }).length;
      var pids = new Set(); D.pathCells.forEach(function (v, k) { pids.add(k); });
      var crit = 0; pids.forEach(function (p) { var pp = D.paths.get(p); if (pp && pp.severity === 'critical') crit++; });
      var jewels = D.cols.filter(function (c) { return c.kind === 'jewel'; });
      var openJ = jewels.filter(function (c) { return parties.some(function (r) { var x = D.cells.get(cellKey(r.id, c.id)); return x && (x.c.verdict === 'allow' || x.c.verdict === 'conditional'); }); }).length;
      var parts = [];
      if (admin) parts.push('<b>' + admin + '</b> outside ' + (admin === 1 ? 'party' : 'parties') + ' can be admin');
      parts.push('<b>' + reach + '</b> of ' + parties.length + ' outside parties reach in');
      if (jewels.length) parts.push('<b>' + openJ + '</b> of ' + jewels.length + ' crown jewels reachable from outside');
      parts.push('<b>' + pids.size + '</b> attack paths · <b class="cmx-crit-t">' + crit + '</b> critical');
      var sc = model.scan || {};
      var rec = sc.recon || {};
      var lens = S.preset ? ('lens · ' + S.preset) : (S.layers ? 'lens · ' + S.layers.join(' ') : 'lens · all paths');
      var dec = S.decision ? (model.decisions || []).filter(function (d) { return d.id === S.decision; })[0] : null;
      $('.cmx-banner').innerHTML = '<p class="cmx-head">' + parts.join(' <span aria-hidden="true">·</span> ') + '</p>' +
        '<p class="cmx-sub"><span class="cmx-lens">' + esc(lens) + '</span>' +
        (dec ? ' <span class="cmx-dec">decision · ' + esc(dec.question) + ' <b>' + esc(dec.verdict) + '</b></span>' : '') +
        ' <span class="cmx-scan">' + esc((sc.accounts_scanned != null ? sc.accounts_scanned + '/' + sc.accounts_total + ' accounts read' : '') +
          (rec.tier ? ' · recon tier ' + rec.tier : '') + (rec.non_aws_requests != null ? ' · ' + rec.non_aws_requests + ' non-AWS requests' : '')) + '</span></p>';
    }

    function legend() {
      var g = function (v) { return '<span class="cmx-g cmx-g-' + v + '" aria-hidden="true"></span>'; };
      $('.cmx-legend').innerHTML =
        '<ul class="cmx-leg">' +
        '<li>' + g('allow') + 'allow</li><li>' + g('conditional') + 'conditional</li><li>' + g('deny') + 'denied</li>' +
        '<li>' + g('none') + 'no path · never \u201csafe\u201d</li><li>' + g('unread') + 'not read</li>' +
        '<li>' + g('transit') + 'transit only</li><li>' + g('home') + 'home account</li><li>' + g('latent') + 'latent rule</li><li>' + g('unknown') + 'unknown</li>' +
        '<li><span class="cmx-box cmx-box-critical" aria-hidden="true"></span>critical path</li><li><span class="cmx-box cmx-box-high" aria-hidden="true"></span>high</li>' +
        '<li><span class="cmx-fp" style="--s:10px" aria-hidden="true"></span>size = scanned footprint</li>' +
        '<li><span class="cmx-lensm cmx-lens-ok" aria-hidden="true">\u2713</span>satisfies <span class="cmx-lensm cmx-lens-no" aria-hidden="true">\u2717</span>does not <span class="cmx-lensm cmx-lens-unk" aria-hidden="true">?</span>unknown <span class="cmx-lensm cmx-lens-nb" aria-hidden="true">\u2013</span>not bound</li>' +
        '</ul>' +
        '<ul class="cmx-leg cmx-leg-c">' + Object.keys(CONN).filter(function (k) { return CONN[k][2] !== 'none'; }).map(function (k) {
          return '<li><svg width="26" height="8" aria-hidden="true"><line x1="1" y1="4" x2="25" y2="4" class="cmx-c cmx-c-' + CONN[k][0] + '"/></svg>' + CONN[k][1] + '</li>';
        }).join('') + '</ul>';
    }

    function foot() {
      var sc = model.scan || {};
      var items = D.cov.map(function (x) {
        return '<li><span class="cmx-g cmx-g-unread" aria-hidden="true"></span><b>' + esc(x.c.status.replace('_', ' ')) + '</b> ' + esc(x.c.scope) + (x.c.reason ? ' · ' + esc(x.c.reason) : '') + '</li>';
      });
      if ((sc.regions_unknown || []).length) items.push('<li><span class="cmx-g cmx-g-unread" aria-hidden="true"></span><b>regions not read</b> ' + esc(sc.regions_unknown.join(', ')) + '</li>');
      $('.cmx-foot').innerHTML = '<p class="cmx-foot-h">Coverage · blank (\u2013) = no path in this lens, never \u201csafe\u201d</p>' + (items.length ? '<ul>' + items.join('') + '</ul>' : '<p>every scope read</p>') +
        '<p class="cmx-keys">Arrows move · Enter selects · Esc clears · Enter on an OU header collapses it</p>';
    }

    /* ---------- derived visible rows / columns */
    function rowVisible(r) {
      var m = D.rowMeta.get(r.id);
      if (!S.kinds.has(r.kind)) return false;
      if (!S.recon.has(m.recon || '')) return false;
      return true;
    }
    function computeDisplay() {
      var q = S.q.trim().toLowerCase();
      var rows = D.rows.filter(rowVisible);
      var colMatch = null;
      if (q) {
        var rm = rows.filter(function (r) { return (r.label + ' ' + r.ref + ' ' + r.id + ' ' + (D.rowMeta.get(r.id).recon || '')).toLowerCase().indexOf(q) >= 0; });
        if (rm.length) rows = rm;
        else {
          colMatch = new Set(D.cols.filter(function (c) {
            var g = D.groupsById.get(c.kind === 'jewel' ? '__jewels' : (D.colMeta.get(c.id).ou || '__root'));
            return (c.label + ' ' + c.ref + ' ' + (g ? g.name : '')).toLowerCase().indexOf(q) >= 0;
          }).map(function (c) { return c.id; }));
          if (!colMatch.size) { rows = []; colMatch = null; }
        }
      }
      if (S.sort === 'severity') rows = rows.slice().sort(function (a, b) { var A = D.rowMeta.get(a.id), B = D.rowMeta.get(b.id); return ((SEVW[B.sev] || 0) - (SEVW[A.sev] || 0)) || (B.crit - A.crit) || (B.score - A.score); });
      else if (S.sort === 'name') rows = rows.slice().sort(function (a, b) { return String(a.label).localeCompare(String(b.label)); });
      // keep kind sections in a stable order
      var order = {}; KINDS.forEach(function (k, i) { order[k[0]] = i; });
      rows = rows.map(function (r, i) { return [r, i]; }).sort(function (a, b) { return (order[a[0].kind] - order[b[0].kind]) || (a[1] - b[1]); }).map(function (x) { return x[0]; });
      var dcols = [], groups = [];
      D.groups.forEach(function (g) {
        var cols = g.cols.filter(function (c) { return !colMatch || colMatch.has(c.id); });
        if (!cols.length) return;
        var collapsed = g.collapsed && !colMatch;
        var gd = { g: g, start: dcols.length, span: collapsed ? 1 : cols.length, cols: cols, collapsed: collapsed };
        groups.push(gd);
        if (collapsed) dcols.push({ agg: true, g: g, cols: cols, id: 'ou:' + g.id });
        else cols.forEach(function (c) { dcols.push({ agg: false, g: g, col: c, id: c.id }); });
      });
      S.drows = rows; S.dcols = dcols; S.dgroups = groups;
    }
    function cellData(r, dc) {
      if (!dc.agg) {
        var x = D.cells.get(cellKey(r.id, dc.col.id));
        var cm = D.colMeta.get(dc.col.id), rm = D.rowMeta.get(r.id);
        return { verdict: x ? x.c.verdict : 'none', glyph: x ? x.c.glyph : null, tag: x ? x.c.tag : null, decision: x ? x.c.decision : null, paths: x ? (x.c.paths || []) : [], sev: x ? x.sev : null, note: x ? x.c.note : '', key: cellKey(r.id, dc.col.id), cov: cm.cov, n: 1 };
      }
      var best = 'none', ps = new Set(), sev = null, hit = 0, unread = 0, keys = [];
      dc.cols.forEach(function (c) {
        var k = cellKey(r.id, c.id); keys.push(k);
        var x = D.cells.get(k);
        if (D.colMeta.get(c.id).cov) unread++;
        if (!x) return;
        if (VRANK[x.c.verdict] > VRANK[best]) best = x.c.verdict;
        if (x.c.verdict !== 'none') hit++;
        (x.c.paths || []).forEach(function (p) { ps.add(p); });
        if (x.sev) sev = sev ? sevMax(sev, x.sev) : x.sev;
      });
      return { verdict: best, paths: Array.from(ps), sev: sev, note: hit + ' of ' + dc.cols.length + ' accounts' + (unread ? ' · ' + unread + ' not fully read' : ''), key: cellKey(r.id, dc.id), keys: keys, cov: unread === dc.cols.length ? { status: 'unknown', scope: dc.g.name } : null, n: dc.cols.length, hit: hit, unread: unread };
    }
    function edgeVisible(eid) {
      if (!S.layers) return true;
      var e = D.edges.get(eid); if (!e) return true;
      return (e.layers || []).every(function (t) { return S.layersSet.has(t); });
    }
    function inLens(cd) {
      if (!S.layers || !cd.paths.length) return true;
      return cd.paths.some(function (pid) { var p = D.paths.get(pid); return !p || !(p.edges || []).length || (p.edges || []).some(edgeVisible); });
    }
    function layerOn(t) { return !S.layers || S.layersSet.has(t); }
    function decisionSets() {
      if (!S.decision) return null;
      var d = (model.decisions || []).filter(function (x) { return x.id === S.decision; })[0];
      return d ? d.sets || {} : null;
    }
    function lensFor(r, sets) {
      if (!sets) return null;
      if (r.decision_lens && r.decision_lens[S.decision] && LENS[r.decision_lens[S.decision]]) return r.decision_lens[S.decision];
      var ids = [r.id, r.ref];
      var m = D.rowMeta.get(r.id);
      if (m.node && m.node.vpc) ids.push(m.node.vpc);
      for (var k in LENS) { if ((sets[k] || []).some(function (x) { return ids.indexOf(x) >= 0; })) return k; }
      return null;
    }

    /* ---------- render */
    function glyphHtml(cd) {
      if (cd.verdict === 'none' && cd.glyph && GLYPH[cd.glyph]) return '<span class="cmx-g cmx-g-' + cd.glyph + '" aria-hidden="true"></span>';
      if (cd.cov && cd.verdict === 'none') return '<span class="cmx-g cmx-g-unread" aria-hidden="true"></span>';
      return '<span class="cmx-g cmx-g-' + cd.verdict + '" aria-hidden="true"></span>' +
        (cd.paths.length ? '<span class="cmx-n" aria-hidden="true">' + cd.paths.length + '</span>' : '');
    }
    function cellLabel(r, dc, cd) {
      var col = dc.agg ? dc.g.name + ' (' + dc.cols.length + ' accounts, collapsed)' : dc.col.label;
      var v = cellWord(cd);
      return r.label + ' to ' + col + ': ' + v + (cd.tag ? ' (' + cd.tag + ')' : '') + (cd.note && !dc.agg ? ' · ' + cd.note : '') + (cd.paths.length ? ', ' + cd.paths.length + ' path' + (cd.paths.length > 1 ? 's' : '') : '') + (cd.sev ? ', ' + cd.sev : '') + (dc.agg ? ', ' + cd.note : '');
    }
    function cellWord(cd) {
      if (cd.verdict === 'none' && cd.glyph && GLYPH[cd.glyph]) return GLYPH[cd.glyph];
      if (cd.cov && cd.verdict === 'none') return 'not read · ' + covWord(cd.cov) + (cd.cov.detail || cd.cov.reason ? ' (' + (cd.cov.detail || cd.cov.reason) + ')' : '');
      return cd.verdict === 'none' ? 'no path · never safe' : VWORD[cd.verdict];
    }
    function policyStrata(g) {
      if (!layerOn('accounts')) return '';
      if (g.isRoot) {
        var mg = g.cols.some(function (c) { var a = D.colMeta.get(c.id).acct; return a && a.is_management; });
        return mg ? '<ul class="cmx-strata"><li class="cmx-pol cmx-pol-exempt" title="the management account is not restricted by SCPs or RCPs">exempt</li></ul>' : '';
      }
      var s = (g.policies || []).map(function (p) {
        return '<li class="cmx-pol cmx-pol-' + p.kind + ' cmx-pol-' + p.effect + '" title="' + esc(p.kind.toUpperCase() + ' · ' + p.name + (p.summary ? ' · ' + p.summary : '')) + '"><span class="cmx-pk">' + p.kind.toUpperCase() + '</span>' + (p.effect === 'deny' ? '\u2717 ' : '\u2713 ') + esc(p.name) + '</li>';
      }).join('');
      s += (g.missing || []).map(function (mname) {
        return '<li class="cmx-miss" title="missing guardrail: ' + esc(mname) + '"><span class="cmx-tri" aria-hidden="true"></span>no ' + esc(mname) + '</li>';
      }).join('');
      return s ? '<ul class="cmx-strata">' + s + '</ul>' : '';
    }
    function render() {
      computeDisplay();
      var rows = S.drows, dcols = S.dcols, sets = decisionSets();
      var showFind = layerOn('findings'), showRecon = layerOn('recon');
      var h = [];
      h.push('<caption class="cmx-sr">Reachability matrix: who can reach which account or crown jewel</caption>');
      // header row 1: groups
      var root = (model.org || {}).root || {};
      var rootPols = (root.policies || []);
      h.push('<thead><tr role="row" class="cmx-hr1">');
      h.push('<th role="columnheader" rowspan="2" class="cmx-corner" scope="col"><div class="cmx-corner-in">' +
        '<span class="cmx-corner-t">' + icon('organization', 16) + ' organization</span>' +
        (layerOn('accounts') && rootPols.length ? '<ul class="cmx-strata cmx-strata-root">' + rootPols.map(function (p) { return '<li class="cmx-pol cmx-pol-' + p.kind + ' cmx-pol-' + p.effect + '" title="' + esc(p.summary || p.name) + '"><span class="cmx-pk">' + p.kind.toUpperCase() + ' root</span>' + (p.effect === 'deny' ? '\u2717 ' : '\u2713 ') + esc(p.name) + '</li>'; }).join('') + '</ul>' : '') +
        '<span class="cmx-corner-c">' + rows.length + ' rows \u00d7 ' + dcols.length + ' cols</span></div></th>');
      S.dgroups.forEach(function (gd, gi) {
        var g = gd.g, can = g.kind === 'ou' && gd.cols.length > 1;
        h.push('<th role="columnheader" scope="colgroup" colspan="' + gd.span + '" class="cmx-gh cmx-gh-' + g.kind + (S.hlGroups.has(g.id) ? ' cmx-hl' : '') + (gd.collapsed ? ' cmx-gh-col' : '') + '" data-group="' + esc(g.id) + '" data-r="-2" data-c="' + gd.start + '" tabindex="-1"' + (can ? ' aria-expanded="' + !gd.collapsed + '"' : '') + '>' +
          '<div class="cmx-gh-in"><span class="cmx-gh-t">' + (can ? '<button type="button" class="cmx-tog" tabindex="-1" aria-hidden="true">' + (gd.collapsed ? '\u25b8' : '\u25be') + '</button>' : '') +
          (g.kind === 'jewel' ? '' : icon(g.isRoot ? 'organization' : 'ou', 14)) + '<span class="cmx-gh-n">' + esc(g.name) + '</span>' + (gd.collapsed ? '<span class="cmx-cnt">' + gd.cols.length + '</span>' : '') + '</span>' +
          policyStrata(g) + '</div></th>');
      });
      h.push('</tr><tr role="row" class="cmx-hr2">');
      dcols.forEach(function (dc, ci) {
        var hl = dc.agg ? S.hlGroups.has(dc.g.id) : S.hlCols.has(dc.col.id);
        if (dc.agg) {
          h.push('<th role="columnheader" scope="col" class="cmx-ch cmx-ch-agg' + (hl ? ' cmx-hl' : '') + '" data-r="-1" data-c="' + ci + '" tabindex="-1" data-group="' + esc(dc.g.id) + '" title="' + esc(dc.g.name + ': ' + dc.cols.length + ' accounts, Enter expands') + '"><div class="cmx-ch-in">' + icon('account-group', 16) + '<span class="cmx-ch-n">' + dc.cols.length + ' accts</span></div></th>');
        } else {
          var cm = D.colMeta.get(dc.col.id);
          var fs = cm.node ? (D.findingsByNode.get(cm.node.id) || []) : [];
          h.push('<th role="columnheader" scope="col" class="cmx-ch cmx-ch-' + dc.col.kind + (hl ? ' cmx-hl' : '') + (cm.cov ? ' cmx-unread' : '') + '" data-r="-1" data-c="' + ci + '" tabindex="-1" data-col="' + esc(dc.col.id) + '" title="' + esc(dc.col.label + (cm.acct ? ' · ' + cm.acct.id : '') + (cm.note ? ' · ' + covWord(cm.note) + ': ' + (cm.note.detail || cm.note.reason || '') : '')) + '"><div class="cmx-ch-in">' + icon(cm.icon, 18) +
            '<span class="cmx-ch-n">' + esc(dc.col.label) + '</span>' +
            (cm.note ? '<span class="cmx-nr' + (cm.cov ? '' : ' cmx-nr-soft') + '">' + esc(covWord(cm.note)) + '</span>' : '') +
            (showFind && fs.length ? '<span class="cmx-sev cmx-sev-' + fs.reduce(function (a, f) { return sevMax(a, f.severity); }, 'low') + '" title="' + esc(fs.map(function (f) { return f.severity + ' · ' + f.id + ' · ' + f.title; }).join('\n')) + '"></span>' : '') + '</div></th>');
        }
      });
      h.push('</tr></thead>');
      // body, sectioned by row kind
      var ri = 0;
      KINDS.forEach(function (k) {
        var rs = rows.filter(function (r) { return r.kind === k[0]; });
        if (!rs.length) return;
        h.push('<tbody role="rowgroup" class="cmx-sec cmx-sec-' + k[0] + '"><tr role="row" class="cmx-sech"><th role="rowheader" scope="rowgroup" colspan="' + (dcols.length + 1) + '"><span class="cmx-sech-t">' + esc(k[1]) + ' \u00b7 ' + rs.length + '</span></th></tr>');
        rs.forEach(function (r) {
          var m = D.rowMeta.get(r.id), lens = lensFor(r, sets);
          var rowDim = S.layers && m.layers.length && !m.layers.filter(function (t) { return t !== 'detail' && t !== 'findings'; }).every(function (t) { return S.layersSet.has(t); });
          var fpS = Math.max(6, Math.min(18, 5 + Math.sqrt(m.fp || 0) * 3.4));
          h.push('<tr role="row" class="cmx-row' + (rowDim ? ' cmx-dim' : '') + '" data-row="' + esc(r.id) + '" aria-rowindex="' + (ri + 3) + '">');
          h.push('<th role="rowheader" scope="row" class="cmx-rh' + (S.hlRows.has(r.id) ? ' cmx-hl' : '') + (m.cov ? ' cmx-unread' : '') + '" data-r="' + ri + '" data-c="-1" tabindex="-1" title="' + esc(r.label + (m.recon ? ' · ' + m.recon : '') + ' · footprint ' + m.fp + (m.cov ? ' · ' + covWord(m.cov) + ': ' + (m.cov.detail || m.cov.reason || '') : '')) + '"><div class="cmx-rh-in">' +
            (lens ? '<span class="cmx-lensm cmx-lens-' + LENS[lens][0] + '" title="decision: ' + LENS[lens][2] + '">' + LENS[lens][1] + '<span class="cmx-sr"> ' + LENS[lens][2] + '</span></span>' : '<span class="cmx-lensm cmx-lens-none" aria-hidden="true"></span>') +
            '<span class="cmx-ri">' + icon(m.icon, 18) + '</span>' +
            '<span class="cmx-rl">' + esc(r.label) + (m.acct && String(r.label).indexOf('\u00b7') < 0 && String(r.label).indexOf(m.acct.name) < 0 ? '<span class="cmx-ra"> \u00b7 ' + esc(m.acct.name) + '</span>' : '') + '</span>' +
            (showRecon && m.recon ? '<span class="cmx-recon cmx-recon-' + esc(m.recon) + '">' + esc(RECON_ABBR[m.recon] || m.recon) + '</span>' : '') +
            (m.cov ? '<span class="cmx-nr cmx-nr-soft" title="' + esc(m.cov.scope + ' · ' + covWord(m.cov) + ' · ' + (m.cov.detail || m.cov.reason || '')) + '">?</span>' : '') +
            '<span class="cmx-fp" style="--s:' + fpS.toFixed(1) + 'px" title="scanned footprint ' + m.fp + '"><span class="cmx-sr">footprint ' + m.fp + '</span></span>' +
            (showFind && m.sev ? '<span class="cmx-sev cmx-sev-' + m.sev + '" title="' + m.sev + (m.find.length ? ' · ' + esc(m.find.map(function (f) { return f.id + ' ' + f.title; }).join(' | ')) : '') + '"><span class="cmx-sr">' + m.sev + '</span></span>' : '') +
            '</div></th>');
          dcols.forEach(function (dc, ci) {
            var cd = cellData(r, dc);
            var cls = 'cmx-cell cmx-v-' + cd.verdict;
            if (cd.cov && cd.verdict === 'none') cls += ' cmx-unread';
            if (showFind && cd.sev && (cd.sev === 'critical' || cd.sev === 'high')) cls += ' cmx-box-' + cd.sev;
            if (S.hl.has(cd.key) || (cd.keys && cd.keys.some(function (k2) { return S.hl.has(k2); }))) cls += ' cmx-hl';
            if (S.sel && S.sel.kind === 'cell' && S.sel.id === cd.key) cls += ' cmx-sel';
            if (!inLens(cd)) cls += ' cmx-dim';
            if (dc.agg) cls += ' cmx-agg';
            if (S.decision && cd.decision === S.decision) cls += ' cmx-indec';
            h.push('<td role="gridcell" class="' + cls + '" data-k="' + esc(cd.key) + '" data-r="' + ri + '" data-c="' + ci + '" tabindex="-1" aria-label="' + esc(cellLabel(r, dc, cd)) + '"' + (S.sel && S.sel.kind === 'cell' && S.sel.id === cd.key ? ' aria-selected="true"' : '') + '>' + glyphHtml(cd) + '</td>');
          });
          h.push('</tr>');
          ri++;
        });
        h.push('</tbody>');
      });
      if (!rows.length) h.push('<tbody><tr role="row"><td role="gridcell" colspan="' + (dcols.length + 1) + '" class="cmx-empty">no rows match the filter</td></tr></tbody>');
      table.setAttribute('aria-rowcount', String(rows.length + 2));
      table.setAttribute('aria-colcount', String(dcols.length + 1));
      table.setAttribute('aria-label', 'Reachability matrix');
      table.innerHTML = h.join('');
      S.trs = null; S.roving = null;
      S.fr = Math.min(S.fr, rows.length - 1); S.fc = Math.min(S.fc, dcols.length - 1);
      setRoving();
      stick();
      banner();
    }
    function stick() {
      var r1 = table.querySelector('.cmx-hr1');
      if (!r1) return;
      var h1 = r1.getBoundingClientRect().height;
      if (h1 > 0) table.style.setProperty('--cmx-h1', h1 + 'px');
      var cw = table.querySelector('.cmx-corner');
      if (cw && cw.offsetWidth) table.style.setProperty('--cmx-cw', cw.offsetWidth + 'px');
    }
    function cellAt(r, c) {
      if (r === -2) {
        var g = (S.dgroups || []).filter(function (gd) { return c >= gd.start && c < gd.start + gd.span; })[0];
        return g ? table.querySelector('th.cmx-gh[data-c="' + g.start + '"]') : null;
      }
      if (r === -1) { var hr = table.querySelector('.cmx-hr2'); return hr ? hr.children[c] || null : null; }
      if (!S.trs) S.trs = table.querySelectorAll('tr.cmx-row');
      var tr = S.trs[r]; return tr ? tr.children[c + 1] || null : null;
    }
    function setRoving() {
      if (S.roving && S.roving.isConnected) S.roving.setAttribute('tabindex', '-1');
      else { var prev = table.querySelectorAll('[tabindex="0"]'); for (var i = 0; i < prev.length; i++) prev[i].setAttribute('tabindex', '-1'); }
      var t = cellAt(S.fr, S.fc) || cellAt(0, 0) || cellAt(-1, 0);
      if (t) t.setAttribute('tabindex', '0');
      S.roving = t;
    }
    function moveTo(r, c, focus) {
      var nr = S.drows.length, nc = S.dcols.length;
      r = Math.max(-2, Math.min(nr - 1, r)); c = Math.max(-1, Math.min(nc - 1, c));
      if (r < 0 && c < 0) c = 0;
      S.fr = r; S.fc = c;
      setRoving();
      var t = cellAt(r, c);
      if (t && focus !== false) { t.focus({ preventScroll: true }); scrollIntoGrid(t); }
      return t;
    }
    function scrollIntoGrid(t) {
      var sr = scroller.getBoundingClientRect(), tr = t.getBoundingClientRect();
      var rh = table.querySelector('.cmx-corner'); var lw = rh ? rh.getBoundingClientRect().width : 0;
      var thead = table.querySelector('thead'); var th = thead ? thead.getBoundingClientRect().height : 0;
      if (t.tagName === 'TD' || t.classList.contains('cmx-ch')) {
        if (tr.left < sr.left + lw) scroller.scrollLeft -= (sr.left + lw - tr.left) + 4;
        else if (tr.right > sr.right) scroller.scrollLeft += tr.right - sr.right + 4;
      }
      if (t.tagName === 'TD' || t.classList.contains('cmx-rh')) {
        if (tr.top < sr.top + th) scroller.scrollTop -= (sr.top + th - tr.top) + 4;
        else if (tr.bottom > sr.bottom) scroller.scrollTop += tr.bottom - sr.bottom + 4;
      }
      // make sure the grid itself is on screen inside the page
      var pr = scroller.getBoundingClientRect();
      if (pr.top < 0 || pr.top > window.innerHeight - 80) { try { scroller.scrollIntoView({ block: 'nearest' }); } catch (e) { /* ignore */ } }
    }

    /* ---------- selection */
    // highlight without re-rendering: toggle classes on the existing grid
    function applyHl() {
      var agg = new Set();
      S.hl.forEach(function (k) {
        var p = k.split('|'); var col = D.colsById.get(p[1]);
        if (col) agg.add(p[0] + '|ou:' + (col.kind === 'jewel' ? '__jewels' : (D.colMeta.get(col.id).ou || '__root')));
      });
      var selKey = S.sel && S.sel.kind === 'cell' ? S.sel.id : null;
      var tds = table.querySelectorAll('td.cmx-cell');
      for (var i = 0; i < tds.length; i++) {
        var td = tds[i], k = td.getAttribute('data-k');
        var on = S.hl.has(k) || agg.has(k);
        if (on !== td.classList.contains('cmx-hl')) td.classList.toggle('cmx-hl', on);
        var sel = k === selKey;
        if (sel !== td.classList.contains('cmx-sel')) { td.classList.toggle('cmx-sel', sel); if (sel) td.setAttribute('aria-selected', 'true'); else td.removeAttribute('aria-selected'); }
      }
      var rhs = table.querySelectorAll('tr.cmx-row');
      for (var j = 0; j < rhs.length; j++) rhs[j].firstChild.classList.toggle('cmx-hl', S.hlRows.has(rhs[j].getAttribute('data-row')));
      var chs = table.querySelectorAll('th.cmx-ch, th.cmx-gh');
      for (var q = 0; q < chs.length; q++) {
        var c = chs[q], cid = c.getAttribute('data-col');
        c.classList.toggle('cmx-hl', cid ? S.hlCols.has(cid) : S.hlGroups.has(c.getAttribute('data-group')));
      }
    }
    function clearHl() { S.hl = new Set(); S.hlRows = new Set(); S.hlCols = new Set(); S.hlGroups = new Set(); }
    function addCells(set) { if (set) set.forEach(function (k) { S.hl.add(k); }); }
    function rowsByRef(id) { return D.rows.filter(function (r) { return r.ref === id || r.id === id; }); }
    function colsByRef(id) { return D.cols.filter(function (c) { return c.ref === id || c.id === id; }); }
    function highlight(sel) {
      clearHl();
      S.sel = sel;
      if (!sel) return;
      var id = sel.id;
      switch (sel.kind) {
        case 'cell': {
          var p = String(id).split('|');
          S.hl.add(id); S.hlRows.add(p[0]);
          if (String(p[1]).indexOf('ou:') === 0) S.hlGroups.add(p[1].slice(3)); else S.hlCols.add(p[1]);
          var ps = sel.paths || cellPaths(id);
          ps.forEach(function (pid) { addCells(D.pathCells.get(pid)); });
          break;
        }
        case 'path': addCells(D.pathCells.get(id)); break;
        case 'edge': addCells(D.edgeCells.get(id)); break;
        case 'finding': {
          var f = (model.findings || []).filter(function (x) { return x.id === id; })[0];
          if (f) { addCells(D.nodeCells.get(f.node)); rowsByRef(f.node).forEach(function (r) { S.hlRows.add(r.id); }); colsByRef(f.node).forEach(function (c) { S.hlCols.add(c.id); }); }
          break;
        }
        case 'account': colsByRef(id).forEach(function (c) { S.hlCols.add(c.id); }); break;
        case 'ou': S.hlGroups.add(id); (D.groupsById.get(id) || { cols: [] }).cols.forEach(function (c) { S.hlCols.add(c.id); }); break;
        default: // node, region
          rowsByRef(id).forEach(function (r) { S.hlRows.add(r.id); });
          colsByRef(id).forEach(function (c) { S.hlCols.add(c.id); });
          addCells(D.nodeCells.get(id));
          var n = D.nodes.get(id);
          if (n && n.account && !S.hlRows.size && !S.hlCols.size) colsByRef(n.account).forEach(function (c) { S.hlCols.add(c.id); });
      }
    }
    function cellPaths(key) {
      var p = String(key).split('|');
      if (String(p[1]).indexOf('ou:') === 0) {
        var g = D.groupsById.get(p[1].slice(3)); var s = new Set();
        (g ? g.cols : []).forEach(function (c) { var x = D.cells.get(cellKey(p[0], c.id)); if (x) (x.c.paths || []).forEach(function (q) { s.add(q); }); });
        return Array.from(s);
      }
      var x = D.cells.get(key); return x ? (x.c.paths || []) : [];
    }
    function showCellPanel(r, dc, cd) {
      if (!CM.panel || !CM.panel.show) return;
      var colName = dc.agg ? dc.g.name + ' (' + dc.cols.length + ' accounts)' : dc.col.label;
      var ps = cd.paths.map(function (pid) { return D.paths.get(pid); }).filter(Boolean)
        .sort(function (a, b) { return (SEVW[b.severity] || 0) - (SEVW[a.severity] || 0); });
      var html = '<div class="cmx-panel">' +
        '<p class="cmx-pv">' + glyphHtml({ verdict: cd.verdict, glyph: cd.glyph, cov: cd.cov, paths: [] }) + ' ' +
        esc(cellWord(cd)) + (cd.tag ? ' · ' + esc(cd.tag) : '') +
        (cd.paths.length ? ' · ' + cd.paths.length + ' path' + (cd.paths.length > 1 ? 's' : '') : '') + '</p>' +
        (cd.note ? '<p class="cmx-pnote">' + esc(cd.note) + '</p>' : '') +
        (cd.cov ? '<p class="cmx-pnote">coverage: ' + esc(cd.cov.status + ' · ' + cd.cov.scope + (cd.cov.reason ? ' · ' + cd.cov.reason : '')) + '</p>' : '') +
        (ps.length ? '<ol class="cmx-plist">' + ps.map(function (p) {
          return '<li><span class="cmx-sev cmx-sev-' + esc(p.severity) + '" aria-hidden="true"></span><b>' + esc(p.title) + '</b> <span class="cmx-psev">' + esc(p.severity) + '</span>' +
            '<p class="cmx-psteps">' + (p.steps || []).map(function (s) { var n = D.nodes.get(s) || D.regions.get(s); return esc(n ? (n.name || n.label) : s); }).join(' \u2192 ') + '</p>' +
            (p.story ? '<p class="cmx-pstory">' + esc(p.story) + '</p>' : '') +
            '<button type="button" class="cmx-btn" data-cmx-stack="' + esc(p.id) + '">show on stack</button> ' +
            '<button type="button" class="cmx-btn" data-cmx-path="' + esc(p.id) + '">highlight</button></li>';
        }).join('') + '</ol>' : '') + '</div>';
      CM.panel.show({ title: r.label + ' \u2192 ' + colName, html: html, ref: ps.length ? { kind: 'path', id: ps[0].id } : { kind: m0(r).reg ? 'region' : 'node', id: r.ref } });
    }
    function m0(r) { return D.rowMeta.get(r.id); }
    function selectCellAt(ri, ci) {
      var r = S.drows[ri], dc = S.dcols[ci];
      if (!r || !dc) return;
      var cd = cellData(r, dc);
      var det = { kind: 'cell', id: cd.key, row: r.id, col: dc.agg ? null : dc.col.id, ou: dc.agg ? dc.g.id : undefined, paths: cd.paths.slice(), source: 'matrix' };
      highlight(det); applyHl(); moveTo(ri, ci);
      bus.emit('select', det);
      showCellPanel(r, dc, cd);
    }
    function activate(t) {
      if (!t) return;
      var r = +t.getAttribute('data-r'), c = +t.getAttribute('data-c');
      if (t.tagName === 'TD') { selectCellAt(r, c); return; }
      if (t.classList.contains('cmx-gh') || t.classList.contains('cmx-ch-agg')) { toggleGroup(t.getAttribute('data-group'), r, c); return; }
      if (t.classList.contains('cmx-ch')) {
        var col = D.colsById.get(t.getAttribute('data-col'));
        var cm = D.colMeta.get(col.id);
        var det = col.kind === 'account' ? { kind: 'account', id: col.ref } : { kind: 'node', id: col.ref };
        highlight(det); applyHl(); moveTo(r, c);
        bus.emit('select', det);
        if (CM.panel && CM.panel.show && cm.cov) CM.panel.show({ title: col.label, html: '<p>not read · ' + esc(cm.cov.reason || cm.cov.status) + '</p>' });
        return;
      }
      if (t.classList.contains('cmx-rh')) {
        var row = S.drows[r]; var m = D.rowMeta.get(row.id);
        var d2 = { kind: m.reg ? 'region' : 'node', id: row.ref };
        highlight(d2); applyHl(); moveTo(r, c);
        bus.emit('select', d2);
      }
    }
    function toggleGroup(gid, r, c) {
      var g = D.groupsById.get(gid); if (!g || g.kind !== 'ou' || g.cols.length < 2) {
        if (g) { var d = { kind: 'ou', id: gid }; highlight(d); applyHl(); bus.emit('select', d); }
        return;
      }
      g.collapsed = !g.collapsed;
      render();
      var gd = S.dgroups.filter(function (x) { return x.g.id === gid; })[0];
      moveTo(r, gd ? gd.start : c);
    }
    function clearSel(emit) {
      highlight(null); applyHl();
      if (emit) { bus.emit('select', { kind: null, id: null, source: 'matrix' }); if (CM.panel && CM.panel.clear) CM.panel.clear(); }
    }

    /* ---------- events (delegated) */
    table.addEventListener('click', function (ev) {
      var t = ev.target.closest('td.cmx-cell, th.cmx-rh, th.cmx-ch, th.cmx-gh');
      if (!t || !table.contains(t)) return;
      activate(t);
    });
    table.addEventListener('focusin', function (ev) {
      var t = ev.target.closest('[data-r]');
      if (t) { S.fr = +t.getAttribute('data-r'); S.fc = +t.getAttribute('data-c'); setRoving(); }
    });
    table.addEventListener('keydown', function (ev) {
      var k = ev.key, r = S.fr, c = S.fc;
      var page = Math.max(1, Math.floor(scroller.clientHeight / 30) - 2);
      var handled = true;
      if (k === 'ArrowRight') moveTo(r, r === -2 ? nextGroupStart(c, 1) : c + 1);
      else if (k === 'ArrowLeft') moveTo(r, r === -2 ? nextGroupStart(c, -1) : c - 1);
      else if (k === 'ArrowDown') moveTo(r + 1, c);
      else if (k === 'ArrowUp') moveTo(r - 1, c);
      else if (k === 'Home') moveTo(ev.ctrlKey ? 0 : r, -1);
      else if (k === 'End') moveTo(ev.ctrlKey ? S.drows.length - 1 : r, S.dcols.length - 1);
      else if (k === 'PageDown') moveTo(r + page, c);
      else if (k === 'PageUp') moveTo(r - page, c);
      else if (k === 'Enter' || k === ' ') activate(cellAt(r, c));
      else if (k === 'Escape') { clearSel(true); moveTo(S.fr, S.fc); }
      else handled = false;
      if (handled) { ev.preventDefault(); ev.stopPropagation(); }
    });
    function nextGroupStart(c, dir) {
      var gs = S.dgroups || []; var i = gs.findIndex(function (gd) { return c >= gd.start && c < gd.start + gd.span; });
      var j = Math.max(0, Math.min(gs.length - 1, i + dir)); return gs[j] ? gs[j].start : c;
    }
    el.querySelector('.cmx-search input').addEventListener('input', function (ev) { S.q = ev.target.value; render(); });
    el.querySelector('.cmx-search input').addEventListener('keydown', function (ev) { if (ev.key === 'Escape') { ev.target.value = ''; S.q = ''; render(); ev.stopPropagation(); } });
    el.querySelector('.cmx-sort select').addEventListener('change', function (ev) { S.sort = ev.target.value; render(); });
    $('.cmx-tools').addEventListener('click', function (ev) {
      var b = ev.target.closest('.cmx-chip');
      if (b) {
        var on = b.getAttribute('aria-pressed') !== 'true';
        b.setAttribute('aria-pressed', String(on));
        var set = b.getAttribute('data-group') === 'kind' ? S.kinds : S.recon, v = b.getAttribute('data-val');
        if (on) set.add(v); else set.delete(v);
        render(); return;
      }
      if (ev.target.closest('.cmx-collapse-all')) { D.groups.forEach(function (g) { if (g.kind === 'ou' && g.cols.length > 1) g.collapsed = true; }); render(); }
      if (ev.target.closest('.cmx-expand-all')) { D.groups.forEach(function (g) { g.collapsed = false; }); render(); }
    });
    var csvA = $('.cmx-csv');
    function csvText() {
      var q = function (v) { v = String(v == null ? '' : v); return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };
      var out = [['row', 'kind', 'recon'].concat(S.dcols.map(function (dc) { return dc.agg ? dc.g.name + ' (' + dc.cols.length + ' accounts)' : dc.col.label; })).map(q).join(',')];
      S.drows.forEach(function (r) {
        var m = D.rowMeta.get(r.id);
        out.push([r.label, r.kind, m.recon].concat(S.dcols.map(function (dc) {
          var cd = cellData(r, dc);
          var v = (cd.verdict === 'none' && cd.glyph && GLYPH[cd.glyph]) ? cd.glyph : (cd.cov && cd.verdict === 'none') ? 'not read' : cd.verdict;
          if (cd.tag && cd.verdict !== 'none') v += ' ' + cd.tag;
          return v + (cd.paths.length ? ' (' + cd.paths.length + ')' : '') + (cd.sev ? ' ' + cd.sev : '');
        })).map(q).join(','));
      });
      return out.join('\r\n') + '\r\n';
    }
    // data: URL download (the page CSP forbids blob: and network); copy-to-clipboard as a fallback
    csvA.addEventListener('click', function () {
      csvA.href = 'data:text/csv;charset=utf-8,' + encodeURIComponent('\ufeff' + csvText());
      csvA.download = 'cloudmap-matrix-' + ((model.scan || {}).scan_id || 'scan') + '.csv';
    });
    $('.cmx-copy').addEventListener('click', function () {
      var b = this, txt = csvText();
      function done(ok) { b.textContent = ok ? 'copied' : 'copy failed'; setTimeout(function () { b.textContent = 'copy CSV'; }, 1500); }
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(txt).then(function () { done(true); }, function () { done(fallbackCopy(txt)); });
      else done(fallbackCopy(txt));
    });
    function fallbackCopy(txt) {
      var ta = document.createElement('textarea'); ta.value = txt; ta.setAttribute('readonly', ''); ta.style.position = 'fixed'; ta.style.opacity = '0';
      el.appendChild(ta); ta.select(); var ok = false; try { ok = document.execCommand('copy'); } catch (e) { ok = false; } el.removeChild(ta); return ok;
    }
    // inset
    var inset = insetSvg(D, uid);
    if (inset) $('.cmx-inset-box').innerHTML = inset; else $('.cmx-inset').hidden = true;
    $('.cmx-inset-box').addEventListener('click', function (ev) {
      var g = ev.target.closest('.cmx-in-node'); if (!g) return;
      var id = g.getAttribute('data-id'); if (id === '__www') return;
      var d = { kind: 'node', id: id }; highlight(d); applyHl(); markInset(); bus.emit('select', d);
    });
    function markInset() {
      var gs = el.querySelectorAll('.cmx-in-node');
      for (var i = 0; i < gs.length; i++) gs[i].classList.toggle('cmx-hl', !!(S.sel && S.sel.id === gs[i].getAttribute('data-id')));
      var ls = el.querySelectorAll('.cmx-inset line[data-edge]');
      var pe = new Set();
      if (S.sel) {
        var ps = S.sel.kind === 'cell' ? (S.sel.paths || cellPaths(S.sel.id)) : S.sel.kind === 'path' ? [S.sel.id] : [];
        ps.forEach(function (p) { var pp = D.paths.get(p); if (pp) (pp.edges || []).forEach(function (e) { pe.add(e); }); });
        if (S.sel.kind === 'edge') pe.add(S.sel.id);
      }
      for (var j = 0; j < ls.length; j++) ls[j].classList.toggle('cmx-hl', pe.has(ls[j].getAttribute('data-edge')));
    }
    // panel buttons live outside the view: one delegated listener per mount
    function onDocClick(ev) {
      var b = ev.target.closest && ev.target.closest('[data-cmx-stack],[data-cmx-path]');
      if (!b || el.contains(b)) return;
      var pid = b.getAttribute('data-cmx-stack') || b.getAttribute('data-cmx-path');
      if (b.hasAttribute('data-cmx-path')) { var d = { kind: 'path', id: pid }; highlight(d); applyHl(); markInset(); bus.emit('select', d); return; }
      showOnStack({ kind: 'path', id: pid });
    }
    document.addEventListener('click', onDocClick);
    function showOnStack(det) {
      if (typeof CM.showOnStack === 'function') { CM.showOnStack(det); return; }
      if (typeof CM.setView === 'function') CM.setView('stack3d');
      else if (typeof CM.showView === 'function') CM.showView('stack3d');
      else { var tab = document.querySelector('[role="tab"][data-view="stack3d"],[role="tab"][aria-controls*="stack3d"]'); if (tab) tab.click(); }
      bus.emit('focus', det);
    }

    /* ---------- bus */
    var offs = [];
    function on(type, fn) { var o = bus.on(type, fn); if (typeof o === 'function') offs.push(o); }
    on('select', function (d) {
      if (!d || d.source === 'matrix') return;
      if (!d.kind || d.id == null) { highlight(null); applyHl(); markInset(); return; }
      highlight(d); applyHl(); markInset();
    });
    on('focus', function (d) { if (d) focusOn(d); });
    on('layers', function (d) {
      var arr = d && (d.on instanceof Set ? Array.from(d.on) : d.on);
      S.layers = arr ? arr.slice() : null; S.layersSet = new Set(S.layers || []);
      var pre = S.preset && CM.PRESETS && CM.PRESETS[S.preset];
      if (pre && S.layers && (pre.length !== S.layers.length || pre.some(function (t) { return !S.layersSet.has(t); }))) S.preset = null;
      render(); markInset();
    });
    on('preset', function (d) { S.preset = d && d.name || null; banner(); });
    on('decision', function (d) { S.decision = d && d.id || null; render(); });
    on('view', function (d) { if (d && d.name === 'matrix') requestAnimationFrame(stick); });

    function focusOn(d) {
      var id = d.id, rIdx = -1, cIdx = -1;
      function findRow(f) { return S.drows.findIndex(f); }
      function findCol(f) { return S.dcols.findIndex(f); }
      function expandFor(colId) {
        var col = D.colsById.get(colId); if (!col) return;
        var g = D.groupsById.get(col.kind === 'jewel' ? '__jewels' : (D.colMeta.get(col.id).ou || '__root'));
        if (g && g.collapsed) { g.collapsed = false; render(); }
      }
      if (d.kind === 'cell') {
        var p = String(id).split('|');
        if (p[1] && p[1].indexOf('ou:') !== 0) expandFor(p[1]);
        rIdx = findRow(function (r) { return r.id === p[0]; });
        cIdx = findCol(function (dc) { return dc.id === p[1]; });
      } else if (d.kind === 'path') {
        var ks = Array.from(D.pathCells.get(id) || []);
        if (ks.length) { var pp = ks[0].split('|'); expandFor(pp[1]); rIdx = findRow(function (r) { return r.id === pp[0]; }); cIdx = findCol(function (dc) { return dc.id === pp[1]; }); }
      } else if (d.kind === 'ou') {
        var g = D.groupsById.get(id); if (g) { cIdx = (S.dgroups.filter(function (x) { return x.g.id === id; })[0] || {}).start; }
        if (cIdx != null && cIdx >= 0) { var th = table.querySelector('th.cmx-gh[data-group="' + id + '"]'); if (th) { th.focus({ preventScroll: true }); scrollIntoGrid(table.querySelector('[data-r="-1"][data-c="' + cIdx + '"]') || th); } return; }
      } else {
        var ref = id;
        if (d.kind === 'finding') { var f = (model.findings || []).filter(function (x) { return x.id === id; })[0]; if (f) ref = f.node; }
        rIdx = findRow(function (r) { return r.ref === ref || r.id === ref; });
        var cols = colsByRef(ref);
        if (!cols.length) { var n = D.nodes.get(ref); if (n && n.account) cols = colsByRef(n.account); }
        if (cols.length) { expandFor(cols[0].id); cIdx = findCol(function (dc) { return !dc.agg && dc.col.id === cols[0].id; }); if (cIdx < 0) cIdx = findCol(function (dc) { return dc.agg && dc.cols.indexOf(cols[0]) >= 0; }); }
        if (rIdx < 0 && cIdx < 0) { var ks2 = Array.from(D.nodeCells.get(ref) || []); if (ks2.length) { var q = ks2[0].split('|'); rIdx = findRow(function (r) { return r.id === q[0]; }); cIdx = findCol(function (dc) { return dc.id === q[1]; }); } }
      }
      if (rIdx < 0 && cIdx < 0) return;
      var t = moveTo(rIdx < 0 ? -1 : rIdx, cIdx < 0 ? -1 : cIdx, false);
      if (t) {
        if (el.offsetParent !== null) t.focus({ preventScroll: true });
        scrollIntoGrid(t);
        t.classList.add('cmx-flash'); setTimeout(function () { t.classList.remove('cmx-flash'); }, 1200);
      }
    }

    var ro = null;
    if (window.ResizeObserver) { ro = new ResizeObserver(function () { stick(); }); ro.observe(scroller); }

    legend(); foot(); render(); markInset();
    // initial state from the shell, when it already has one
    if (CM.layers && CM.layers.on) { S.layers = Array.from(CM.layers.on); S.layersSet = new Set(S.layers); render(); }

    el.__cmx = {
      S: S, D: D, render: render, csv: csvText, stick: stick,
      destroy: function () { document.removeEventListener('click', onDocClick); if (ro) ro.disconnect(); offs.forEach(function (f) { try { f(); } catch (e) { /* ignore */ } }); }
    };
  }

  CM.views.register('matrix', {
    title: 'Reachability matrix',
    mount: mount,
    unmount: function (el) { if (el.__cmx) el.__cmx.destroy(); el.innerHTML = ''; },
    resize: function (el) { if (el.__cmx) el.__cmx.stick(); }
  });
})();
