// The 3D map. Every position is computed from CM.model: the planes, one floor-plan strip per account packed by OU, VPC
// boxes with their subnets, the globe's regions placed by kind, the on-prem block.
(function () {
  'use strict';
  var M = CM.model, esc = CM.esc;
  function f1(n) { return Math.round(n * 10) / 10; }
  function el(tag, attrs, parent) { var e = document.createElementNS('http://www.w3.org/2000/svg', tag); if (attrs) for (var k in attrs) e.setAttribute(k, attrs[k]); if (parent) parent.appendChild(e); return e; }

  // kind of connection -> [style class, width, end marker, name]
  var LINES = {
    internet: ['inet', 3, 'arrow', 'internet path'], latent: ['latent', 2, 'bar', 'latent: a rule allows it, but nothing can come in now'],
    nat_egress: ['nat', 2.6, 'arrow', 'egress through NAT'], vpn: ['vpn', 2.8, 'bar', 'VPN'],
    tgw_attachment: ['att', 2.4, 'circle', 'between VPCs: transit gateway or peering'], endpoint: ['ep', 3.2, 'diamond', 'VPC endpoint path'],
    route_assoc: ['assoc', 1.2, null, 'route or route table'], trust: ['trust', 2, 'arrow', 'trust: who can become this identity'],
    sso_assignment: ['sso', 2.2, 'ocircle', 'Identity Center assignment'], data_access: ['data', 2.8, 'square', 'data access'],
    grant: ['policy', 2.6, 'odiamond', 'grant in a resource policy'], dns: ['dns', 1.3, null, 'DNS record'],
    hierarchy: ['ctx', 1.3, null, 'member of'], pin: ['pin', 1.4, null, 'works together: runs as, sends to, shared with']
  };
  var KNOWN = {
    OURS: 'belongs to this organization', NAMED: 'named in the inventory', VENDOR: 'a known vendor', CLOUD_RANGE: 'an address range of a cloud provider',
    SPECIAL: 'any address, or a reserved range', UNIDENTIFIED: 'nothing in the scan says who this is'
  };
  function markerD(kind, tipP, dir, s) {
    var dx = dir[0], dy = dir[1], px = -dy, py = dx, x = tipP[0], y = tipP[1];
    function pt(a, b) { return f1(x + dx * a + px * b) + ' ' + f1(y + dy * a + py * b); }
    if (kind === 'arrow') return 'M' + pt(0, 0) + 'L' + pt(-9 * s, 4.6 * s) + 'L' + pt(-9 * s, -4.6 * s) + 'Z';
    if (kind === 'bar') return 'M' + pt(-1.5 * s, 6 * s) + 'L' + pt(1.5 * s, 6 * s) + 'L' + pt(1.5 * s, -6 * s) + 'L' + pt(-1.5 * s, -6 * s) + 'Z';
    if (kind === 'diamond' || kind === 'odiamond') return 'M' + pt(0, 0) + 'L' + pt(-5 * s, 4.5 * s) + 'L' + pt(-10 * s, 0) + 'L' + pt(-5 * s, -4.5 * s) + 'Z';
    if (kind === 'square') return 'M' + pt(0, 3.5 * s) + 'L' + pt(-7 * s, 3.5 * s) + 'L' + pt(-7 * s, -3.5 * s) + 'L' + pt(0, -3.5 * s) + 'Z';
    var r = 3.8 * s, cx = x - dx * r, cy = y - dy * r;
    return 'M' + f1(cx - r) + ' ' + f1(cy) + 'a' + f1(r) + ' ' + f1(r) + ' 0 1 0 ' + f1(2 * r) + ' 0a' + f1(r) + ' ' + f1(r) + ' 0 1 0 ' + f1(-2 * r) + ' 0Z';
  }
  function glyphPath(kind) {
    if (kind === 'ok') return 'M-3 0.2l2 2.2 4-4.6';
    if (kind === 'bad') return 'M-2.4-2.4l4.8 4.8M2.4-2.4l-4.8 4.8';
    return 'M-2-1.6a2 2 0 1 1 2.6 1.9c-.6.3-.6.7-.6 1.3M0 3.2v.2';
  }
  function sevBadge(sev, parent, x, y) {
    if (sev === 'crit') return el('path', { 'class': 's3d-b-crit s3d-bdg', d: 'M' + x + ' ' + (y - 5) + 'l5 5-5 5-5-5z' }, parent);
    if (sev === 'med' || sev === 'low') return el('rect', { 'class': 's3d-b-' + sev + ' s3d-bdg', x: x - 4, y: y - 4, width: 8, height: 8 }, parent);
    return el('path', { 'class': 's3d-b-high s3d-bdg', d: 'M' + x + ' ' + (y - 5) + 'l5.4 9.4h-10.8z' }, parent);
  }
  function reconBadge(rc, parent, x, y) {
    var c = 's3d-rb s3d-c-' + rc;
    if (rc === 'OURS') return el('circle', { 'class': c, cx: x, cy: y, r: 4.2 }, parent);
    if (rc === 'NAMED') return el('rect', { 'class': c, x: x - 4, y: y - 4, width: 8, height: 8 }, parent);
    if (rc === 'VENDOR') return el('path', { 'class': c, d: 'M' + x + ' ' + (y - 5) + 'l5 5-5 5-5-5z' }, parent);
    if (rc === 'CLOUD_RANGE') return el('path', { 'class': c, d: 'M' + (x - 4.6) + ' ' + y + 'l2.3-4h4.6l2.3 4-2.3 4h-4.6z' }, parent);
    if (rc === 'SPECIAL') return el('circle', { 'class': c, cx: x, cy: y, r: 4, style: 'stroke-dasharray:2 1.4' }, parent);
    return el('path', { 'class': c, d: 'M' + x + ' ' + (y - 5.5) + 'l1.6 3.6 3.9.3-3 2.5.9 3.8-3.4-2-3.4 2 .9-3.8-3-2.5 3.9-.3z' }, parent);
  }

  // every line style, badge and symbol that this map uses, for the side panel
  CM.legend = function () {
    function row(draw, text) { var s = el('svg', { viewBox: '0 0 48 22', 'aria-hidden': 'true' }); draw(s); return s.outerHTML + '<span>' + esc(text) + '</span>'; }
    function part(title, rows) { return rows.length ? '<h4>' + title + '</h4><div class="s3d-leg">' + rows.join('') + '</div>' : ''; }
    var kinds = new Set(M.edges.map(function (e) { return e.kind; })), known = new Set(M.globe.regions.concat(M.onprem || []).map(function (r) { return r.recon_class; })), types = new Map();
    M.nodes.forEach(function (n) { if (n.layers.indexOf('detail') < 0 && n.type !== 'unread' && !types.has(n.type)) types.set(n.type, n.icon); });
    return part('Show: Risks', [
      row(function (s) { el('path', { 'class': 's3d-cn s3d-k-inet', d: 'M3 11H42', style: 'stroke-width:3' }, s); }, 'strong: what a critical or high finding or attack path is about'),
      row(function (s) { el('path', { 'class': 's3d-cn s3d-k-inet', d: 'M3 11H42', style: 'stroke-width:3;opacity:.6' }, s); }, 'lighter: a medium or low finding or path, a missing or unknown control (on a trust: from outside), an unidentified party'),
      row(function (s) { el('path', { 'class': 's3d-cn s3d-k-inet', d: 'M3 11H42', style: 'stroke-width:3;opacity:.1' }, s); }, 'faint: nothing found about it; context lines (pins, hierarchy, DNS, route tables) show on selection'),
      row(function (s) { el('path', { 'class': 's3d-cn s3d-k-inet', d: 'M3 11H42', style: 'stroke-width:3' }, s); var g = el('g', { 'class': 's3d-bn', transform: 'translate(24 11)' }, s); el('rect', { 'class': 's3d-f-inet', x: -11, y: -8, width: 22, height: 16, rx: 8 }, g); el('text', { y: 4 }, g).textContent = '×7'; }, 'several lines of one kind between the outside and one VPC or account: click it to split it')]) +
      part('Lines', Object.keys(LINES).filter(function (k) { return kinds.has(k); }).map(function (k) {
      var L = LINES[k], open = L[2] && L[2].charAt(0) === 'o';
      return row(function (s) {
        el('path', { 'class': 's3d-cn s3d-k-' + L[0], d: 'M3 11H42', style: 'stroke-width:' + (k === 'trust' ? L[1] + 2.4 : L[1]) }, s);
        if (k === 'trust') el('path', { 'class': 's3d-cn s3d-k-in', d: 'M3 11H42', style: 'stroke-width:1.4' }, s);
        if (L[2]) el('path', { 'class': open ? 's3d-cn s3d-k-' + L[0] : 's3d-f-' + L[0], d: markerD(L[2], [46, 11], [1, 0], 1), style: open ? 'fill:var(--surface);stroke-width:1.8;stroke-dasharray:none' : '' }, s);
      }, L[3]);
    })) + part('On a line', [['ok', 'the control is there'], ['bad', 'the control is missing'], ['unk', 'not visible to the scanner']].map(function (g) {
      return row(function (s) { el('circle', { 'class': 's3d-gc s3d-gc-' + g[0], r: 6.5, cx: 24, cy: 11 }, s); el('path', { 'class': 's3d-gp s3d-gp-' + g[0], d: glyphPath(g[0]), transform: 'translate(24 11)' }, s); }, g[1]);
    })) + part('Findings', [['crit', 'critical'], ['high', 'high'], ['med', 'medium or low (in Risks: on selection)']].map(function (g) { return row(function (s) { sevBadge(g[0], s, 24, 11); }, g[1]); })) +
      part('Outside parties', Object.keys(KNOWN).filter(function (k) { return known.has(k); }).map(function (k) { return row(function (s) { reconBadge(k, s, 24, 11); }, k.toLowerCase().replace('_', ' ') + ': ' + KNOWN[k]); })) +
      part('Plates', [
        row(function (s) { el('rect', { 'class': 's3d-plate s3d-plate-hz', x: 14, y: 1, width: 20, height: 20, rx: 5 }, s); }, 'reachable from outside now, or as soon as a route opens'),
        row(function (s) { el('rect', { 'class': 's3d-plate', x: 17, y: 0, width: 18, height: 18, rx: 5 }, s); el('rect', { 'class': 's3d-plate', x: 13, y: 4, width: 18, height: 18, rx: 5 }, s); }, '×N: look-alikes; select it for the list'),
        row(function (s) { el('rect', { 'class': 's3d-plate', x: 14, y: 1, width: 20, height: 20, rx: 5 }, s); el('rect', { fill: 'url(#s3d-hatch)', x: 14, y: 1, width: 20, height: 20, rx: 5 }, s); el('text', { 'class': 's3d-unk', x: 24, y: 17 }, s).textContent = '?'; }, 'not read: unknown, not safe')]) +
      part('Symbols', Array.from(types).sort().map(function (x) { return row(function (s) { el('use', { href: '#ic-' + x[1], x: 14, y: 1, width: 20, height: 20 }, s); }, x[0].replace(/^AWS::/, '').replace(/::|-/g, ' ')); }));
  };

  CM.stack3d = function (host) {
    var bus = CM.bus, D2R = Math.PI / 180;
    function on(t, ev, fn, o) { t.addEventListener(ev, fn, o); }

    /* ================= DOM ================= */
    var root = document.createElement('div');
    root.className = 's3d';
    root.innerHTML =
      '<div class="s3d-bar" role="toolbar" aria-label="3D stack controls">' +
      '<span class="s3d-grp" role="group" aria-label="What to show"><span class="s3d-grp-l">Show</span><button type="button" class="s3d-btn" data-quiet="1" aria-pressed="true" title="what has a finding or is on an attack path is strong and named; the rest fades, context lines wait for a selection, and lines to one outside party merge per account">Risks</button><button type="button" class="s3d-btn" data-quiet="0" aria-pressed="false" title="every line on its own, at full strength">All</button></span>' +
      '<label class="s3d-rngw">Tilt <input class="s3d-rng" type="range" min="12" max="90" step="1" value="26" data-rng="tilt" aria-label="Tilt in degrees"><span class="s3d-out" data-out="tilt">26°</span></label>' +
      '<label class="s3d-rngw">Explode <input class="s3d-rng" type="range" min="100" max="1000" step="5" value="300" data-rng="explode" aria-label="Distance between planes"><span class="s3d-out" data-out="explode">300</span></label>' +
      '<label class="s3d-rngw">Rotate <input class="s3d-rng" type="range" min="-180" max="180" step="1" value="-7" data-rng="yaw" aria-label="Rotation in degrees"><span class="s3d-out" data-out="yaw">-7°</span></label>' +
      '<span class="s3d-grp" role="group" aria-label="Camera"><span class="s3d-grp-l">Zoom</span><button type="button" class="s3d-btn" data-cam="in" aria-label="Zoom in">+</button><button type="button" class="s3d-btn" data-cam="out" aria-label="Zoom out">−</button><button type="button" class="s3d-btn" data-cam="fit">fit</button><button type="button" class="s3d-btn" data-cam="reset" title="reset the camera">reset</button><span class="s3d-out" data-out="zoom">1.0×</span></span>' +
      '<span class="s3d-grp" role="group" aria-label="Drag mode"><span class="s3d-grp-l">Drag</span><button type="button" class="s3d-btn" data-dmode="pan" aria-pressed="true">Pan</button><button type="button" class="s3d-btn" data-dmode="rotate" aria-pressed="false">Rotate</button></span>' +
      '<span class="s3d-grp" role="group" aria-label="Arrange"><button type="button" class="s3d-btn" data-arrange aria-pressed="false" title="show grips on the planes, the globe and the on-prem block">Arrange</button><button type="button" class="s3d-btn" data-resetlay title="restore the default arrangement">reset layout</button></span>' +
      '<span class="s3d-grp s3d-tour" role="group" aria-label="Tour the regions"><span class="s3d-grp-l">Tour</span><button type="button" class="s3d-btn" data-tour="-1" aria-label="Previous area">‹</button><button type="button" class="s3d-btn" data-tour="1" aria-label="Next area">›</button></span>' +
      '</div>' +
      '<div class="s3d-stage" tabindex="0" role="application" aria-roledescription="3D stack" aria-label="Exploded 3D stack of the organization. Arrow keys pan, Shift and the arrow keys rotate, plus and minus zoom, 0 fits, Tab moves between items, Enter selects, Escape clears.">' +
      '<svg class="s3d-svg" role="img" aria-label="cloudmap stack" xmlns="http://www.w3.org/2000/svg"><defs>' +
      '<filter id="s3d-blur" x="-15%" y="-15%" width="130%" height="130%"><feGaussianBlur stdDeviation="7"/></filter>' +
      M.planes.map(function (pl) { var p = pl.id; return '<linearGradient id="s3d-g-' + p + '" x1="0" y1="0" x2="0" y2="1"><stop offset="0" class="s3d-st-' + p + '-0"/><stop offset="1" class="s3d-st-' + p + '-1"/></linearGradient>'; }).join('') +
      '<radialGradient id="s3d-globeg" cx="0.38" cy="0.32" r="0.8"><stop offset="0" class="s3d-gg-0"/><stop offset="1" class="s3d-gg-1"/></radialGradient>' +
      '<pattern id="s3d-hatch" width="5" height="5" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><path d="M0 0v5" class="s3d-hatch"/></pattern>' +
      '<clipPath id="s3d-miniclip"><rect x="2" y="2" width="166" height="106" rx="3"/></clipPath>' +
      '</defs><g class="s3d-scene"></g></svg>' +
      '<button type="button" class="s3d-btn s3d-back-btn" data-back hidden>← Back to the stack</button>' +
      '<div class="s3d-tip" role="tooltip" hidden></div>' +
      '<div class="s3d-hint" aria-hidden="true">drag: pan · right- or Alt-drag / ring: rotate · wheel: zoom · drag the globe to spin it</div>' +
      '<div class="s3d-orbit" title="drag to orbit (rotate and tilt)" role="slider" aria-label="Orbit control: drag, or focus and use the arrow keys" aria-valuenow="0" tabindex="0"><svg viewBox="-24 -24 48 48" aria-hidden="true"><circle r="17" class="s3d-orb-ring"/><path class="s3d-orb-ar" d="M-6 -19.5l6 -3 6 3M-6 19.5l6 3 6 -3M-19.5 -6l-3 6 3 6M19.5 -6l3 6 -3 6"/><circle r="4" class="s3d-orb-dot"/></svg></div>' +
      '<div class="s3d-mini" aria-label="Navigator: drag to move the view"><svg viewBox="0 0 170 110"><g class="s3d-mini-g"></g><polygon class="s3d-mini-vp" clip-path="url(#s3d-miniclip)"/></svg></div>' +
      '<div class="s3d-gnav" hidden><button type="button" class="s3d-gbtn" data-gstep="-1" aria-label="Spin the globe to the previous region">‹</button><button type="button" class="s3d-gbtn" data-gstep="1" aria-label="Spin the globe to the next region">›</button></div>' +
      '</div><div class="s3d-hidden" aria-live="polite"></div>';
    host.appendChild(root);
    function q(s) { return root.querySelector(s); }
    function qa(s) { return Array.prototype.slice.call(root.querySelectorAll(s)); }
    var svg = q('.s3d-svg'), scene = q('.s3d-scene'), stage = q('.s3d-stage'), tip = q('.s3d-tip'), hiddenMsg = q('.s3d-hidden'), backBtn = q('.s3d-back-btn');
    var HAS_IC = {};
    function hasIcon(k) { if (HAS_IC[k] == null) HAS_IC[k] = !!document.getElementById('ic-' + k); return HAS_IC[k]; }
    function icon(k, fb) { return hasIcon(k) ? k : (fb && hasIcon(fb) ? fb : (hasIcon('generic-app') ? 'generic-app' : k)); }

    /* ================= model → internal scene data ================= */
    var ORG = M.org, ROOT_ID = ORG.root.id;
    var PL = {}, PLANE_IDS = {};
    M.planes.forEach(function (p, i) { PL[p.id] = { id: p.id, n: i + 1, name: p.name.toUpperCase() }; PLANE_IDS[p.id] = 1; });
    PL.outside = { id: 'outside', n: 0, name: 'OUTSIDE' };
    var ORDER0 = M.planes.map(function (p) { return p.id; }), ORDER = ORDER0.slice(), IDX = {};
    ORDER.forEach(function (p, i) { IDX[p] = i; });
    var THICK = {}; ORDER.forEach(function (p) { THICK[p] = p === 'accounts' ? 36 : 12; });
    var SLAB = 36;

    var ouById = {}, acctById = {};
    ORG.ous.forEach(function (o) { ouById[o.id] = o; });
    ORG.accounts.forEach(function (a) { acctById[a.id] = a; });
    function childOUs(pid) { return ORG.ous.filter(function (o) { return o.parent === pid || (pid === ROOT_ID && !ouById[o.parent]); }); }
    function childAccts(pid) { return ORG.accounts.filter(function (a) { return a.ou === pid || (pid === ROOT_ID && !ouById[a.ou]); }); }

    // nodes, regions, on-prem, accounts and OUs share one id space for the scene
    var N = {}, NODES = [], E = {}, EDGES = [];
    function addN(n) { if (N[n.id]) return N[n.id]; N[n.id] = n; NODES.push(n); return n; }
    var findByNode = {};
    M.findings.forEach(function (f) { (findByNode[f.node] = findByNode[f.node] || []).push(f); });
    var SEVK = { critical: 'crit', high: 'high', medium: 'med', low: 'low' };

    // strip keys: every account in the org, then any account that only nodes mention, then "no account"
    var STRIPS = [], STRIP = {};
    function addStrip(id, name, path) { if (STRIP[id]) return; var s = { id: id, name: name, path: path, items: {} }; STRIP[id] = s; STRIPS.push(s); }
    var FRAMES = []; // OU frames over strips
    (function walk(pid, depth, path) {
      childAccts(pid).forEach(function (a) { addStrip(a.id, a.name || a.id, path); });
      childOUs(pid).forEach(function (o) { var f = { id: o.id, depth: depth + 1, first: STRIPS.length }; walk(o.id, depth + 1, path.concat([o.id])); f.last = STRIPS.length - 1; if (f.last >= f.first) FRAMES.push(f); });
    })(ROOT_ID, 0, [ROOT_ID]);
    var rootStrips = STRIPS.filter(function (s) { return s.path.length === 1; });
    if (rootStrips.length) FRAMES.push({ id: ROOT_ID, depth: 1, first: STRIPS.indexOf(rootStrips[0]), last: STRIPS.indexOf(rootStrips[rootStrips.length - 1]), isRoot: true });
    function isOrgType(n) { return n.type === 'account' || n.type === 'ou' || n.type === 'org-root'; }
    M.nodes.forEach(function (n) { if (isOrgType(n)) return; var k = n.account || '_none'; if (!STRIP[k]) addStrip(k, n.account ? n.account : 'no account', ['_other']); });
    var MAXDEPTH = FRAMES.reduce(function (m, f) { return Math.max(m, f.depth); }, 1);

    function hz(n) { return /^(exposed|latent)/.test(n.attrs.exposure || ''); }
    var ORGSRC = {};

    M.nodes.forEach(function (src) {
      if (isOrgType(src)) { ORGSRC[src.id] = src; return; }
      var n = addN({ id: src.id, src: src, plane: src.plane, acct: src.account || '_none', name: src.name, short: src.short, type: src.type, ic: src.icon, layers: src.layers, cidr: src.cidr, x: 0, y: 0 });
      n.kind = { vpc: 'vpc', subnet: 'subnet', 'tgw-attachment': 'att' }[src.type] || 'tok';
      n.pub = src.icon === 'public-subnet';
      n.flat = n.kind === 'vpc' || n.kind === 'subnet';
      n.hz = hz(src);
    });
    // account and OU tiles live on the accounts plane, built from model.org
    var HAS_ACCTS = !!PL.accounts;
    if (HAS_ACCTS) {
      FRAMES.forEach(function (f) {
        var o = f.isRoot ? { id: ROOT_ID, name: 'Root' } : ouById[f.id];
        var os = ORGSRC[f.id];
        addN({ id: f.id, kind: 'ou', isRoot: !!f.isRoot, frame: f, plane: 'accounts', name: os ? os.name : f.isRoot ? 'Root' : o.name, short: os && os.short || (f.isRoot ? 'root' : o.name), ic: os && os.icon || (f.isRoot ? 'organization' : 'ou'), layers: os && os.layers || ['accounts'], flat: true, x: 0, y: 0, src: os || o });
      });
      STRIPS.forEach(function (s) {
        var a = acctById[s.id]; if (!a) return;
        var as = ORGSRC[a.id];
        addN({ id: a.id, kind: 'acct', plane: 'accounts', acct: a.id, name: a.name || a.id, short: as && as.short || a.name || a.id, ic: 'account-group', layers: as && as.layers || ['accounts'], flat: true, x: 0, y: 0, src: as || a, org: a, mgmt: !!a.is_management });
      });
    }
    // globe regions and on-prem
    var GLOBE_ID = M.globe.id;
    var gN = addN({ id: GLOBE_ID, kind: 'globe', plane: 'outside', globe: true, name: M.globe.label, short: 'Internet', ic: M.globe.icon, layers: M.globe.layers, x: 0, y: 0 });
    var REGIONS = M.globe.regions.map(function (r) {
      return addN({ id: r.id, kind: 'region', plane: 'outside', marker: true, region: true, src: r, name: r.label, short: r.label, ic: r.icon, layers: r.layers, layer: r.kind, recon: r.recon_class, foot: r.footprint, x: 0, y: 0 });
    });
    var OPN = M.onprem && addN({ id: M.onprem.id, kind: 'onprem', plane: 'outside', onprem: true, src: M.onprem, name: M.onprem.name, short: M.onprem.name, ic: M.onprem.icon, layers: M.onprem.layers, recon: M.onprem.recon_class, x: 0, y: 0 });

    M.edges.forEach(function (src) {
      var g = src.gate ? { pass: 'ok', fail: 'bad' }[src.gate.state] || 'unk' : null;
      var e = { id: src.id, src: src, a: src.from, b: src.to, k: LINES[src.kind][0], label: src.label || '', gate: g, gt: src.gate ? src.gate.text : '', layers: src.layers, arrow: src.directed, tunnel: src.tunnel || 0, dead: !!src.unused };
      E[e.id] = e; EDGES.push(e);
    });
    var edgesOf = {};
    EDGES.forEach(function (e) { (edgesOf[e.a] = edgesOf[e.a] || []).push(e); (edgesOf[e.b] = edgesOf[e.b] || []).push(e); });
    var PATHS = M.paths, ONPATH = {};
    PATHS.forEach(function (p) { p.edges.forEach(function (id) { ONPATH[id] = 1; }); });

    /* ================= floor plan: strips packed by OU, VPC boxes with subnets ================= */
    // CELL is the width step. CELLY is the depth step: standing tokens are seen at the default tilt (26 deg), which compresses
    // plane depth to ~0.44, so a 26-unit head needs ~66 units of depth to clear the token behind it (no overlapping heads).
    var CELL = 50, CELLY = 70, PADX = 12;
    var mctx = document.createElement('canvas').getContext('2d'), FONTS = {}, mcache = {};
    function fontsInit() {
      var cs = getComputedStyle(root);
      var body = (cs.getPropertyValue('--font-body') || '').trim() || 'sans-serif', disp = (cs.getPropertyValue('--font-display') || '').trim() || 'sans-serif', mono = (cs.getPropertyValue('--font-mono') || '').trim() || 'monospace';
      FONTS = { name: '600 12px ' + body, ptitle: '800 11px ' + disp, sub: '11px ' + body, corner: '600 11px ' + body, mono: '11px ' + mono };
    }
    function tw(t, f) { var k = f + '|' + t; if (mcache[k] == null) { mctx.font = FONTS[f] || FONTS.sub; mcache[k] = mctx.measureText(t).width; } return mcache[k]; }
    fontsInit();
    var TILE_Y0 = 22 + MAXDEPTH * 12, TOP = TILE_Y0 + 8, BOT = 24, PW, PD, TILT = 26;
    // n tokens in `cols` columns, or in more when that would make a tower
    function grid(n, cols) { cols = Math.max(1, n > 3 * cols ? Math.ceil(Math.sqrt(n * CELLY / CELL)) : Math.min(n, cols)); return { cols: cols, rows: Math.max(1, Math.ceil(n / cols)) }; }
    // what stands free on each strip and plane, and what stands in each VPC box
    var FREE = {}, BOX = {};
    (function boxes() {
      var sub = {};
      NODES.forEach(function (n) { if (n.kind === 'vpc') BOX[n.id] = { n: n, subs: [], atts: [], loose: [] }; else if (n.kind === 'subnet') sub[n.id] = { n: n, list: [] }; });
      STRIPS.forEach(function (s) { ORDER0.forEach(function (p) { FREE[s.id + '|' + p] = { boxes: [], toks: [] }; }); });
      NODES.forEach(function (n) {
        if (!PLANE_IDS[n.plane] || n.kind === 'acct' || n.kind === 'ou') return;
        var b = BOX[n.src.vpc], f = FREE[n.acct + '|' + n.plane];
        if (n.kind === 'vpc') f.boxes.push(BOX[n.id]);
        else if (n.kind === 'subnet' && b) b.subs.push(sub[n.id]);
        else if (n.kind === 'att' && b) b.atts.push(n);
        else if (sub[n.src.subnet]) sub[n.src.subnet].list.push(n);
        else (b ? b.loose : f.toks).push(n);
      });
      Object.keys(FREE).forEach(function (k) { FREE[k].boxes.sort(function (x, y) { return y.w - x.w; }); });
    })();
    // the size of every VPC box, with subnets stacked up to `tall`; returns the depth that the highest one needs
    function shapes(tall0) {
      return Math.ceil(Object.keys(BOX).reduce(function (high, id) {
        var b = BOX[id], area = 0, few = tall0 > 250;
        b.subs.forEach(function (s) {
          var k = s.list.length; s.g = grid(k, k <= 4 || few ? 2 : 3);
          s.w = Math.max(66, s.g.cols * CELL + 14); s.h = (k ? s.g.rows * CELLY : 20) + 24; area += s.w * s.h;
        });
        // subnets stack in columns; many of them get taller columns, so that the box stays about square
        var most = Math.max(tall0, Math.sqrt(area)), tall = [0];
        b.cols = [[]];
        b.subs.forEach(function (s) { var c = b.cols.length - 1; if (tall[c] && tall[c] + s.h > most) { b.cols.push([]); tall.push(0); c++; } b.cols[c].push(s); tall[c] += s.h + 8; });
        b.colW = b.cols.map(function (c) { return c.reduce(function (m, s) { return Math.max(m, s.w); }, 0); });
        b.lg = grid(b.loose.length, few ? 2 : 3); b.looseH = b.loose.length ? b.lg.rows * CELLY : 0;
        var subsW = b.colW.reduce(function (x, y) { return x + y; }, 0) + (b.cols.length - 1) * 8;
        b.w = Math.max(96, subsW, b.loose.length ? b.lg.cols * CELL : 0, b.atts.length * 34) + 16; b.h = 38 + b.looseH + Math.max.apply(null, tall);
        return Math.max(high, b.h);
      }, 320 - TOP - BOT) + TOP + BOT);
    }
    // One strip and plane, `room` deep: each box goes to the first column that has room for it, tokens fill up under the boxes
    // and then stand in columns of their own.
    function pack(f, room) {
      var cols = [], x = 0, out = [], toks = f.toks.slice(), rows = Math.max(1, Math.floor(room / CELLY));
      f.boxes.forEach(function (b) {
        var c = cols.filter(function (c2) { return c2.y + b.h <= room; })[0];
        if (!c) { c = { x: x, y: 0, w: b.w }; cols.push(c); x += b.w + 10; }
        out.push({ box: b, x: c.x, y: c.y }); c.y += b.h + 30;
      });
      cols.forEach(function (c) { for (; toks.length && c.y + CELLY <= room; c.y += CELLY) for (var i = 0; i < Math.floor(c.w / CELL) && toks.length; i++) out.push({ tok: toks.shift(), x: c.x + i * CELL, y: c.y }); });
      toks.forEach(function (n, i) { out.push({ tok: n, x: x + Math.floor(i / rows) * CELL, y: (i % rows) * CELLY }); });
      return { w: toks.length ? x + Math.ceil(toks.length / rows) * CELL : Math.max(0, x - 10), items: out };
    }
    function commonDepth(a, b) { var i = 0; while (i < a.length && i < b.length && a[i] === b[i]) i++; return i - 1; }
    // all strips side by side for planes `depth` deep, with wider gaps where the OU changes; returns the plane's width
    function strips(depth) {
      var x = 22;
      STRIPS.forEach(function (s, i) {
        var w = Math.max(96, tw(s.name, 'corner') + 44);
        s.packs = {};
        ORDER0.forEach(function (p) { var pk = s.packs[p] = pack(FREE[s.id + '|' + p], depth - TOP - BOT - (p === 'accounts' ? 14 : 0)); w = Math.max(w, pk.w + 2 * PADX); });
        if (i) { var prev = STRIPS[i - 1]; x += prev.path.join('/') === s.path.join('/') ? 10 : 10 + 8 * Math.max(1, MAXDEPTH - commonDepth(prev.path, s.path)); }
        s.x0 = x; x = s.x1 = x + Math.ceil(w);
      });
      return Math.max(600, x + 22);
    }
    function explodeAt(depth, tilt) { return Math.max(300, Math.round(depth * Math.tan(tilt * D2R) + 90)); }
    function heightAt(depth, tilt) { return 3 * explodeAt(depth, tilt) * Math.cos(tilt * D2R) + depth * Math.sin(tilt * D2R) + 70; }
    // screen space per token when everything is in view on a 1264 x 748 stage (1067: the height of the approved scene)
    function room(depth, tilt) {
      var h = heightAt(depth, tilt);
      return Math.min(1142 / (strips(depth) + (OPN ? 1193 : 698) * h / 1067), 704 / h) * Math.min(CELL, CELLY * Math.sin(tilt * D2R));
    }
    (function computeLayout() {
      var base = PD = shapes(250), best = 0, tall = 250;
      // The approved view, 26 degrees over shallow planes, as long as it leaves the tokens room. A larger estate is seen more
      // from above, with the depth of the planes and the shape of the VPC boxes that give each token the most room.
      if (base > 450 || room(base, 26) < 13) {
        TILT = 42;
        [250, 400, 600, 900, 1300].forEach(function (h) {
          base = shapes(h);
          for (var d = base; d < 60 * base; d = Math.ceil(d * 1.08)) { var r = room(d, TILT); if (r > best * 1.005) { best = r; PD = d; tall = h; } }
        });
        shapes(tall);
      }
      PW = strips(PD);
      STRIPS.forEach(function (s) {
        s.tile = [s.x0 + 4, TILE_Y0, s.x1 - 4, PD - 8];
        ORDER0.forEach(function (p) {
          var pk = s.packs[p], ox = s.x0 + PADX + Math.max(0, (s.x1 - s.x0 - 2 * PADX - pk.w) / 2), oy = p === 'accounts' ? TILE_Y0 + 22 : TOP;
          if (pk.items.length && !FREE[s.id + '|' + p].boxes.length) {     // only tokens: spread them evenly over the strip
            var n = pk.items.length, W = s.x1 - s.x0 - 2 * PADX, H = PD - BOT - oy, c = Math.max(1, Math.min(n, Math.floor(W / CELL), Math.ceil(Math.sqrt(n * (W / CELL) / (H / CELLY))))), r = Math.ceil(n / c);
            var dx = Math.min(W / c, 2 * CELL), dy = Math.min(H / r, 2 * CELLY), x0 = s.x0 + PADX + (W - c * dx) / 2;
            pk.items.forEach(function (it, i) { it.tok.x = x0 + (i % c + 0.5) * dx; it.tok.y = oy + (Math.floor(i / c) + 0.5) * dy; });
            return;
          }
          pk.items.forEach(function (it) {
            var bx = ox + it.x, by = oy + it.y, b = it.box;
            if (!b) { it.tok.x = bx + CELL / 2; it.tok.y = by + CELLY / 2; return; }
            b.n.rect = [bx, by, bx + b.w, by + b.h]; b.n.x = bx + 12; b.n.y = by + 12;
            b.loose.forEach(function (m, i) { m.x = bx + 8 + CELL / 2 + (i % b.lg.cols) * CELL; m.y = by + 28 + CELL / 2 - 4 + Math.floor(i / b.lg.cols) * CELLY; });
            var cx = bx + 8;
            b.cols.forEach(function (col, ci) {
              var cy = by + 30 + b.looseH;
              col.forEach(function (sb) {
                var r = sb.n.rect = [cx, cy, cx + sb.w, cy + sb.h]; sb.n.x = r[0] + 9; sb.n.y = r[1] + 9;
                sb.list.forEach(function (m, i) { m.x = r[0] + 7 + CELL / 2 + (i % sb.g.cols) * CELL; m.y = r[1] + 22 + CELL / 2 - 6 + Math.floor(i / sb.g.cols) * CELLY; });
                cy += sb.h + 8;
              });
              cx += b.colW[ci] + 8;
            });
            b.atts.forEach(function (m, i) { m.x = bx + b.w * (i + 1) / (b.atts.length + 1); m.y = by + b.h; });
          });
        });
        var an = N[s.id];
        if (an && an.kind === 'acct') { an.rect = s.tile; an.x = s.tile[0] + 11; an.y = s.tile[3] - 11; }
      });
      FRAMES.forEach(function (f) {
        var n = N[f.id], a = STRIPS[f.first], b = STRIPS[f.last], pad = 4 + (MAXDEPTH - f.depth) * 4;
        n.rect = [a.x0 - pad, 8 + (f.depth - 1) * 12, b.x1 + pad, PD - 3 - (f.depth - 1) * 2];
        n.x = n.rect[0] + 12; n.y = n.rect[1] + 4;
      });
    })();
    // the scene's scale against the approved one: the globe, the on-prem block and the camera distance grow with it
    var EXPLODE = explodeAt(PD, TILT), BIG = heightAt(PD, TILT) / 1067;
    q('[data-rng="explode"]').max = Math.max(1000, 3 * EXPLODE);

    // regions on the WWW globe: sectors by kind, larger footprints nearer the view axis
    var SECTOR = { identity: [118, 110], network: [12, 100], data: [236, 40], recon: [292, 70] };
    (function placeRegions() {
      var a0 = [-0.47, 0.84, 0.18], L0 = Math.hypot(a0[0], a0[1], a0[2]), ax = a0.map(function (c) { return c / L0; }), uu = [ax[1], -ax[0], 0], Lu = Math.hypot(uu[0], uu[1]), u = [uu[0] / Lu, uu[1] / Lu, 0];
      var w = [ax[1] * u[2] - ax[2] * u[1], ax[2] * u[0] - ax[0] * u[2], ax[0] * u[1] - ax[1] * u[0]]; if (w[2] < 0) w = w.map(function (c) { return -c; });
      var byKind = {}, most = REGIONS.reduce(function (m, n) { return Math.max(m, n.foot); }, 10);
      REGIONS.forEach(function (n) { var k = SECTOR[n.layer] ? n.layer : 'network'; (byKind[k] = byKind[k] || []).push(n); });
      Object.keys(byKind).forEach(function (k) {
        var list = byKind[k].sort(function (a, b) { return b.foot - a.foot || (a.id < b.id ? -1 : 1); }), sc = SECTOR[k], m = list.length;
        list.forEach(function (n, i) {
          var t = m > 1 ? i / (m - 1) : 0.5, pa = (22 + Math.min(44, 7 * i) + (i % 2) * 8) * D2R, pb = (sc[0] + sc[1] * (t - 0.5) * (m > 1 ? 1 : 0)) * D2R;
          n.dir = [0, 1, 2].map(function (c) { return ax[c] * Math.cos(pa) + (u[c] * Math.cos(pb) + w[c] * Math.sin(pb)) * Math.sin(pa); });
          n.rr = Math.max(0.06, 0.332 * Math.sqrt(n.foot / most));
        });
      });
    })();

    /* ================= state ================= */
    var STEM = 34, LIFT = 16, RAD = 22, DCAM = 3400 * Math.max(1, EXPLODE * Math.sin(TILT * D2R) / 131.5, PW / 1378);
    function zeroes(v) { var o = {}; ORDER.concat(['outside']).forEach(function (p) { o[p] = v; }); return o; }
    var S = {
      yaw: -7, tilt: TILT, explode: EXPLODE, focusAmt: 0, expAmt: 0, expand: '', expTree: '', treeHover: '', zoom: 1, panX: 0, panY: 0, fitS: 0, fitX: 0, fitY: 0,
      pres: zeroes(1), lift: zeroes(0), liftT: zeroes(0), vis: zeroes(1), focus: '', findings: true, preset: 'overview', emph: '',
      sel: '', selE: '', selPath: null, hover: '', hoverE: '', narrow: false, dragMode: 'pan', quiet: true, openB: ''
    };
    var ON = new Set();
    var CAM = {
      overview: { yaw: -7, tilt: 26, explode: 300 },
      network: { yaw: -5, tilt: 60, explode: 420, emph: 'network' }, identity: { yaw: -6, tilt: 40, explode: 360, emph: 'identity' },
      accounts: { yaw: -7, tilt: 38, explode: 300, emph: 'accounts' }, outside: { yaw: -7, tilt: 30, explode: 300, emph: 'outside' },
      data: { yaw: -6, tilt: 40, explode: 360, emph: 'data' }
    };
    Object.keys(CAM).forEach(function (k) { var c = CAM[k]; c.tilt = Math.max(c.tilt, TILT); c.explode *= EXPLODE / 300; });
    function readLayers() {
      ON = CM.layers;
      S.vis = zeroes(0); ORDER.forEach(function (p) { S.vis[p] = ON.has(p) ? 1 : 0; }); S.vis.outside = ON.has('outside') ? 1 : 0;
      S.findings = ON.has('findings');
    }
    readLayers();
    function layersOK(list, exempt) { for (var i = 0; i < list.length; i++) { var t = list[i]; if (!ON.has(t) && !(exempt && exempt[t])) return false; } return true; }

    var VW = 900, VH = 700, view = null, R = null, related = null, relE = null;
    function isOut(n) { return n.plane === 'outside'; }
    function planeOn(pid) { if (pid === 'outside') return !!S.vis.outside; return !!S.vis[pid]; }
    function nodeExists(n) {
      if (!n) return false;
      if (n.globe) return planeOn('outside') && (layersOK(n.layers) || REGIONS.some(function (r) { return layersOK(r.layers); }));
      if (isOut(n)) return layersOK(n.layers);
      var ex = {}; ex[n.plane] = 1; return layersOK(n.layers, ex);
    }
    function nodeVisible(n) { return nodeExists(n) && planeOn(n.plane); }
    function edgeExists(e) {
      var na = N[e.a], nb = N[e.b]; if (!na || !nb || !nodeExists(na) || !nodeExists(nb)) return false;
      if (e.k === 'ctx' && (na.kind === 'ou' || na.kind === 'acct') && (nb.kind === 'ou' || nb.kind === 'acct')) return false; // the floor plan already shows the hierarchy
      var ex = {}; if (!isOut(na)) ex[na.plane] = 1; if (!isOut(nb)) ex[nb.plane] = 1; return layersOK(e.layers, ex);
    }
    function boxPort(n, other) {
      var r = n.rect, ox = other.x, oy = other.y, cx = (r[0] + r[2]) / 2, cy = (r[1] + r[3]) / 2;
      if (ox >= r[0] && ox <= r[2] && oy >= r[1] && oy <= r[3]) return [n.x, n.y];
      var dx = ox - cx, dy = oy - cy, hw = (r[2] - r[0]) / 2, hh = (r[3] - r[1]) / 2, t = Math.min(hw / Math.max(1e-6, Math.abs(dx)), hh / Math.max(1e-6, Math.abs(dy)));
      return [cx + dx * t, cy + dy * t];
    }
    function endPt(n, other) { return n.rect && n.kind !== 'acct' && n.kind !== 'ou' && other && other.plane === n.plane ? boxPort(n, other) : [n.x, n.y]; }

    /* ================= geometry ================= */
    function rrect(r, rad, seg) {
      var x0 = r[0], y0 = r[1], x1 = r[2], y1 = r[3], pts = [];
      rad = Math.min(rad, (x1 - x0) / 2, (y1 - y0) / 2); seg = seg || 3;
      [[x1 - rad, y0 + rad, -90], [x1 - rad, y1 - rad, 0], [x0 + rad, y1 - rad, 90], [x0 + rad, y0 + rad, 180]].forEach(function (c) {
        for (var i = 0; i <= seg; i++) { var a = (c[2] + 90 * i / seg) * D2R; pts.push([c[0] + rad * Math.cos(a), c[1] + rad * Math.sin(a)]); }
      });
      return pts;
    }
    var PLANE_PTS = rrect([0, 0, PW, PD], RAD, 4);
    function circlePts(cx, cy, r, n) { var p = []; for (var i = 0; i < n; i++) { var a = i / n * Math.PI * 2; p.push([cx + r * Math.cos(a), cy + r * Math.sin(a)]); } return p; }
    function gpos(far) { var R0 = Math.round(BIG * (far ? 309 : 210)); return { cx: PW + BIG * (far ? 80 : 60) + R0, cy: BIG * (far ? -300 : -200), R: R0 }; }
    function opos(far) { var h = BIG * (far ? 175 : 125); return { cx: -BIG * (far ? 145 : 85) - h, cy: BIG * (far ? -300 : -200), h: h }; }
    var GLOBE_FAR = gpos(true), GLOBE_NEAR = gpos(false), OP_FAR = opos(true), OP_NEAR = opos(false), GLOBE = GLOBE_FAR, OP = OP_FAR;

    function computeView(W, H, measure) {
      var v = { c: Math.cos(S.yaw * D2R), sn: Math.sin(S.yaw * D2R), st: Math.sin(S.tilt * D2R), ct: S.tilt >= 89.5 ? 0 : Math.cos(S.tilt * D2R), Z: {}, ZL: {}, s: 1, ox: 0, oy: 0, ky: 1 };
      var acc = 0, wsum = 0, zsum = 0;
      for (var i = ORDER.length - 1; i >= 0; i--) { var id = ORDER[i], b0 = acc + (THICK[id] - 12) * S.pres[id]; v.Z[id] = b0 + (LAY.dz[id] || 0) * S.pres[id]; acc = b0 + S.explode * S.pres[id]; wsum += S.pres[id]; zsum += S.pres[id] * v.Z[id]; }
      v.zMid = wsum ? zsum / wsum : 0;
      ORDER.forEach(function (p) { v.ZL[p] = v.Z[p] + S.lift[p]; });
      v.offs = ORDER.filter(function (p) { return S.pres[p] > 0.01; }).map(function (p) { var o = LAY.off[p] || [0, 0]; return [v.ZL[p], o[0], o[1]]; }).sort(function (a, b) { return b[0] - a[0]; });
      v.offZero = v.offs.every(function (o) { return !o[1] && !o[2]; });
      var mx = S.narrow ? 14 : 30, ml = S.narrow ? 14 : 92, mt = 26, mb = 18;
      var s0 = Math.min((W - 2 * mx) / PW, (H - mt - mb) / PD);
      var kyT = S.narrow ? 1 : Math.max(1, Math.min(2.4, (H - mt - mb - 40) / (PD * s0)));
      v.ky = 1 + (kyT - 1) * (S.expTree === 'accounts' ? S.expAmt * 0.75 : 0);
      var minx = 1e9, maxx = -1e9, miny = 1e9, maxy = -1e9;
      function grow(p, r) { r = r || 0; if (p[0] - r < minx) minx = p[0] - r; if (p[0] + r > maxx) maxx = p[0] + r; if (p[1] - r < miny) miny = p[1] - r; if (p[1] + r > maxy) maxy = p[1] + r; }
      ORDER.forEach(function (id) {
        if (S.pres[id] < 0.002) return;
        [v.Z[id] + STEM + (S.expTree === id && id === 'accounts' ? 150 * S.expAmt : 0), v.Z[id] - THICK[id]].forEach(function (zz) { [[0, 0], [PW, 0], [PW, PD], [0, PD]].forEach(function (c) { grow(raw(v, c[0], c[1], zz)); }); });
      });
      if (S.pres.outside > 0.05) {
        if (gN._on) { var g = sphereWorld(gN, v), gp = raw(v, g[0], g[1], g[2]); grow(gp, GLOBE.R * gp[2] * 1.08 + 30); }
        if (OPN && OPN._on) { var oc0 = opC(v); [-1, 1].forEach(function (sx) { [-1, 1].forEach(function (sy) { [-1, 1].forEach(function (sz) { var w0 = comp(v, [oc0[0] + sx * OP.h, oc0[1] + sy * OP.h, oc0[2] + sz * OP.h]); grow(raw(v, w0[0], w0[1], w0[2])); }); }); }); }
      }
      if (minx > maxx) { minx = -450; maxx = 450; miny = -160; maxy = 160; }
      var s = Math.max(0.08, Math.min(1.8, Math.min((W - mx - ml) / Math.max(1, maxx - minx), (H - mt - mb) / Math.max(1, maxy - miny))));
      var scx = ml + (W - mx - ml) / 2, scy = mt + (H - mt - mb) / 2;
      if (measure) return { s: s, x: (minx + maxx) / 2, y: (miny + maxy) / 2 };
      if (!S.fitS) { S.fitS = s; S.fitX = (minx + maxx) / 2; S.fitY = (miny + maxy) / 2; }
      v.s = S.fitS * S.zoom; v.scx = scx; v.scy = scy;
      v.ox = scx + S.panX - v.s * S.fitX; v.oy = scy + S.panY - v.s * S.fitY;
      return v;
    }
    function measureFit(over) {
      var keep = { yaw: S.yaw, tilt: S.tilt, explode: S.explode, expAmt: S.expAmt, pres: S.pres, lift: S.lift };
      if (over) { ['yaw', 'tilt', 'explode', 'expAmt'].forEach(function (k) { if (over[k] != null) S[k] = over[k]; }); if (over.pres) { var pr = {}; Object.keys(S.pres).forEach(function (k) { pr[k] = over.pres[k] != null ? over.pres[k] : S.pres[k]; }); S.pres = pr; } }
      S.lift = zeroes(0);
      var m = computeView(VW, VH, true);
      S.yaw = keep.yaw; S.tilt = keep.tilt; S.explode = keep.explode; S.expAmt = keep.expAmt; S.pres = keep.pres; S.lift = keep.lift;
      return m;
    }
    function fitNow(animate, over, dur) {
      var m = measureFit(over), t = { fitS: m.s, fitX: m.x, fitY: m.y, zoom: 1, panX: 0, panY: 0 };
      if (animate) animateTo(t, dur || 450); else { Object.keys(t).forEach(function (k) { S[k] = t[k]; delete TW[k]; }); kick(); }
    }
    var ZMIN = 0.5, ZMAX = 8 * Math.max(1, BIG, PW / 1378);
    var LSKEY = 'cmap-s3d-layout-v1:' + M.scan.org_id + ':' + ORDER0.join(',');
    function layDefault() { var o = { dz: {}, off: {}, g: [0, 0, 0], o: [0, 0, 0], gspin: 0 }; ORDER0.forEach(function (p) { o.dz[p] = 0; o.off[p] = [0, 0]; }); return o; }
    var LAY = layDefault();
    function layLoad() {
      try {
        var j = JSON.parse(window.localStorage.getItem(LSKEY) || 'null'); if (!j || j.v !== 1) return;
        if (Array.isArray(j.order) && j.order.length === ORDER0.length && ORDER0.every(function (p) { return j.order.indexOf(p) >= 0; })) { ORDER.length = 0; j.order.forEach(function (p) { ORDER.push(p); }); ORDER.forEach(function (p, i) { IDX[p] = i; }); }
        ORDER0.forEach(function (p) { if (j.dz && isFinite(j.dz[p])) LAY.dz[p] = Math.max(-600, Math.min(600, +j.dz[p])); if (j.off && j.off[p] && isFinite(j.off[p][0]) && isFinite(j.off[p][1])) LAY.off[p] = [+j.off[p][0], +j.off[p][1]]; });
        ['g', 'o'].forEach(function (k) { if (Array.isArray(j[k]) && j[k].length === 3 && j[k].every(isFinite)) LAY[k] = j[k].map(Number); });
        if (isFinite(j.gspin)) LAY.gspin = +j.gspin;
      } catch (e) { /* storage unavailable: keep the default arrangement */ }
    }
    function laySave() { try { window.localStorage.setItem(LSKEY, JSON.stringify({ v: 1, order: ORDER, dz: LAY.dz, off: LAY.off, g: LAY.g, o: LAY.o, gspin: LAY.gspin })); } catch (e) { /* ignore */ } }
    var ZERO2 = [0, 0];
    function offAt(v, z) {
      var a = v.offs; if (!a || !a.length || v.offZero) return ZERO2;
      if (z >= a[0][0]) return [a[0][1], a[0][2]];
      for (var i = 1; i < a.length; i++) if (z >= a[i][0]) { var t = (z - a[i][0]) / ((a[i - 1][0] - a[i][0]) || 1); return [a[i][1] + (a[i - 1][1] - a[i][1]) * t, a[i][2] + (a[i - 1][2] - a[i][2]) * t]; }
      var l = a[a.length - 1]; return [l[1], l[2]];
    }
    function comp(v, w) { var o = offAt(v, w[2]); return [w[0] - o[0], w[1] - o[1], w[2]]; }
    function globeC(v) { return [GLOBE.cx + LAY.g[0], GLOBE.cy + LAY.g[1], v.zMid + LAY.g[2]]; }
    function opC(v) { return [OP.cx + LAY.o[0], OP.cy + LAY.o[1], v.zMid + LAY.o[2]]; }
    function spinDir(d) { var c = Math.cos(LAY.gspin), sn = Math.sin(LAY.gspin); return [d[0] * c - d[1] * sn, d[0] * sn + d[1] * c, d[2]]; }
    function sphereWorld(n, v) {
      v = v || view;
      if (n.globe) return comp(v, globeC(v));
      if (n.onprem) { var oc = opC(v); return comp(v, [oc[0] + OP.h, oc[1] + OP.h * 0.4, (v.Z.network != null && S.pres.network > 0.01 ? v.Z.network : v.zMid) + LAY.o[2]]); }
      var c = globeC(v), dd = spinDir(n.dir); return comp(v, [c[0] + dd[0] * GLOBE.R, c[1] + dd[1] * GLOBE.R, c[2] + dd[2] * GLOBE.R]);
    }
    function raw(v, x, y, z) {
      var oo = offAt(v, z), X = x + oo[0] - PW / 2, Y = (y + oo[1] - PD / 2) * v.ky, zz = z - v.zMid;
      var xr = X * v.c - Y * v.sn, yr = X * v.sn + Y * v.c;
      var u = xr, w = yr * v.st - zz * v.ct, d = yr * v.ct + zz * v.st;
      var f = DCAM / (DCAM - d);
      return [u * f, w * f, f, d];
    }
    function P(x, y, z) { var r = raw(view, x, y, z); return [view.ox + view.s * r[0], view.oy + view.s * r[1], r[2], r[3]]; }
    function ptsStr(list, z) { var o = ''; for (var i = 0; i < list.length; i++) { var p = P(list[i][0], list[i][1], z); o += (i ? ' ' : '') + f1(p[0]) + ',' + f1(p[1]); } return o; }
    function ptsStrOff(list, z, dx, dy) { var o = ''; for (var i = 0; i < list.length; i++) { var p = P(list[i][0] + dx, list[i][1] + dy, z); o += (i ? ' ' : '') + f1(p[0]) + ',' + f1(p[1]); } return o; }
    function hull(points) {
      points.sort(function (a, b) { return a[0] - b[0] || a[1] - b[1]; });
      function cross(o, a, b) { return (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0]); }
      var lo = [], up = [], i;
      for (i = 0; i < points.length; i++) { while (lo.length >= 2 && cross(lo[lo.length - 2], lo[lo.length - 1], points[i]) <= 0) lo.pop(); lo.push(points[i]); }
      for (i = points.length - 1; i >= 0; i--) { while (up.length >= 2 && cross(up[up.length - 2], up[up.length - 1], points[i]) <= 0) up.pop(); up.push(points[i]); }
      up.pop(); lo.pop(); return lo.concat(up);
    }
    function bez(P0, P1, P2, P3, t) { var u = 1 - t; return [0, 1, 2].map(function (k) { return u * u * u * P0[k] + 3 * u * u * t * P1[k] + 3 * u * t * t * P2[k] + t * t * t * P3[k]; }); }
    function lerp3(a, b, t) { return [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t]; }
    function splitAt(C, t) { var a = lerp3(C[0], C[1], t), b = lerp3(C[1], C[2], t), c = lerp3(C[2], C[3], t), d = lerp3(a, b, t), e = lerp3(b, c, t), f = lerp3(d, e, t); return [[C[0], a, d, f], [f, e, c, C[3]]]; }
    function subCurve(C, t1, t2) { if (t2 <= t1) return null; var L = splitAt(C, t2)[0]; return t1 <= 0 ? L : splitAt(L, t1 / t2)[1]; }
    function tAtZ(C, z) { var lo = 0, hi = 1; for (var i = 0; i < 22; i++) { var m = (lo + hi) / 2; if (bez(C[0], C[1], C[2], C[3], m)[2] > z) lo = m; else hi = m; } return (lo + hi) / 2; }
    function curveD(C) { var a = P(C[0][0], C[0][1], C[0][2]), b = P(C[1][0], C[1][1], C[1][2]), c = P(C[2][0], C[2][1], C[2][2]), d = P(C[3][0], C[3][1], C[3][2]); return { d: 'M' + f1(a[0]) + ' ' + f1(a[1]) + 'C' + f1(b[0]) + ' ' + f1(b[1]) + ' ' + f1(c[0]) + ' ' + f1(c[1]) + ' ' + f1(d[0]) + ' ' + f1(d[1]), f: (a[2] + d[2]) / 2, a: a, b: b, c: c, e: d }; }
    function hash(s) { var h = 0; for (var i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) | 0; return h; }

    /* ================= emphasis and selection ================= */
    function computeRelated() {
      related = null; relE = null;
      if (S.selPath) {
        related = {}; relE = {};
        S.selPath.steps.forEach(function (id) { related[id] = 1; });
        S.selPath.edges.forEach(function (id) { var e = E[id]; if (!e) return; relE[id] = 1; related[e.a] = 1; related[e.b] = 1; });
        return;
      }
      if (S.selE && E[S.selE]) { var se = E[S.selE]; related = {}; related[se.a] = 1; related[se.b] = 1; relE = {}; relE[se.id] = 1; return; }
      if (!S.sel || !N[S.sel]) return;
      related = {}; related[S.sel] = 1;
      var frontier = [S.sel];
      for (var d = 0; d < 3; d++) {
        var nx = [];
        EDGES.forEach(function (e) { if (!edgeExists(e) || e.k === 'assoc') return; if (frontier.indexOf(e.a) >= 0 && !related[e.b]) { related[e.b] = 1; nx.push(e.b); } });
        frontier = nx;
      }
      EDGES.forEach(function (e) { if (edgeExists(e) && e.b === S.sel) related[e.a] = 1; });
      var n = N[S.sel];
      if (n.kind === 'acct') NODES.forEach(function (m) { if (m.acct === S.sel) related[m.id] = 1; });
      if (n.kind === 'ou') { var f = n.frame; for (var i = f.first; i <= f.last; i++) { var sid = STRIPS[i].id; related[sid] = 1; NODES.forEach(function (m) { if (m.acct === sid) related[m.id] = 1; }); } }
      if (n.kind === 'vpc') NODES.forEach(function (m) { if (m.src && m.src.vpc === n.id) related[m.id] = 1; });
    }
    function emphLinked(n) { return (edgesOf[n.id] || []).some(function (e) { if (!edgeExists(e)) return false; var o = N[e.a === n.id ? e.b : e.a]; return o && o.plane === S.emph; }); }
    // the Risks view: rank (model.py rank()) 2 is strong and named, 1 drawn as it is, none recedes; containers never fade
    function rk(x) { return (x.src && x.src.rank) || 0; }
    function quietTok(n) { return S.quiet && !related && !rk(n) && (n.kind === 'tok' || n.kind === 'att' || n.region); }
    function lit(e) { return relE ? !!relE[e.id] : !!(related && related[e.a] && related[e.b]); }
    var CTX = { pin: 1, ctx: 1, dns: 1, assoc: 1 };
    function nodeAlpha(n) {
      var a = 1;
      if (S.emph && S.emph !== 'outside' && isOut(n) && !n.globe && !emphLinked(n)) a = Math.min(a, 0.3);
      if (S.emph === 'outside' && !isOut(n) && !emphLinked(n)) a = Math.min(a, 0.35);
      if (related && !related[n.id]) a = Math.min(a, 0.22);
      if (quietTok(n)) a = Math.min(a, 0.3);
      return a;
    }
    function edgeAlpha(e) {
      var a = e.dead ? 0.6 : 1;
      if (S.emph && S.emph !== 'outside' && N[e.a].plane !== S.emph && N[e.b].plane !== S.emph) a = Math.min(a, 0.25);
      if (relE) { if (!relE[e.id]) a = Math.min(a, 0.1); }
      else if (related && !(related[e.a] && related[e.b])) a = Math.min(a, 0.1);
      else if (!related && S.quiet && rk(e) < 2) a = Math.min(a, rk(e) ? 0.6 : 0.1);
      if (e.k === 'assoc' && !(S.emph === 'network' || (related && related[e.a]))) a = Math.min(a, 0.45);
      return a;
    }
    function edgeInfo(e) { var L = LINES[e.src.kind]; return { k: L[0], w: L[1], end: L[2], hollow: e.k === 'trust', nocase: e.k === 'pin' }; }
    function connEls(st, parent, alpha, eid) {
      var g = el('g', { 'class': 's3d-hlx s3d-conn' + (alpha <= 0.1 ? ' s3d-qt' : ''), 'data-e': eid, style: 'opacity:' + alpha }, parent), o = { st: st, g: g };
      if (!st.nocase) o.casing = el('path', { 'class': 's3d-case' }, g);
      o.main = el('path', { 'class': 's3d-cn s3d-k-' + st.k }, g);
      if (st.hollow) o.inner = el('path', { 'class': 's3d-cn s3d-k-in' }, g);
      o.hit = el('path', { 'class': 's3d-ehit', 'data-e': eid }, g);
      return o;
    }
    function setConn(o, d, f) {
      var w = o.st.w * f;
      o.main.setAttribute('d', d); o.main.style.strokeWidth = f1(o.st.hollow ? w + 2.4 : w);
      if (o.casing) { o.casing.setAttribute('d', d); o.casing.style.strokeWidth = f1((o.st.hollow ? w + 2.4 : w) + 3.2); }
      if (o.inner) { o.inner.setAttribute('d', d); o.inner.style.strokeWidth = f1(Math.max(1, w - 0.6)); }
      o.hit.setAttribute('d', d);
    }
    function endEls(st, g) {
      var o = {};
      o.dotA = el('circle', { 'class': 's3d-f-' + st.k, r: 2.8 }, g); o.dotB = el('circle', { 'class': 's3d-f-' + st.k, r: 2.8 }, g);
      if (st.end) o.mk = el('path', { 'class': (st.end.charAt(0) === 'o' ? 's3d-cn s3d-k-' + st.k : 's3d-f-' + st.k), style: st.end.charAt(0) === 'o' ? 'fill:var(--surface);stroke-width:1.8;stroke-dasharray:none' : '' }, g);
      o.mkKind = st.end;
      return o;
    }
    function setEnds(o, A, B, dirB, f) {
      o.dotA.setAttribute('cx', f1(A[0])); o.dotA.setAttribute('cy', f1(A[1])); o.dotB.setAttribute('cx', f1(B[0])); o.dotB.setAttribute('cy', f1(B[1]));
      o.dotA.setAttribute('r', f1(2.8 * f)); o.dotB.setAttribute('r', f1(2.8 * f));
      if (o.mk) o.mk.setAttribute('d', markerD(o.mkKind, [B[0] - dirB[0] * 4, B[1] - dirB[1] * 4], dirB, f));
    }
    function few(list, n, word) { return list.length > n ? list.slice(0, n).concat([word(list.length - n)]) : list; }
    function findsList(n) { return findByNode[n.id] || []; }
    function worstSev(n) { var f = findsList(n); if (!f.length) return null; var order = ['crit', 'high', 'med', 'low']; var best = 9; f.forEach(function (x) { var i = order.indexOf(SEVK[x.severity] || 'low'); if (i < best) best = i; }); return order[best]; }
    function acctName(id) { var a = acctById[id]; return a ? (a.name || a.id) : (id === '_none' ? '' : id); }
    function typeName(n) { return n.globe ? 'internet globe' : n.region ? 'region on the internet globe' : n.onprem ? 'on-prem world' : n.kind === 'acct' ? 'AWS account' : n.kind === 'ou' ? (n.isRoot ? 'organization root' : 'organizational unit') : String(n.type || n.kind).replace(/_/g, ' '); }
    function ariaOf(n) {
      var f = findsList(n);
      return n.name + ', ' + typeName(n) + (isOut(n) ? '' : ', ' + PL[n.plane].name.toLowerCase() + ' plane') + (n.acct && n.kind !== 'acct' && acctName(n.acct) ? ', ' + acctName(n.acct) : '') + (n.recon ? ', ' + n.recon.toLowerCase().replace('_', ' ') : '') + (f.length ? ', findings ' + f.map(function (x) { return x.id; }).join(' ') : '');
    }

    /* ================= build: create the scene once per structure ================= */
    function regN(id, elm) { (R.byNode[id] = R.byNode[id] || []).push(elm); elm.classList.add('s3d-hlx'); }
    function regE(id, elm) { (R.byEdge[id] = R.byEdge[id] || []).push(elm); }
    function orbitOK(n) { // a region shows when the globe shows and its layers are on
      if (!planeOn('outside') || !nodeExists(n)) return false;
      if (n.globe) return true;
      if (n.onprem) return true;
      return gN._on;
    }
    // the plan's rule for pins: beyond about 20 they are drawn for the selection only, and the page says so
    var pins = 0;
    // heads and badges keep the approved proportion to the grid (0.495 px per unit), down to half their size
    function heads() { return Math.max(0.5, Math.min(1, S.fitS * S.zoom / 0.495)); }
    function putGate(c, p, op) { c.gateEl.setAttribute('transform', 'translate(' + f1(p[0]) + ' ' + f1(p[1]) + ') scale(' + Math.max(0.7, heads()).toFixed(2) + ')'); c.gateEl.style.opacity = op; }
    function edgeDrawn(e) {
      var both = related && related[e.a] && related[e.b];
      return edgeExists(e) && !(e.k === 'pin' && pins > 20 && !both && !(S.quiet && rk(e) > 1)) && !(S.quiet && CTX[e.k] && !rk(e) && !both);
    }
    function build() {
      // the scene is drawn anew: keyboard focus goes back to the same item, or to the stage when that item is gone
      var act = scene.contains(document.activeElement) && document.activeElement, key = act && ['data-tree', 'data-id', 'data-expand', 'data-grip'].filter(function (a) { return act.hasAttribute(a); })[0], val = key && act.getAttribute(key);
      GLOBE = S.emph === 'network' ? GLOBE_NEAR : GLOBE_FAR; OP = S.emph === 'network' ? OP_NEAR : OP_FAR;
      computeRelated();
      gN._on = orbitOK(gN);
      NODES.forEach(function (n) { if (isOut(n) && !n.globe) n._on = orbitOK(n); });
      pins = EDGES.filter(function (e) { return e.k === 'pin' && edgeExists(e); }).length;
      scene.textContent = '';
      var lodNow = lodLevel();
      R = { lod: lodNow, planes: {}, gaps: {}, sgaps: {}, toks: {}, cross: [], scab: [], sph: [], labs: [], titles: {}, corners: [], byNode: {}, byEdge: {}, bund: {} };
      R.backG = el('g', { 'class': 's3d-back' }, scene);
      R.globeG = el('g', null, R.backG); R.outLines = el('g', null, R.backG);
      for (var i = ORDER.length - 1; i >= 0; i--) {
        var pid = ORDER[i];
        var pg = el('g', { 'data-plane': pid }, scene), Pp = R.planes[pid] = { g: pg, ghosts: [], foots: [], vpcs: [], subs: [], edges: [], strata: [] };
        Pp.faces = el('g', null, pg);
        Pp.hull = el('polygon', { 'class': 's3d-side s3d-side-' + pid }, Pp.faces);
        if (pid === 'accounts' && ON.has('accounts')) {
          FRAMES.forEach(function (f) {
            if (f.isRoot || f.depth !== 1) return; var miss = ouById[f.id].missing, mark = !miss ? 'unk' : miss.length ? 'bad' : '';      // null: not read
            Pp.strata.push({ f: f, el: el('polygon', { 'class': (mark === 'bad' ? 's3d-facebad' : 's3d-face1') + ' s3d-node', 'data-id': f.id }, Pp.faces), x: mark ? el('path', { 'class': 's3d-facex', d: glyphPath(mark) }, Pp.faces) : null });
          });
          var rootBad = ORG.root.unread.indexOf('rcp') < 0 && !ORG.root.policies.some(function (p) { return p.kind === 'rcp' && p.effect === 'deny'; });
          Pp.rootBand = el('polygon', { 'class': (rootBad ? 's3d-facebad' : 's3d-face2') + ' s3d-node', 'data-id': ROOT_ID }, Pp.faces);
        }
        Pp.top = el('polygon', { 'class': 's3d-top', fill: 'url(#s3d-g-' + pid + ')' }, Pp.faces);
        Pp.shadow = el('polygon', { 'class': 's3d-shadow' }, Pp.faces);
        Pp.content = el('g', null, pg);
        if (pid !== 'accounts' && ON.has('accounts')) STRIPS.forEach(function (s) { if (acctById[s.id]) Pp.ghosts.push({ pts: rrect(s.tile, 8, 2), el: el('polygon', { 'class': 's3d-ghost' }, Pp.content) }); });
        var pNodes = NODES.filter(function (n) { return n.plane === pid && nodeExists(n); });
        pNodes.forEach(function (n) { if (n.kind === 'ou') { var f = { n: n, pts: rrect(n.rect, 10, 2), el: el('polygon', { 'class': 's3d-ou', style: 'opacity:' + nodeAlpha(n) }, Pp.content) }; Pp.foots.push(f); regN(n.id, f.el); } });
        pNodes.forEach(function (n) { if (n.kind === 'acct') { var f = { n: n, pts: rrect(n.rect, 9, 2), el: el('polygon', { 'class': 's3d-acct3', style: 'opacity:' + nodeAlpha(n) }, Pp.content) }; Pp.foots.push(f); regN(n.id, f.el); if (n.org.unread) Pp.foots.push({ pts: f.pts, el: el('polygon', { fill: 'url(#s3d-hatch)', 'pointer-events': 'none' }, Pp.content) }); } });
        pNodes.forEach(function (n) {
          if (n.kind !== 'vpc' || !n.rect) return;
          var al = nodeAlpha(n);
          var v = { n: n, pts: rrect(n.rect, 9, 2), el: el('polygon', { 'class': 's3d-vpc3', style: 'opacity:' + al }, Pp.content) };
          regN(n.id, v.el);
          if (n.hz) v.bad = el('polygon', { 'class': 's3d-vpc-bad', style: 'opacity:' + al }, Pp.content);
          if (S.sel === n.id) v.selr = el('polygon', { 'class': 's3d-selring' }, Pp.content);
          Pp.vpcs.push(v);
        });
        pNodes.forEach(function (n) {
          if (n.kind !== 'subnet' || !n.rect) return;
          var al = nodeAlpha(n);
          var o = { n: n, pts: rrect(n.rect, 6, 2), el: el('polygon', { 'class': n.pub ? 's3d-sub-pub' : 's3d-sub-priv', style: 'opacity:' + al }, Pp.content) };
          if (S.sel === n.id) o.selr = el('polygon', { 'class': 's3d-selring' }, Pp.content);
          regN(n.id, o.el); Pp.subs.push(o);
        });
        pNodes.forEach(function (n) { if (n.ic === 'tgw' && n.kind === 'tok') { var ring = { pts: circlePts(n.x, n.y, 30, 28), el: el('polygon', { 'class': 's3d-ring2', style: 'opacity:' + nodeAlpha(n) }, Pp.content) }; Pp.subs.push({ ring: ring }); } });
        // in-plane connections: gentle arcs on the plane surface, between computed anchors
        var inE = EDGES.filter(function (e) { return edgeDrawn(e) && N[e.a].plane === pid && N[e.b].plane === pid; });
        inE.sort(function (a, b) { return (a.k === 'assoc' ? 0 : 1) - (b.k === 'assoc' ? 0 : 1); });
        inE.forEach(function (e) {
          var st = edgeInfo(e), o = connEls(st, Pp.content, edgeAlpha(e), e.id);
          var A = endPt(N[e.a], N[e.b]), B = endPt(N[e.b], N[e.a]), dx = B[0] - A[0], dy = B[1] - A[1], L = Math.hypot(dx, dy) || 1, bend = (hash(e.id) % 2 ? 1 : -1) * Math.min(40, L * 0.14);
          o.e = e; o.pts = [A, [A[0] + dx / 3 - dy / L * bend, A[1] + dy / 3 + dx / L * bend], [A[0] + 2 * dx / 3 - dy / L * bend, A[1] + 2 * dy / 3 + dx / L * bend], B];
          o.ends = endEls(st, o.g);
          if (e.gate) o.gate = true;
          regE(e.id, o.g); Pp.edges.push(o);
        });
        R.gaps[pid] = el('g', { 'data-gap': pid }, scene);
        var tk = R.toks[pid] = { g: el('g', { 'data-plane': pid, 'class': 's3d-toks' }, scene), list: [] };
        pNodes.forEach(function (n) { var t = makeToken(n, tk.g); if (t) tk.list.push(t); });
        R.sgaps[pid] = el('g', { 'data-sgap': pid }, scene);
      }
      R.frontSph = el('g', { 'class': 's3d-front' }, scene);
      // the WWW globe and its regions
      R.regBack = el('g', null, R.globeG);
      var gg = el('g', { 'class': 's3d-globe s3d-node', 'data-id': gN.id, tabindex: '0', role: 'button', 'aria-label': ariaOf(gN) }, R.globeG);
      el('title', null, gg).textContent = ariaOf(gN) + ' · every IGW, NAT and public ALB connects here';
      el('circle', { r: 100, fill: 'url(#s3d-globeg)', 'class': 's3d-sph-body s3d-rim-SPECIAL' + (S.sel === gN.id ? ' s3d-plate-sel' : '') }, gg);
      R.mers = [];
      [[100, 100], [100, 34], [100, 70]].forEach(function (rr, i2) { var me = el('ellipse', { 'class': 's3d-globe-mer', rx: i2 === 0 ? 100 : rr[1], ry: i2 === 0 ? 30 : 100 }, gg); if (i2) R.mers.push(me); });
      el('ellipse', { 'class': 's3d-globe-mer', rx: 100, ry: 62 }, gg);
      el('use', { href: '#ic-' + icon('internet', 'globe'), x: -26, y: -26, width: 52, height: 52, opacity: 0.35 }, gg);
      R.globe = { n: gN, g: gg }; regN(gN.id, gg);
      if (!layersOK(gN.layers)) gg.style.opacity = 0.45;
      R.regFront = el('g', null, R.globeG);
      NODES.forEach(function (n) {
        if (!isOut(n) || n.globe || !n._on) return;
        var o = n.region ? makeMarker(n) : makeOnprem(n);
        R.sph.push(o); regN(n.id, o.g);
      });
      // cables: slab to slab (split per gap), globe/region/on-prem to slab, outside to outside. In the Risks view the lines of
      // one kind between the outside and one VPC (or account) merge into one ×N line, unless they are lit or on an attack path:
      // lines to addresses (network ranges, DNS targets: the user's 0.0.0.0 and WWW) into the globe itself, or into their
      // party when a critical or high finding is about them; other lines per party, and only when nothing is found about them
      // (the plan: weak-gate and unidentified lines are never merged). A click opens one (S.openB): its lines are drawn on
      // their own and listed in the panel.
      var bund = {}, ADDR = { inet: 1, latent: 1, nat: 1, dns: 1, policy: 1 };
      function cable(e, many, outN, key) {
        var na = N[e.a], nb = N[e.b], st = edgeInfo(e), inner = isOut(na) ? nb : na, bothOut = isOut(na) && isOut(nb);
        var al = many ? Math.max.apply(null, many.map(edgeAlpha)) : key ? 1 : edgeAlpha(e);
        var c = { e: e, out: isOut(na) ? na : nb, inn: inner, bothOut: bothOut, st: st, al: al, o: connEls(st, bothOut ? R.outLines : R.sgaps[inner.plane], al, e.id) };
        c.ends = endEls(st, c.o.g);
        if (e.gate) c.gate = true;
        regE(e.id, c.o.g); R.scab.push(c);
        if (!many) return;
        // the inner end lands on the members' VPC box, else on the member nearest their centre (update() follows them);
        // hovering a member lights the line
        c.many = many; c.key = key; c.out = outN; c.mem = many.map(function (m) { return isOut(N[m.a]) ? N[m.b] : N[m.a]; });
        c.inn = { id: '', plane: inner.plane, flat: true, x: 0, y: 0 };
        var vb = inner.src && inner.src.vpc && N[inner.src.vpc]; c.box = vb && vb.rect && vb.plane === inner.plane ? vb : null;
        if (isOut(na)) { c.na = outN; c.nb = c.inn; } else { c.na = c.inn; c.nb = outN; }
        many.forEach(function (m) { if (m !== e) regE(m.id, c.o.g); });
        R.bund[e.id] = c;
      }
      EDGES.forEach(function (e) {
        if (!edgeDrawn(e)) return;
        var na = N[e.a], nb = N[e.b];
        if (na.plane === nb.plane && !isOut(na)) return;
        var st = edgeInfo(e), al = edgeAlpha(e);
        if (isOut(na) || isOut(nb)) {
          var inner = isOut(na) ? nb : na;
          if ((isOut(na) && !na._on) || (isOut(nb) && !nb._on)) return;
          var o = isOut(na) ? na : nb, addr = ADDR[e.k] && o.region && (o.layer === 'network' || o.layer === 'recon');
          if (S.quiet && !(isOut(na) && isOut(nb)) && !ONPATH[e.id] && !lit(e) && o.recon !== 'UNIDENTIFIED' && (addr || !rk(e))) {
            var wide = addr && rk(e) < 2 && gN._on;
            var key = [isOut(na) ? 'in' : 'out', wide ? GLOBE_ID : o.id, e.k, e.tunnel, inner.plane, (inner.src && inner.src.vpc) || inner.acct].join('|');
            if (key === S.openB) { cable(e, null, null, key); return; }
            (bund[key] = bund[key] || { out: wide ? gN : o, list: [] }).list.push(e); return;
          }
          cable(e); return;
        }
        var up = IDX[na.plane] < IDX[nb.plane], top = up ? na : nb, bot = up ? nb : na, ia = IDX[top.plane], ib = IDX[bot.plane];
        var cc = { e: e, top: top, bot: bot, ia: ia, ib: ib, st: st, al: al, bLower: up, segs: [] };
        for (var g = ia + 1; g <= ib; g++) { var so = connEls(st, R.gaps[ORDER[g]], al, e.id); cc.segs.push(so); regE(e.id, so.g); }
        var eg = el('g', { 'class': 's3d-hlx' + (al <= 0.1 ? ' s3d-qt' : ''), style: 'opacity:' + al }, R.gaps[ORDER[up ? ib : ia + 1]]); cc.ends = endEls(st, eg); regE(e.id, eg);
        if (e.gate) cc.gate = true;
        R.cross.push(cc);
      });
      Object.keys(bund).forEach(function (key) {      // a merged line carries the worst control of its members; one party: it ends there
        var b = bund[key], GW = { bad: 3, unk: 2, ok: 1 }, outs = b.list.map(function (m) { return isOut(N[m.a]) ? N[m.a] : N[m.b]; });
        if (b.list.length < 2) cable(b.list[0]);
        else cable(b.list.reduce(function (r, m) { return (GW[m.gate] || 0) > (GW[r.gate] || 0) ? m : r; }), b.list,
          outs.every(function (x) { return x === outs[0]; }) ? outs[0] : b.out, key);
      });
      // gate dots, plane titles, corner names, grips
      R.gateG = el('g', { 'class': 's3d-gates' }, scene);
      R.cross.concat(R.scab).concat(ORDER.reduce(function (a, p) { return a.concat(R.planes[p].edges); }, [])).forEach(function (c) {
        if (!c.gate) return;
        var k = c.e.gate;
        var ga = c.al != null ? c.al : edgeAlpha(c.e);
        c.gateEl = el('g', { 'class': 's3d-gd s3d-hlx' + (ga <= 0.1 ? ' s3d-qt' : ''), style: 'opacity:' + ga }, R.gateG);
        el('title', null, c.gateEl).textContent = c.many ? bundleText(c) : N[c.e.a].name + ' → ' + N[c.e.b].name + ': ' + (k === 'ok' ? 'control present' : k === 'bad' ? 'control missing' : 'not visible to the scanner') + (c.e.gt ? ' (' + c.e.gt + ')' : '');
        el('circle', { 'class': 's3d-gc s3d-gc-' + k, r: 6.5 }, c.gateEl);
        el('path', { 'class': 's3d-gp s3d-gp-' + k, d: glyphPath(k) }, c.gateEl);
        (c.many || [c.e]).forEach(function (m) { regE(m.id, c.gateEl); });
      });
      R.cntG = el('g', { 'class': 's3d-cnts' }, scene);
      R.scab.forEach(function (c) {
        if (!c.many) return;
        var t = '×' + c.many.length; c.cntW = Math.ceil(tw(t, 'sub')) + 12;
        c.cnt = el('g', { 'class': 's3d-bn s3d-hlx', 'data-e': c.e.id, style: 'opacity:' + Math.max(c.al, 0.35) }, R.cntG);
        el('rect', { 'class': 's3d-f-' + c.st.k, x: -c.cntW / 2, y: -8, width: c.cntW, height: 16, rx: 8 }, c.cnt);
        el('text', { y: 4 }, c.cnt).textContent = t;
        c.many.forEach(function (m) { regE(m.id, c.cnt); });
      });
      R.titleG = el('g', { 'class': 's3d-titles' }, scene);
      ORDER.forEach(function (pid) { R.titles[pid] = el('text', { 'class': 's3d-t-ptitle s3d-ptbtn', 'data-expand': pid, tabindex: '0', role: 'button', 'aria-label': PL[pid].name + ' plane: ' + (S.expand === pid ? 'back to the stack' : 'expand') }, R.titleG); R.titles[pid].textContent = PL[pid].n + ' ' + PL[pid].name; });
      R.cornerG = el('g', { 'class': 's3d-corners' }, scene);
      NODES.forEach(function (n) {
        if (!nodeExists(n) || isOut(n)) return;
        var vpcLab = n.kind === 'vpc' && (S.emph === 'network' || R.lod >= 1);
        if (!(n.kind === 'acct' || vpcLab)) return;
        var g = el('g', { 'class': 's3d-hlx', 'data-id': n.id, 'aria-hidden': 'true' }, R.cornerG), t = el('text', { 'class': 's3d-t-corner', x: 0, y: 0 }, g);
        t.textContent = n.short.length > 22 ? n.short.slice(0, 21) + '…' : n.short;
        var w = tw(t.textContent, 'corner'), lines = 1, wName = w;
        if (n.kind === 'vpc' && n.cidr && ON.has('detail')) { var c2 = el('text', { 'class': 's3d-t-cidr', x: 0, y: 13 }, g); c2.textContent = n.cidr; w = Math.max(w, tw(n.cidr, 'mono')); lines = 2; }
        R.corners.push({ n: n, g: g, w: w, wName: wName, lines: lines }); regN(n.id, g);
      });
      R.gripG = el('g', { 'class': 's3d-grips' }, scene); R.grips = []; R.exps = [];
      function mkGrip(key, label) { var g = el('g', { 'class': 's3d-grip', 'data-grip': key, tabindex: '0', role: 'button', 'aria-label': label + ' · drag, or use the arrow keys, to move it' }, R.gripG); el('title', null, g).textContent = label + ' (drag to move; Shift for height on the globe and cube)'; el('circle', { 'class': 's3d-grip-c', r: 9 }, g); [-3, 0, 3].forEach(function (yy) { [-2, 2].forEach(function (xx) { el('circle', { 'class': 's3d-grip-d', cx: xx, cy: yy, r: 1.1 }, g); }); }); R.grips.push({ key: key, g: g }); }
      if (!S.expand) {
        ORDER.forEach(function (p) {
          if (!planeOn(p)) return;
          mkGrip('plane:' + p, 'Move the ' + PL[p].name.toLowerCase() + ' plane');
          var xg = el('g', { 'class': 's3d-grip s3d-expbtn', 'data-expand': p, tabindex: '0', role: 'button', 'aria-label': (p === 'accounts' ? 'Expand the OU tree' : 'Expand the ' + PL[p].name.toLowerCase() + ' plane') + '; the other layers make room' }, R.gripG);
          el('title', null, xg).textContent = p === 'accounts' ? 'Expand OU tree' : 'Expand this plane';
          el('circle', { 'class': 's3d-grip-c', r: 9 }, xg); el('path', { 'class': 's3d-expglyph', d: 'M-4 -1l4 -4 4 4M-4 5l4 -4 4 4' }, xg);
          R.exps.push({ p: p, g: xg });
        });
        if (gN._on) mkGrip('globe', 'Move the internet globe');
        if (OPN && OPN._on) mkGrip('op', 'Move the on-prem block');
      }
      R.quietNote = '';
      if (S.quiet) {      // what the Risks view leaves out, counted on what is shown
        var vp = visPres(), dal = {}, pl = function (k, w) { return k + ' ' + w + (k === 1 ? '' : 's'); };
        var shown = function (n) { return vp[isOut(n) ? 'outside' : n.plane] && (!isOut(n) || n._on); };
        var vis = Object.keys(R.bund).map(function (k) { return R.bund[k]; }).filter(function (c) { return vp[c.inn.plane] && vp.outside; });
        R.scab.forEach(function (c) { (c.many || [c.e]).forEach(function (m) { dal[m.id] = c.al; }); });
        var seen = EDGES.filter(function (e) { return edgeExists(e) && shown(N[e.a]) && shown(N[e.b]); });
        var hid = seen.filter(function (e) { return !edgeDrawn(e); }).length;
        var faded = related ? 0 : seen.filter(function (e) { return edgeDrawn(e) && (e.id in dal ? dal[e.id] : edgeAlpha(e)) <= 0.1; }).length;
        var later = NODES.filter(function (n) { var ws = S.findings && worstSev(n); return ws && nodeExists(n) && shown(n) && !badgeOK(ws, n); }).length;
        var merged = vis.reduce(function (a, c) { return a + c.many.length; }, 0);
        later = [hid ? pl(hid, 'context line') : '', later ? pl(later, 'medium/low badge') : ''].filter(Boolean).join(' and ');
        R.quietNote = ['Risks', faded ? pl(faded, 'line') + ' faded' : '', vis.length ? pl(merged, 'outside line') + ' merged into ' + vis.length + ' (click to split)' : '',
          later ? later + ' show on selection' : ''].filter(Boolean).join(' · ');
      }
      treeBuild();
      R.labG = el('g', { 'class': 's3d-labs' }, scene);
      update(); sortTokens(); place();
      if (S.hover || S.hoverE) applyHL();
      if (act) (qa('[tabindex]').filter(function (x) { return key && x.getAttribute(key) === val; })[0] || stage).focus({ preventScroll: true });
    }
    function badgeOK(ws, n) { return S.findings && ws && (!S.quiet || ws === 'crit' || ws === 'high' || n.id === S.sel || !!(related && related[n.id])); }
    function makeToken(n, parent) {
      var al = nodeAlpha(n);
      var tg = el('g', { 'class': 's3d-tok', style: 'opacity:' + al }, parent), t = { n: n, g: tg, flat: !!n.flat };
      regN(n.id, tg);
      if (!n.flat) { t.gs = el('ellipse', { 'class': 's3d-gshadow' }, tg); t.stem = el('line', { 'class': 's3d-stem' }, tg); }
      var ng = t.head = el('g', { 'class': 's3d-node', 'data-id': n.id, tabindex: '0', role: 'button', 'aria-label': ariaOf(n) }, tg);
      el('title', null, ng).textContent = ariaOf(n);
      var ic = n.kind === 'acct' ? (n.mgmt ? icon('management-account', 'account-group') : icon('account-group')) : icon(n.ic, n.kind === 'subnet' ? (n.pub ? 'public-subnet' : 'private-subnet') : null);
      if (n.flat) {
        var fs = n.kind === 'ou' ? 7 : n.kind === 'subnet' ? 6 : 8;
        if (S.sel === n.id) el('rect', { 'class': 's3d-plate s3d-plate-sel', x: -fs - 2, y: -fs - 2, width: fs * 2 + 4, height: fs * 2 + 4, rx: 3 }, ng);
        el('use', { href: '#ic-' + ic, x: -fs, y: -fs, width: fs * 2, height: fs * 2 }, ng);
        var ws0 = worstSev(n); if (badgeOK(ws0, n)) sevBadge(ws0, ng, fs + 1, -fs);
        return t;
      }
      var hs = n.kind === 'att' ? 9 : 13, many = n.src.members && n.src.members.length;
      if (many) el('rect', { 'class': 's3d-plate', x: -hs + 4, y: -hs - 4, width: hs * 2, height: hs * 2, rx: 6 }, ng);
      el('rect', { 'class': 's3d-ped', x: -hs, y: -hs + 3, width: hs * 2, height: hs * 2, rx: 6 }, ng);
      var pc = 's3d-plate';
      if (n.hz) pc += ' s3d-plate-hz';
      if (S.sel === n.id) pc += ' s3d-plate-sel';
      el('rect', { 'class': pc, x: -hs, y: -hs, width: hs * 2, height: hs * 2, rx: 6 }, ng);
      if (n.type === 'unread') { el('rect', { x: -hs, y: -hs, width: hs * 2, height: hs * 2, rx: 6, fill: 'url(#s3d-hatch)' }, ng); el('text', { 'class': 's3d-unk', y: 6 }, ng).textContent = '?'; }
      else el('use', { href: '#ic-' + ic, x: -(hs - 2.5), y: -(hs - 2.5), width: (hs - 2.5) * 2, height: (hs - 2.5) * 2 }, ng);
      if (many) { t.txt = el('text', { 'class': 's3d-many', x: hs + 3, y: hs + 5 }, ng); t.txt.textContent = '×' + many; }
      var ws = worstSev(n);
      if (badgeOK(ws, n)) sevBadge(ws, ng, hs - 1, -hs + 1);
      return t;
    }
    function makeOnprem(n) {
      var al = nodeAlpha(n);
      var g = el('g', { 'class': 's3d-op', 'data-id': n.id, style: 'opacity:' + al }, R.backG);
      R.backG.insertBefore(g, R.backG.firstChild);
      var o = { n: n, g: g, onprem: true, slabs: [] };
      o.side = el('polygon', { 'class': 's3d-op-side' }, g);
      o.ph = !!(n.src && n.src.future !== false) && S.emph !== 'network';
      if (o.ph) {
        // future extension: on-prem layers aligned with the cloud planes
        [['identity', ['users'], 'directory (identity)'], ['network', ['firewall-generic', 'vpn-gateway'], 'on-prem network'], ['data', ['client'], 'servers and data']].forEach(function (L) {
          if (!PL[L[0]]) return;
          var sl = { pid: L[0], el: el('polygon', { 'class': 's3d-op-slab' }, g), ics: [] };
          el('title', null, sl.el).textContent = 'future layer: ' + L[2] + ' (aligned with the cloud ' + L[0] + ' plane)';
          L[1].forEach(function (k, ii) { if (!hasIcon(k)) return; sl.ics.push({ off: (ii - (L[1].length - 1) / 2) * 0.5, el: el('use', { href: '#ic-' + k, width: 20, height: 20, 'class': 's3d-ghost-ic' }, g) }); });
          o.slabs.push(sl);
        });
        o.label = el('text', { 'class': 's3d-t-psub', 'text-anchor': 'middle' }, g); o.label.textContent = 'on-prem mapping · future extension';
      }
      o.top = el('polygon', { 'class': 's3d-op-top' }, g);
      o.front = el('polygon', { 'class': 's3d-op-front' }, g);
      o.cgw = el('use', { href: '#ic-' + icon('vpn-gateway', 'vpn-connection'), width: 18, height: 18 }, g);
      el('title', null, o.cgw).textContent = 'customer gateway · Site-to-Site VPN endpoint';
      var ng = o.ng = el('g', { 'class': 's3d-node', 'data-id': n.id, tabindex: '0', role: 'button', 'aria-label': ariaOf(n) + ', not scanned: only what AWS knows about it' }, g);
      el('title', null, ng).textContent = ariaOf(n) + ' · reached over the Site-to-Site VPN · on-prem mapping is a future extension';
      el('rect', { 'class': 's3d-ped', x: -16, y: -13, width: 32, height: 32, rx: 6 }, ng);
      el('rect', { 'class': 's3d-plate s3d-rim-NAMED' + (S.sel === n.id ? ' s3d-plate-sel' : ''), x: -16, y: -16, width: 32, height: 32, rx: 6 }, ng);
      el('use', { href: '#ic-' + icon(n.ic, 'datacenter-group'), x: -12, y: -12, width: 24, height: 24 }, ng);
      if (ON.has('recon')) reconBadge('NAMED', ng, 14, 14);
      var ws = worstSev(n); if (badgeOK(ws, n)) sevBadge(ws, ng, 14, -14);
      return o;
    }
    function makeMarker(n) {
      var al = nodeAlpha(n);
      var g = el('g', { 'class': 's3d-reg', style: 'opacity:' + al }, R.regFront);
      var patch = el('ellipse', { 'class': 's3d-regpatch s3d-rim-' + n.recon + (S.sel === n.id ? ' s3d-plate-sel' : '') }, g);
      var ng = el('g', { 'class': 's3d-node', 'data-id': n.id, tabindex: '0', role: 'button', 'aria-label': ariaOf(n) }, g);
      el('title', null, ng).textContent = ariaOf(n) + ' · scanned footprint ' + (n.foot || 'point') + (n.src && n.src.connector === 'later' ? ' · connector later' : '');
      var big = n.rr >= 0.14;
      el('circle', { r: big ? 13 : 9.5, 'class': 's3d-plate', style: 'stroke:none;opacity:.92' }, ng);
      el('use', { href: '#ic-' + icon(n.ic, 'globe'), x: big ? -10 : -7, y: big ? -10 : -7, width: big ? 20 : 14, height: big ? 20 : 14 }, ng);
      if (n.recon && (ON.has('recon') || n.recon === 'UNIDENTIFIED')) reconBadge(n.recon, ng, big ? 12 : 9, big ? 12 : 9);
      var ws = worstSev(n); if (badgeOK(ws, n)) sevBadge(ws, ng, big ? 12 : 9, big ? -12 : -9);
      return { n: n, g: g, ng: ng, patch: patch, marker: true, back: false };
    }

    /* ================= update: per-frame coordinates only ================= */
    var HEAD = {}, moving = false, faceOK = false;
    function norm2(a, b) { var dx = b[0] - a[0], dy = b[1] - a[1], L = Math.sqrt(dx * dx + dy * dy) || 1; return [dx / L, dy / L]; }
    function update() {
      if (!R) return;
      svg.setAttribute('viewBox', '0 0 ' + VW + ' ' + VH);
      var v = view = computeView(VW, VH), rank = 0, po = S.pres.outside;
      ORDER.forEach(function (pid) {
        var pr = S.pres[pid], Pp = R.planes[pid], tk = R.toks[pid], hidden = pr < 0.01;
        Pp.g.style.visibility = tk.g.style.visibility = R.gaps[pid].style.visibility = R.sgaps[pid].style.visibility = hidden ? 'hidden' : '';
        Pp.g.style.opacity = pr;
        Pp.edges.forEach(function (o) { if (o.gateEl) o.gateEl.style.display = hidden ? 'none' : ''; });
        if (hidden) return;
        var z = v.ZL[pid], T = THICK[pid];
        Pp.top.setAttribute('points', ptsStr(PLANE_PTS, z));
        var pts = [];
        for (var i = 0; i < PLANE_PTS.length; i++) { var a = P(PLANE_PTS[i][0], PLANE_PTS[i][1], z), b = P(PLANE_PTS[i][0], PLANE_PTS[i][1], z - T); pts.push([a[0], a[1]], [b[0], b[1]]); }
        Pp.hull.setAttribute('points', hull(pts).map(function (p) { return f1(p[0]) + ',' + f1(p[1]); }).join(' '));
        var above = null;
        for (var j = IDX[pid] - 1; j >= 0; j--) if (S.pres[ORDER[j]] > 0.01) { above = ORDER[j]; break; }
        if (above && v.ct > 0.05) {
          Pp.shadow.setAttribute('points', ptsStrOff(PLANE_PTS.map(function (p) { return [PW / 2 + (p[0] - PW / 2) * 0.96, PD / 2 + (p[1] - PD / 2) * 0.9]; }), z + 1, 14, 18));
          Pp.shadow.style.opacity = f1(0.13 * S.pres[above] * Math.min(1, 140 / Math.max(60, v.ZL[above] - z)) * 100) / 100;
          var wantF = moving ? '' : 'url(#s3d-blur)';
          if (Pp.shadow.getAttribute('filter') !== (wantF || null)) { if (wantF) Pp.shadow.setAttribute('filter', wantF); else Pp.shadow.removeAttribute('filter'); }
        } else Pp.shadow.setAttribute('points', '');
        Pp.content.style.opacity = tk.g.style.opacity = pr * (1 - 0.05 * rank) * (S.expTree === pid && pid === 'accounts' ? 1 - S.expAmt : 1);
        rank++;
        Pp.ghosts.forEach(function (gh) { gh.el.setAttribute('points', ptsStr(gh.pts, z)); });
        Pp.foots.forEach(function (ft) { ft.el.setAttribute('points', ptsStr(ft.pts, z)); });
        Pp.vpcs.forEach(function (vp) { var s = ptsStr(vp.pts, z); vp.el.setAttribute('points', s); if (vp.bad) vp.bad.setAttribute('points', s); if (vp.selr) vp.selr.setAttribute('points', s); });
        Pp.subs.forEach(function (sb) { if (sb.ring) { sb.ring.el.setAttribute('points', ptsStr(sb.ring.pts, z)); return; } var s = ptsStr(sb.pts, z); sb.el.setAttribute('points', s); if (sb.selr) sb.selr.setAttribute('points', s); });
        Pp.edges.forEach(function (o) {
          var cd = curveD(o.pts.map(function (p) { return [p[0], p[1], z]; }));
          setConn(o, cd.d, cd.f);
          var mid = bez([cd.a[0], cd.a[1], 0], [cd.b[0], cd.b[1], 0], [cd.c[0], cd.c[1], 0], [cd.e[0], cd.e[1], 0], 0.5);
          var dir = norm2(cd.c, cd.e), bt = N[o.e.b].flat ? 0 : 6;
          setEnds(o.ends, [cd.a[0], cd.a[1]], [cd.e[0] - dir[0] * bt, cd.e[1] - dir[1] * bt], dir, 1);
          o.gp = mid;
          if (o.gateEl) putGate(o, mid, edgeAlpha(o.e) * pr);
        });
        if (pid === 'accounts' && Pp.rootBand) strataUpdate(Pp, z);
        // project every token, then fan out standing heads that would overlap on screen (data-driven: works for any
        // density and camera). Heads move apart, their stems bend from the unchanged ground point to the moved head.
        var proj = tk.list.map(function (t) {
          var n = t.n, g = P(n.x, n.y, z);
          var h = t.flat ? g : P(n.x, n.y, z + STEM), k = Math.max(0.82, Math.min(1.18, h[2])) * (S.narrow ? 0.92 : 1) * heads();
          return { t: t, g: g, h: [h[0], h[1], h[2], h[3]], k: k, r: (t.n.kind === 'att' ? 10 : 14.5) * k, ox: h[0], oy: h[1], vis: !t.flat && t.g.style.display !== 'none' };
        });
        fanOut(proj.filter(function (q) { return q.vis; }));
        proj.forEach(function (q) {
          var t = q.t, n = t.n, g = q.g, h = q.h, k = q.k;
          HEAD[n.id] = [h[0], h[1], k, h[3]]; t.depth = h[3];
          t.head.setAttribute('transform', 'translate(' + f1(h[0]) + ' ' + f1(h[1]) + ') scale(' + (Math.round(k * 100) / 100) + ')');
          if (t.txt) t.txt.style.fontSize = f1(Math.max(11, 11 / k)) + 'px';       // the icon shrinks, the text stays readable
          if (t.flat) return;
          if (v.ct < 0.05) { t.gs.setAttribute('rx', 0); t.stem.setAttribute('x2', t.stem.getAttribute('x1') || 0); return; }
          t.gs.setAttribute('cx', f1(g[0])); t.gs.setAttribute('cy', f1(g[1])); t.gs.setAttribute('rx', f1(12 * k)); t.gs.setAttribute('ry', f1(Math.max(1.5, 12 * k * v.st * 0.55)));
          t.stem.setAttribute('x1', f1(g[0])); t.stem.setAttribute('y1', f1(g[1])); t.stem.setAttribute('x2', f1(h[0])); t.stem.setAttribute('y2', f1(h[1]));
        });
      });
      // the globe and its regions, the on-prem block
      R.backG.style.opacity = R.frontSph.style.opacity = po;
      R.backG.style.visibility = R.frontSph.style.visibility = po < 0.01 ? 'hidden' : '';
      var gw = sphereWorld(gN), gp = P(gw[0], gw[1], gw[2]), gr = GLOBE.R * view.s * gp[2];
      R.globe.g.style.display = gN._on ? '' : 'none';
      R.globe.g.setAttribute('transform', 'translate(' + f1(gp[0]) + ' ' + f1(gp[1]) + ') scale(' + f1(gr / 100 * 100) / 100 + ')');
      if (gN._on) HEAD[gN.id] = [gp[0], gp[1], gr / 100, gp[3]]; else delete HEAD[gN.id];
      R.globe.r = gr;
      R.sph.forEach(function (o) {
        if (o.onprem) { opUpdate(o); return; }
        var w = sphereWorld(o.n), p = P(w[0], w[1], w[2]);
        HEAD[o.n.id] = [p[0], p[1], 1, p[3]];
        var facing = (p[3] - gp[3]) / GLOBE.R, rs = o.n.rr * GLOBE.R * view.s * p[2], ang = Math.atan2(p[1] - gp[1], p[0] - gp[0]) / D2R;
        o.patch.setAttribute('cx', f1(p[0])); o.patch.setAttribute('cy', f1(p[1]));
        o.patch.setAttribute('rx', f1(Math.max(2, rs * Math.max(0.22, Math.abs(facing))))); o.patch.setAttribute('ry', f1(Math.max(2, rs)));
        o.patch.setAttribute('transform', 'rotate(' + f1(ang) + ' ' + f1(p[0]) + ' ' + f1(p[1]) + ')');
        o.ng.setAttribute('transform', 'translate(' + f1(p[0]) + ' ' + f1(p[1]) + ') scale(' + (Math.round(Math.max(0.6, Math.min(1.15, 0.75 + 0.35 * facing)) * 100) / 100) + ')');
        var back = facing < -0.05; if (back !== o.back) { o.back = back; (back ? R.regBack : R.regFront).appendChild(o.g); }
        o.g.style.opacity = (back ? 0.25 : 1) * nodeAlpha(o.n);
      });
      // cables between slabs: Bézier arcs split per gap
      R.cross.forEach(function (c) {
        var zT = v.ZL[c.top.plane], zB = v.ZL[c.bot.plane], dz = zT - zB;
        var vis = S.pres[c.top.plane] > 0.01 && S.pres[c.bot.plane] > 0.01 && dz > 2, op = Math.min(S.pres[c.top.plane], S.pres[c.bot.plane]);
        if (!vis) { c.segs.forEach(function (o) { o.g.style.display = 'none'; }); c.ends.dotA.parentNode.style.display = 'none'; if (c.gateEl) c.gateEl.style.display = 'none'; c.gp = null; return; }
        c.ends.dotA.parentNode.style.display = '';
        var tA = endPt(c.top, c.bot), bA = endPt(c.bot, c.top), hoT = c.top.flat ? 0 : STEM, hoB = c.bot.flat ? 0 : STEM;
        var C = [[tA[0], tA[1], zT + hoT], [tA[0], tA[1], zT + hoT - 0.55 * dz], [bA[0], bA[1], zB + hoB + 0.55 * dz], [bA[0], bA[1], zB + hoB]];
        var zs = [zT + hoT]; for (var g = c.ia + 1; g < c.ib; g++) zs.push(v.ZL[ORDER[g]]); zs.push(zB + hoB);
        var ts = zs.map(function (zz, i) { return i === 0 ? 0 : i === zs.length - 1 ? 1 : tAtZ(C, zz); });
        c.segs.forEach(function (o, i) { var sc = subCurve(C, ts[i], ts[i + 1]); if (!sc) { o.g.style.display = 'none'; return; } o.g.style.display = ''; o.g.style.opacity = c.al * op; var cd = curveD(sc); setConn(o, cd.d, cd.f); });
        var pA = P(C[0][0], C[0][1], C[0][2]), pB = P(C[1][0], C[1][1], C[1][2]), pC = P(C[2][0], C[2][1], C[2][2]), pD = P(C[3][0], C[3][1], C[3][2]);
        var gm = bez(C[0], C[1], C[2], C[3], 0.3), q2 = P(gm[0], gm[1], gm[2]);
        if (c.bLower) { var dB = norm2(pC, pD), bk = c.bot.flat ? 2 : 16; setEnds(c.ends, [pA[0], pA[1] + (c.top.flat ? 0 : 14)], [pD[0] - dB[0] * bk, pD[1] - dB[1] * bk], dB, 1); }
        else { var dA = norm2(pB, pA), ak = c.top.flat ? 2 : 16; setEnds(c.ends, [pD[0], pD[1] + (c.bot.flat ? 0 : 14)], [pA[0] - dA[0] * ak, pA[1] - dA[1] * ak], dA, 1); }
        c.gp = q2;
        if (c.gateEl) { c.gateEl.style.display = ''; putGate(c, q2, c.al * op); }
      });
      // cables from the globe, its regions and the on-prem block
      R.scab.forEach(function (c) {
        if (c.many && c.box) { var ow = sphereWorld(c.out), bp = boxPort(c.box, { x: ow[0], y: ow[1] }); c.inn.x = bp[0]; c.inn.y = bp[1]; }
        else if (c.many) {
          var sx = 0, sy = 0; c.mem.forEach(function (m) { sx += m.x / c.mem.length; sy += m.y / c.mem.length; });
          var near = c.mem.reduce(function (a, m) { return Math.hypot(m.x - sx, m.y - sy) < Math.hypot(a.x - sx, a.y - sy) ? m : a; });
          c.inn.x = near.x; c.inn.y = near.y;
        }
        var e = c.e, na = c.na || N[e.a], nb = c.nb || N[e.b];
        var op = po * (c.bothOut ? 1 : S.pres[c.inn.plane]);
        var vis = op > 0.01;
        c.o.g.style.display = vis ? '' : 'none'; if (c.gateEl) c.gateEl.style.display = vis ? '' : 'none'; if (c.cnt) c.cnt.style.display = vis ? '' : 'none';
        if (!vis) { c.gp = null; c.cntPts = null; return; }
        c.o.g.style.opacity = c.al * op;
        function wpt(n, other) {
          if (!isOut(n)) { var zz = v.ZL[n.plane] + (n.flat ? 0 : STEM); return [n.x, n.y, zz]; }
          var w = sphereWorld(n), ow = isOut(other) ? sphereWorld(other) : [other.x, other.y, v.ZL[other.plane]];
          if (n.globe) { var dx = ow[0] - w[0], dy = ow[1] - w[1], dzz = ow[2] - w[2], L = Math.sqrt(dx * dx + dy * dy + dzz * dzz) || 1; return [w[0] + dx / L * GLOBE.R, w[1] + dy / L * GLOBE.R, w[2] + dzz / L * GLOBE.R]; }
          return w;
        }
        var A = wpt(na, nb), B = wpt(nb, na);
        if (e.tunnel && S.emph === 'network') { var off = e.tunnel === 1 ? -9 : 9; A = [A[0], A[1] + off, A[2] + off * 0.6]; }
        var C1 = [A[0] + (B[0] - A[0]) * 0.42, A[1] + (B[1] - A[1]) * 0.42, A[2] + (isOut(na) ? 0 : 24)];
        var C2 = [B[0] + (A[0] - B[0]) * 0.32, B[1] + (A[1] - B[1]) * 0.32, B[2] + (isOut(nb) ? 0 : 24)];
        var cd = curveD([A, C1, C2, B]); setConn(c.o, cd.d, cd.f);
        if (c.cnt) {      // place() picks the spot that covers the fewest names and counts, then icons and gates
          c.cntPts = [0.6, 0.5, 0.7, 0.4, 0.8, 0.3, 0.9].map(function (s) { var mm = bez(A, C1, C2, B, s); return P(mm[0], mm[1], mm[2]); });
          var pm = c.cntPts[c.cntI || 0]; c.cnt.setAttribute('transform', 'translate(' + f1(pm[0]) + ' ' + f1(pm[1]) + ')'); c.cnt.style.opacity = Math.max(c.al, 0.35) * op;
        }
        var dirB = norm2(cd.c, cd.e), bk = isOut(nb) ? (nb.globe ? 3 : nb.marker ? 13 : 2) : (nb.flat ? 3 : 16);
        var dirA = norm2(cd.b, cd.a), ak = isOut(na) ? (na.globe ? 0 : na.marker ? 11 : 0) : (na.flat ? 0 : 14);
        var gm = bez(A, C1, C2, B, 0.35), q2 = P(gm[0], gm[1], gm[2]);
        setEnds(c.ends, [cd.a[0] - dirA[0] * ak, cd.a[1] - dirA[1] * ak], [cd.e[0] - dirB[0] * bk, cd.e[1] - dirB[1] * bk], dirB, 1);
        c.gp = q2;
        if (c.gateEl) putGate(c, q2, c.al * op);
      });
      // fixed names: account names on their tiles, VPC names in their box corner
      R.cornerBoxes = [];
      var tokBoxes = [];
      Object.keys(HEAD).forEach(function (id) { var hh = HEAD[id], n = N[id]; if (!hh || !n || n.globe) return; if (isOut(n) ? (po < 0.3 || !n._on) : S.pres[n.plane] < 0.3) return; var r = (n.onprem ? 24 : n.marker ? 11 : n.flat ? 9 : n.kind === 'att' ? 10 : 14) * hh[2]; tokBoxes.push({ x: hh[0] - r, y: hh[1] - r, w: 2 * r, h: 2 * r + 3 }); });
      R.corners.forEach(function (c) {
        var h = HEAD[c.n.id], pr = S.pres[c.n.plane];
        if (!h || pr < 0.05) { c.g.style.display = 'none'; return; }
        if (S.expTree === 'accounts' && c.n.plane === 'accounts' && S.expAmt > 0.4) { c.g.style.display = 'none'; return; }
        c.g.style.display = ''; c.g.style.opacity = pr * nodeAlpha(c.n) * (S.expTree === 'accounts' && c.n.plane === 'accounts' ? 1 - S.expAmt : 1);
        var best = null, bestA = 1e9, cid = c.g.children[1];
        [2, 1].forEach(function (lines) {
          if (best && bestA < 1) return;
          if (lines === 2 && c.lines !== 2) return;
          var hh2 = lines === 2 ? 28 : 15, w = lines === 2 ? c.w : (c.wName || c.w);
          [[11, -8], [-9, -9 - hh2], [-9, 11], [-11 - w, -8]].forEach(function (o) {
            var b = { x: h[0] + o[0], y: h[1] + o[1], w: w, h: hh2 }, a = 0;
            for (var qi = 0; qi < tokBoxes.length; qi++) { var q2 = tokBoxes[qi], ix = Math.min(q2.x + q2.w, b.x + b.w) - Math.max(q2.x, b.x), iy = Math.min(q2.y + q2.h, b.y + b.h) - Math.max(q2.y, b.y); if (ix > 0 && iy > 0) a += ix * iy; }
            R.cornerBoxes.forEach(function (q2) { var ix = Math.min(q2.x + q2.w, b.x + b.w) - Math.max(q2.x, b.x), iy = Math.min(q2.y + q2.h, b.y + b.h) - Math.max(q2.y, b.y); if (ix > 0 && iy > 0) a += ix * iy; });
            if (a < bestA - 0.5) { bestA = a; best = { b: b, o: o, lines: lines }; }
          });
        });
        if (R.corners.length > 10 && bestA > best.b.w * best.b.h * 0.3) { c.g.style.display = 'none'; return; }
        if (cid) cid.style.display = best.lines === 2 ? '' : 'none';
        c.g.setAttribute('transform', 'translate(' + f1(best.b.x) + ' ' + f1(best.b.y + 12) + ')');
        R.cornerBoxes.push({ x: best.b.x, y: best.b.y, w: best.b.w, h: best.b.h, fixed: 1 });
      });
      R.titleBoxes = [];
      ORDER.forEach(function (pid) {
        var t = R.titles[pid], pr = S.pres[pid];
        if (pr < 0.05) { t.style.display = 'none'; return; }
        t.style.display = ''; t.style.opacity = pr;
        var z = v.ZL[pid], cs = [P(0, 0, z), P(PW, 0, z), P(PW, PD, z), P(0, PD, z)].sort(function (a, b) { return a[0] - b[0]; });
        var lx = (cs[0][0] + cs[1][0]) / 2, ly = (cs[0][1] + cs[1][1]) / 2;
        var w = tw(t.textContent, 'ptitle') + t.textContent.length * 0.9, x = lx - w - 12, y = ly + 4;
        if (x < 4) { x = Math.max(4, cs[0][1] < cs[1][1] ? cs[0][0] : cs[1][0]); y = Math.max(13, Math.min(cs[0][1], cs[1][1]) - 8); }
        var boxes = tokBoxes.concat(R.titleBoxes, R.cornerBoxes);
        function hits(xx, yy) { var b = { x: xx, y: yy - 11, w: w, h: 14 }; return boxes.some(function (o) { return overlap(o, b, 2); }); }
        var tries = 0; while (hits(x, y) && tries < 40) { tries++; if (x > 6) x = Math.max(4, x - 10); else y -= 8; }
        t.setAttribute('x', f1(x)); t.setAttribute('y', f1(y));
        R.titleBoxes.push({ x: x, y: y - 11, w: w, h: 14, fixed: 1 });
      });
      overlaysUpdate(gp, gr);
      R.labs.forEach(function (L) {
        var a = L.gate ? L.gate.gp : HEAD[L.id]; if (!a) { L.g.style.display = 'none'; return; }
        L.g.style.display = '';
        L.g.setAttribute('transform', 'translate(' + f1(a[0] + L.dx) + ' ' + f1(a[1] + L.dy) + ')');
        L.g.style.opacity = L.n ? (isOut(L.n) ? po : S.pres[L.n.plane]) * Math.max(0.5, nodeAlpha(L.n)) : 1;
      });
      positionTip();
    }
    var gnav = q('.s3d-gnav'), miniG = q('.s3d-mini-g'), miniVP = q('.s3d-mini-vp'), MINI = null;
    function overlaysUpdate(gp, gr) {
      var v = view;
      R.mers.forEach(function (me, i) { me.setAttribute('rx', f1(Math.max(2, 100 * Math.abs(Math.sin(LAY.gspin + (i ? 0.6 : 1.25)))))); });
      R.grips.forEach(function (gq) {
        var pt;
        if (gq.key === 'globe') pt = [gp[0], gp[1] - gr - 12];
        else if (gq.key === 'op') { var c = opC(v), w0 = comp(v, [c[0], c[1], c[2] + OP.h]), q2 = P(w0[0], w0[1], w0[2]); pt = [q2[0], q2[1] - 12]; }
        else { var pid = gq.key.slice(6); if (S.pres[pid] < 0.05) { gq.g.style.display = 'none'; return; } var q3 = P(PW + 14, PD * 0.5, v.ZL[pid]); pt = [q3[0] + 6, q3[1]]; }
        pt = [Math.max(14, Math.min(VW - 14, pt[0])), Math.max(14, Math.min(VH - 14, pt[1]))]; // keep grips reachable inside the stage
        gq.g.style.display = ''; gq.g.setAttribute('transform', 'translate(' + f1(pt[0]) + ' ' + f1(pt[1]) + ')');
      });
      R.exps.forEach(function (xe) { if (S.pres[xe.p] < 0.05) { xe.g.style.display = 'none'; return; } var q4 = P(PW + 14, PD * 0.5, view.ZL[xe.p]); xe.g.style.display = ''; xe.g.setAttribute('transform', 'translate(' + f1(q4[0] + 6) + ' ' + f1(q4[1] + 24) + ')'); });
      treeUpdate();
      var showG = gN._on && S.pres.outside > 0.3 && REGIONS.some(function (n) { return n._on; });
      if (gnav.hidden === showG) gnav.hidden = !showG;
      R.gnavB = showG ? { x: gp[0] - 28, y: gp[1] + gr * 0.98 + 2, w: 56, h: 28 } : null;
      if (showG) { if (!RECT) cacheRects(); var sr = RECT.svg, stR = RECT.stage, sx = sr.width / VW; gnav.style.transform = 'translate(' + Math.round(sr.left - stR.left + gp[0] * sx - 26) + 'px,' + Math.round(sr.top - stR.top + (gp[1] + gr * 0.98) * sx + 4) + 'px)'; }
      if (!MINI || ((!moving || (drag && drag.mode === 'grip')) && MINI.key !== miniKey())) miniBuild();
      var corners = [[0, 0], [VW, 0], [VW, VH], [0, VH]].map(function (c2) { return unproject(c2[0], c2[1]); });
      if (corners.every(Boolean)) miniVP.setAttribute('points', corners.map(function (w) { var m = miniPt(w[0], w[1]); return f1(m[0]) + ',' + f1(m[1]); }).join(' '));
      else miniVP.setAttribute('points', '');
    }
    var RECT = null;
    function cacheRects() { var a = svg.getBoundingClientRect(), b = stage.getBoundingClientRect(); RECT = { svg: { left: a.left, top: a.top, width: a.width }, stage: { left: b.left, top: b.top } }; }
    on(window, 'scroll', function () { RECT = null; }, { passive: true });
    function unproject(sx, sy) {
      var v = view, U = (sx - v.ox) / v.s, W = (sy - v.oy) / v.s, den = v.st * DCAM + W * v.ct;
      if (den < DCAM * 0.08) return null;
      var yr = W * DCAM / den, f = DCAM / (DCAM - yr * v.ct), xr = U / f;
      var X = xr * v.c + yr * v.sn, Y = -xr * v.sn + yr * v.c;
      return [X + PW / 2, Y / (v.ky || 1) + PD / 2];
    }
    function miniKey() { return [LAY.g.join(','), LAY.o.join(','), ORDER.map(function (p) { return p + (LAY.off[p] || []).join(',') + (S.pres[p] > 0.05 ? 1 : 0); }).join(';'), S.pres.outside > 0.05 ? 1 : 0, GLOBE.R, OP.h].join('|'); }
    function miniPt(x, y) { return [MINI.ox + (x - MINI.x0) * MINI.k, MINI.oy + (y - MINI.y0) * MINI.k]; }
    function miniBuild() {
      var gx = GLOBE.cx + LAY.g[0], gy = GLOBE.cy + LAY.g[1], ox = OP.cx + LAY.o[0], oy = OP.cy + LAY.o[1];
      var x0 = Math.min(-60, ox - OP.h - 30, gx - GLOBE.R - 30), x1 = Math.max(PW + 60, gx + GLOBE.R + 30, ox + OP.h + 30), y0 = Math.min(-40, gy - GLOBE.R - 30, oy - OP.h - 30), y1 = Math.max(PD + 60, gy + GLOBE.R + 30, oy + OP.h + 30);
      var k = Math.min(162 / (x1 - x0), 102 / (y1 - y0));
      MINI = { key: miniKey(), x0: x0, y0: y0, k: k, ox: 4 + (162 - (x1 - x0) * k) / 2, oy: 4 + (102 - (y1 - y0) * k) / 2 };
      var h = '';
      ORDER.slice().reverse().forEach(function (pid) { if (S.pres[pid] < 0.05) return; var o = LAY.off[pid] || [0, 0], a = miniPt(o[0], o[1]); h += '<rect class="s3d-mini-pl" x="' + f1(a[0]) + '" y="' + f1(a[1]) + '" width="' + f1(PW * k) + '" height="' + f1(PD * k) + '" rx="2"><title>' + esc(PL[pid].name.toLowerCase()) + ' plane</title></rect>'; });
      if (S.pres.outside > 0.05) {
        var g2 = miniPt(gx, gy); h += '<circle class="s3d-mini-gl" cx="' + f1(g2[0]) + '" cy="' + f1(g2[1]) + '" r="' + f1(GLOBE.R * k) + '"><title>internet globe</title></circle>';
        if (OPN && OPN._on) { var o2 = miniPt(ox - OP.h, oy - OP.h); h += '<rect class="s3d-mini-op" x="' + f1(o2[0]) + '" y="' + f1(o2[1]) + '" width="' + f1(2 * OP.h * k) + '" height="' + f1(2 * OP.h * k) + '"><title>on-prem</title></rect>'; }
      }
      miniG.innerHTML = h;
    }
    function centerOnWorld(wx, wy, dur) {
      var p0 = P(wx, wy, view.zMid), tx = (TW.panX ? TW.panX.to : S.panX) + VW / 2 - p0[0], ty = (TW.panY ? TW.panY.to : S.panY) + VH / 2 - p0[1];
      if (dur) animateTo({ panX: tx, panY: ty }, dur); else { delete TW.panX; delete TW.panY; S.panX = tx; S.panY = ty; kick(); }
    }
    function zoomAt(k, mx, my, dur) {
      if (!view) return;
      var z0 = TW.zoom ? TW.zoom.to : S.zoom, px0 = TW.panX ? TW.panX.to : S.panX, py0 = TW.panY ? TW.panY.to : S.panY;
      var z1 = Math.max(ZMIN, Math.min(ZMAX, z0 * k)); if (Math.abs(z1 - z0) < 1e-4) return;
      var s0 = S.fitS * z0, s1 = S.fitS * z1, ox = view.scx + px0 - s0 * S.fitX, oy = view.scy + py0 - s0 * S.fitY;
      var rx = (mx - ox) / s0, ry = (my - oy) / s0;
      animateTo({ zoom: z1, panX: mx - view.scx + s1 * (S.fitX - rx), panY: my - view.scy + s1 * (S.fitY - ry) }, dur == null ? 160 : dur);
    }
    // world point of any selectable item (for fly-to)
    function worldOf(id) {
      var n = N[id];
      if (n) {
        if (isOut(n)) return { w: sphereWorld(n), z: n.globe ? Math.min(ZMAX, (VH * 0.75) / (GLOBE.R * 2 * S.fitS)) : n.onprem ? Math.min(ZMAX, (VH * 0.7) / (OP.h * 2.4 * S.fitS)) : 3.2 * ZMAX / 8, plane: null };
        var w = [n.rect ? (n.rect[0] + n.rect[2]) / 2 : n.x, n.rect ? (n.rect[1] + n.rect[3]) / 2 : n.y, view.ZL[n.plane] + (n.rect ? 0 : STEM / 2)];
        return { w: w, z: n.rect ? Math.max(1.2, Math.min(ZMAX, (VW * 0.6) / ((n.rect[2] - n.rect[0]) * S.fitS * 1.6))) : 3.4 * ZMAX / 8, plane: n.plane };
      }
      return null;
    }
    function ensureVisible(n) {
      if (!n) return;
      // focus only reveals; the shell owns the layer toggles, so a hidden plane just fades in for the camera move
      if (S.expand) collapsePlane();
    }
    function endMoves() { Object.keys(TW).forEach(function (k) { setVal(k, TW[k].to); delete TW[k]; }); view = computeView(VW, VH); }
    function flyTo(target) {
      if (!view) return;
      endMoves();
      var wpt, zt;
      if (target === 'fit') { fitNow(true); return; }
      if (target.indexOf('plane:') === 0) { var pid = target.slice(6); if (!planeOn(pid)) return; wpt = [PW / 2, PD / 2, view.Z[pid] + 10]; zt = Math.min(ZMAX, (VW * 0.8) / (PW * S.fitS)); }
      else if (E[target]) { var e = E[target], A = worldOf(e.a), B = worldOf(e.b); if (!A || !B) return; wpt = lerp3(A.w, B.w, 0.5); zt = Math.max(1.2, Math.min(3 * ZMAX / 8, Math.min(A.z, B.z) * 0.6)); }
      else { var o = worldOf(target); if (!o) return; ensureVisible(N[target]); wpt = o.w; zt = o.z; }
      var r = raw(view, wpt[0], wpt[1], wpt[2]), s1 = S.fitS * zt;
      animateTo({ zoom: zt, panX: s1 * (S.fitX - r[0]), panY: s1 * (S.fitY - r[1]) }, 520);
    }
    function flyToSet(ids) {
      endMoves();
      var pts = ids.map(worldOf).filter(Boolean); if (!pts.length) return;
      var raws = pts.map(function (o) { return raw(view, o.w[0], o.w[1], o.w[2]); });
      var xs = raws.map(function (r) { return r[0]; }), ys = raws.map(function (r) { return r[1]; });
      var cx = (Math.min.apply(null, xs) + Math.max.apply(null, xs)) / 2, cy = (Math.min.apply(null, ys) + Math.max.apply(null, ys)) / 2;
      var span = Math.max(80, Math.max.apply(null, xs) - Math.min.apply(null, xs), (Math.max.apply(null, ys) - Math.min.apply(null, ys)) * VW / VH);
      var zt = Math.max(1, Math.min(ZMAX, (VW * 0.7) / (span * S.fitS))), s1 = S.fitS * zt;
      animateTo({ zoom: zt, panX: s1 * (S.fitX - cx), panY: s1 * (S.fitY - cy) }, 560);
    }
    // region tour: a short eased glide between the big areas
    var tourIdx = -1;
    function areas() { return [gN.id].concat(ORDER.map(function (p) { return 'plane:' + p; })).concat(OPN ? [OPN.id] : []); }
    function areaOn(a) { return a.indexOf('plane:') === 0 ? planeOn(a.slice(6)) && S.pres[a.slice(6)] > 0.5 : N[a] && N[a]._on; }
    function glide(a) {
      if (!view || !areaOn(a)) return;
      var wpt, zt;
      if (a.indexOf('plane:') === 0) { var pid = a.slice(6); wpt = [PW / 2, PD / 2, view.ZL[pid]]; zt = Math.min(2.2, Math.max(1.3, (VW * 0.9) / (PW * S.fitS))); }
      else { wpt = sphereWorld(N[a]); zt = N[a].globe ? 1.6 : 1.8; }
      var r = raw(view, wpt[0], wpt[1], wpt[2]), s1 = S.fitS * zt;
      tourIdx = areas().indexOf(a);
      animateTo({ zoom: zt, panX: s1 * (S.fitX - r[0]), panY: s1 * (S.fitY - r[1]) }, reduce ? 0 : 750);
    }
    function tourStep(d) { var A = areas(); for (var i = 1; i <= A.length; i++) { var a = A[(tourIdx + d * i + A.length * 4) % A.length]; if (areaOn(a)) { glide(a); return; } } }
    // globe spin: step region to region so it faces the viewer
    function regionsOn() { return REGIONS.filter(function (n) { return n._on; }).sort(function (a, b) { return Math.atan2(a.dir[1], a.dir[0]) - Math.atan2(b.dir[1], b.dir[0]); }); }
    function faceAz() { return Math.atan2(view.c, view.sn); }
    function gStep(d) {
      var list = regionsOn(); if (!list.length) return;
      var fa = faceAz(), best = 0, bd = 9;
      list.forEach(function (n, i) { var a = Math.atan2(n.dir[1], n.dir[0]) + LAY.gspin, dd = Math.abs(Math.atan2(Math.sin(a - fa), Math.cos(a - fa))); if (dd < bd) { bd = dd; best = i; } });
      var n = list[(best + d + list.length) % list.length], target = fa - Math.atan2(n.dir[1], n.dir[0]), cur = TW['L:gspin'] ? TW['L:gspin'].to : LAY.gspin;
      target = cur + Math.atan2(Math.sin(target - cur), Math.cos(target - cur));
      gInertia = null; animateTo({ 'L:gspin': target }, 500); setTimeout(laySave, 520);
      S.hover = n.id; showTip(n.id);
    }
    function opUpdate(o) {
      var v = view, c = opC(v), h = OP.h, pts = [];
      function pp(x, y, z) { var w0 = comp(v, [x, y, z]); return P(w0[0], w0[1], w0[2]); }
      function ps(list) { return list.map(function (q2) { return f1(q2[0]) + ',' + f1(q2[1]); }).join(' '); }
      [-1, 1].forEach(function (sx) { [-1, 1].forEach(function (sy) { [-1, 1].forEach(function (sz) { var q2 = pp(c[0] + sx * h, c[1] + sy * h, c[2] + sz * h); pts.push([q2[0], q2[1]]); }); }); });
      o.side.setAttribute('points', hull(pts).map(function (q2) { return f1(q2[0]) + ',' + f1(q2[1]); }).join(' '));
      o.top.setAttribute('points', ps([pp(c[0] - h, c[1] - h, c[2] + h), pp(c[0] + h, c[1] - h, c[2] + h), pp(c[0] + h, c[1] + h, c[2] + h), pp(c[0] - h, c[1] + h, c[2] + h)]));
      var fy = v.c >= 0 ? c[1] + h : c[1] - h;
      o.front.setAttribute('points', ps([pp(c[0] - h, fy, c[2] + h), pp(c[0] + h, fy, c[2] + h), pp(c[0] + h, fy, c[2] - h), pp(c[0] - h, fy, c[2] - h)]));
      if (o.ph && o.slabs.length) {
        var zs = o.slabs.map(function (sl) { return v.Z[sl.pid] != null ? v.Z[sl.pid] - v.zMid : 0; }), span = Math.max(1, Math.max.apply(null, zs.map(Math.abs))), k = Math.min(1, h * 0.72 / span);
        o.slabs.forEach(function (sl, i) {
          var zz = c[2] + zs[i] * k, r = h * 0.78;
          sl.el.setAttribute('points', ps([pp(c[0] - r, c[1] - r, zz), pp(c[0] + r, c[1] - r, zz), pp(c[0] + r, c[1] + r, zz), pp(c[0] - r, c[1] + r, zz)]));
          sl.ics.forEach(function (ic) { var q2 = pp(c[0] + ic.off * h, c[1] + h * 0.2, zz + 4); ic.el.setAttribute('x', f1(q2[0] - 10)); ic.el.setAttribute('y', f1(q2[1] - 16)); });
        });
        var lt = pp(c[0], v.c >= 0 ? c[1] + h : c[1] - h, c[2] - h); o.label.setAttribute('x', f1(lt[0])); o.label.setAttribute('y', f1(lt[1] + 16));
      }
      var hd = pp(c[0] - h * 0.55, c[1] + h, c[2] + h * 0.55); o.ng.setAttribute('transform', 'translate(' + f1(hd[0]) + ' ' + f1(hd[1]) + ')');
      HEAD[o.n.id] = [hd[0], hd[1], 1, hd[3]];
      var fw = sphereWorld(o.n), fp = P(fw[0], fw[1], fw[2]); o.cgw.setAttribute('x', f1(fp[0] - 9)); o.cgw.setAttribute('y', f1(fp[1] - 9));
    }
    function strataUpdate(Pp, z) {
      var v = view, front = v.c >= 0, yy = front ? PD : 0;
      faceOK = v.ct > 0.05;
      function q4(x0, x1, za, zb) { return [P(x0, yy, za), P(x1, yy, za), P(x1, yy, zb), P(x0, yy, zb)]; }
      Pp.strata.forEach(function (s) {
        var r = N[s.f.id].rect, x0 = Math.max(RAD, r[0]), x1 = Math.min(PW - RAD, r[2]);
        if (!faceOK) { s.el.setAttribute('points', ''); if (s.x) s.x.setAttribute('transform', 'scale(0)'); return; }
        var qq = q4(x0, x1, z - 1, z - SLAB / 2);
        s.el.setAttribute('points', qq.map(function (p) { return f1(p[0]) + ',' + f1(p[1]); }).join(' '));
        s.el.style.opacity = nodeAlpha(N[s.f.id]);
        if (s.x) { var mx = (qq[0][0] + qq[1][0] + qq[2][0] + qq[3][0]) / 4, my = (qq[0][1] + qq[1][1] + qq[2][1] + qq[3][1]) / 4, hgt = Math.abs(qq[3][1] - qq[0][1]); s.x.setAttribute('transform', hgt > 7 ? 'translate(' + f1(mx) + ' ' + f1(my) + ') scale(' + Math.min(1, hgt / 12) + ')' : 'scale(0)'); }
      });
      if (!faceOK) { Pp.rootBand.setAttribute('points', ''); return; }
      var rq = q4(RAD, PW - RAD, z - SLAB / 2, z - SLAB + 1);
      Pp.rootBand.setAttribute('points', rq.map(function (p) { return f1(p[0]) + ',' + f1(p[1]); }).join(' '));
    }
    // Push overlapping heads apart in screen space. Few iterations, displacement capped, deterministic order.
    function fanOut(qs) {
      var n = qs.length; if (n < 2) return;
      var MAXD = 46, GAP = 3;
      for (var it = 0; it < 8; it++) {
        var moved = false;
        for (var i = 0; i < n; i++) for (var j = i + 1; j < n; j++) {
          var a = qs[i], b = qs[j], need = a.r + b.r + GAP;
          var dx = b.h[0] - a.h[0], dy = b.h[1] - a.h[1];
          var ox = need - Math.abs(dx), oy = need - Math.abs(dy);
          if (ox <= 0 || oy <= 0) continue;
          moved = true;
          // separate along the cheaper axis; ties (co-located) fan out horizontally by list order
          if (ox <= oy) { var sx = (dx === 0 ? 1 : Math.sign(dx)) * ox / 2; a.h[0] -= sx; b.h[0] += sx; }
          else { var sy = (dy === 0 ? 1 : Math.sign(dy)) * oy / 2; a.h[1] -= sy; b.h[1] += sy; }
        }
        qs.forEach(function (q) {
          var ddx = q.h[0] - q.ox, ddy = q.h[1] - q.oy, d = Math.hypot(ddx, ddy);
          if (d > MAXD) { q.h[0] = q.ox + ddx * MAXD / d; q.h[1] = q.oy + ddy * MAXD / d; }
        });
        if (!moved) break;
      }
    }
    function sortTokens() {
      if (!R || !view) return;
      ORDER.forEach(function (pid) {
        var tk = R.toks[pid], arr = tk.list.filter(function (t) { return t.g; });
        arr.forEach(function (t) { t.depth = P(t.n.x, t.n.y, view.ZL[pid])[3]; });
        arr.slice().sort(function (a, b) { return a.depth - b.depth; }).forEach(function (t) { tk.g.appendChild(t.g); });
      });
    }

    /* ================= labels: only names that earn their place, placed when motion settles ================= */
    function lodLevel() { var z = S.zoom; return z < 1.7 ? 0 : z < 2.5 ? 1 : z < 3.4 ? 2 : 3; }
    function inView(h) { return h && h[0] > 0 && h[0] < VW && h[1] > 0 && h[1] < VH; }
    function wantsLabel(n) {
      if (!nodeVisible(n) || n.globe || (isOut(n) && !n._on)) return false;
      if (n.kind === 'acct' || n.kind === 'subnet' || (n.kind === 'vpc' && R.corners.some(function (c) { return c.n === n; }))) return false;
      if (n.id === S.sel) return true;
      if (related && related[n.id]) return true;
      if (S.expand && S.expand !== 'accounts' && n.plane === S.expand) return true;
      if (S.expTree === 'accounts' && n.plane === 'accounts') return false;
      if (n.onprem && S.emph === 'network') return true;
      if (S.quiet && !related && !S.expand && rk(n) > 1) return true;
      if (R.lod >= 1 && inView(HEAD[n.id])) return true;
      return false;
    }
    function labelText(n) { var t = n.short || n.name; return t.length > 30 ? t.slice(0, 29) + '…' : t; }
    function place() {
      if (!R) return;
      R.labG.textContent = ''; R.labs = [];
      var placed = (R.titleBoxes || []).concat(R.cornerBoxes || [], R.gnavB ? [R.gnavB] : []), obst = [], po = S.pres.outside;
      Object.keys(HEAD).forEach(function (id) { var h = HEAD[id], n = N[id]; if (!h || !n || n.globe) return; if (isOut(n) ? po < 0.5 : S.pres[n.plane] < 0.5) return; var r = (n.onprem ? 26 : n.flat ? 9 : 15) * h[2]; obst.push({ x: h[0] - r, y: h[1] - r, w: 2 * r, h: 2 * r + 2, id: id }); });
      R.cross.concat(R.scab).forEach(function (c) { if (c.gp && c.gateEl && c.gateEl.style.display !== 'none') obst.push({ x: c.gp[0] - 8, y: c.gp[1] - 8, w: 16, h: 16 }); });
      R.scab.forEach(function (c) {
        if (!c.cntPts || c.cnt.style.display === 'none') return;
        var bx = function (p) { return { x: p[0] - c.cntW / 2, y: p[1] - 8, w: c.cntW, h: 16 }; }, k = 0, least = Infinity;
        for (var i = 0; i < c.cntPts.length && least; i++) {
          var b = bx(c.cntPts[i]), s = 100 * placed.filter(function (q) { return overlap(q, b, 1); }).length + obst.filter(function (q) { return overlap(q, b); }).length;
          if (s < least) { least = s; k = i; }
        }
        c.cntI = k; placed.push(bx(c.cntPts[k]));
      });
      var items = NODES.filter(wantsLabel).map(function (n) { var t = labelText(n); return { n: n, t: t, w: Math.ceil(tw(t, 'name') + 12), h: 19, pri: n.id === S.sel ? 1000 : (related && related[n.id] ? 100 : 0) + (findByNode[n.id] ? 10 : 0) + (S.quiet ? rk(n) * 20 : 0) }; });
      items.sort(function (a, b) { return b.pri - a.pri; });
      var hidden = 0;
      items.forEach(function (it) {
        var h = HEAD[it.n.id]; if (!h) return;
        var w = it.w, hh = it.h, r = (it.n.onprem ? 27 : it.n.flat ? 10 : 16) * h[2], c = [[h[0] + r + 2, h[1] - hh / 2], [h[0] - r - 2 - w, h[1] - hh / 2], [h[0] - w / 2, h[1] - r - hh - 2], [h[0] - w / 2, h[1] + r + 2],
          [h[0] + r + 2, h[1] - hh - 4], [h[0] + r + 2, h[1] + 4], [h[0] - r - 2 - w, h[1] - hh - 4], [h[0] - r - 2 - w, h[1] + 4]];
        [30, 56].forEach(function (d) { c.push([h[0] + r + d, h[1] - hh / 2], [h[0] - r - d - w, h[1] - hh / 2], [h[0] - w / 2, h[1] - r - hh - d], [h[0] - w / 2, h[1] + r + d]); });
        var best = null;
        for (var i = 0; i < c.length; i++) {
          var b = { x: c[i][0], y: c[i][1], w: w, h: hh };
          if (b.x < 2 || b.y < 2 || b.x + w > VW - 2 || b.y + hh > VH - 2) continue;
          if (placed.some(function (p) { return overlap(p, b, 1); })) continue;
          if (obst.some(function (p) { return p.id !== it.n.id && overlap(p, b); })) continue;
          best = b; break;
        }
        if (!best && (it.n.id === S.sel || (S.quiet && !related && (worstSev(it.n) === 'crit' || isOut(it.n) && rk(it.n) > 1)))) for (var j = 0; j < c.length && !best; j++) { var b2 = { x: c[j][0], y: c[j][1], w: w, h: hh }; if (b2.x >= 2 && b2.y >= 2 && b2.x + w <= VW - 2 && b2.y + hh <= VH - 2 && !placed.some(function (p) { return overlap(p, b2, 1); })) best = b2; }
        if (!best) { if (inView(h)) hidden++; return; }
        placed.push(best);
        var dx = best.x - h[0], dy = best.y - h[1];
        var g = el('g', { 'class': 's3d-lab s3d-hlx', 'data-id': it.n.id, 'aria-hidden': 'true' }, R.labG);
        var cx = Math.max(dx, Math.min(0, dx + w)), cy = Math.max(dy, Math.min(0, dy + hh));
        if (Math.abs(cx) + Math.abs(cy) > r + 14) el('line', { 'class': 's3d-lead', x1: f1(cx), y1: f1(cy), x2: 0, y2: 0, transform: 'translate(' + f1(-dx) + ' ' + f1(-dy) + ')' }, g);
        el('rect', { 'class': 's3d-card' + (it.n.id === S.sel ? ' s3d-card-sel' : ''), x: 0, y: 0, width: w, height: hh, rx: 9.5 }, g);
        var t = el('text', { 'class': 's3d-t-name', x: 6, y: 13.5 }, g); t.textContent = it.t;
        R.labs.push({ g: g, id: it.n.id, n: it.n, dx: dx, dy: dy }); regN(it.n.id, g);
      });
      if (R.lod >= 3 || ON.has('detail') && R.lod >= 2) R.cross.concat(R.scab).forEach(function (c) {
        if (!c.gateEl || !c.gp || c.gateEl.style.display === 'none' || !inView(c.gp) || !c.e.gt) return;
        var t = c.e.gt, w = Math.ceil(tw(t, 'sub') + 12), hh = 17, cand = [[12, -hh / 2], [-12 - w, -hh / 2], [-w / 2, -26], [-w / 2, 10]], best = null;
        for (var i = 0; i < cand.length && !best; i++) { var b = { x: c.gp[0] + cand[i][0], y: c.gp[1] + cand[i][1], w: w, h: hh }; if (!placed.some(function (p) { return overlap(p, b, 1); }) && !obst.some(function (p) { return overlap(p, b); })) best = b; }
        if (!best) return; placed.push(best);
        var k = c.e.gate === 'ok' ? 's3d-t-good' : c.e.gate === 'bad' ? 's3d-t-warn' : 's3d-t-sub';
        var g = el('g', { 'class': 's3d-lab s3d-hlx', 'aria-hidden': 'true' }, R.labG);
        el('rect', { 'class': 's3d-card', x: 0, y: 0, width: w, height: hh, rx: 8.5 }, g); var tt = el('text', { 'class': k, x: 6, y: 12 }, g); tt.textContent = t;
        R.labs.push({ g: g, gate: c, n: c.top || c.inn || N[c.e.b], dx: best.x - c.gp[0], dy: best.y - c.gp[1] }); regE(c.e.id, g);
      });
      hidden += R.corners.filter(function (c) { return c.g.style.display === 'none' && S.pres[c.n.plane] > 0.5; }).length;
      hiddenMsg.textContent = hiddenMsg.title = [R.quietNote, hidden ? hidden + ' name' + (hidden > 1 ? 's' : '') + ' did not fit without covering an icon: hover the icons' : '', pins > 20 && !S.quiet ? pins + ' pins are drawn only for the selected item' : ''].filter(Boolean).join(' · ');
      update();
      if (S.hover || S.hoverE) applyHL();
    }
    function overlap(a, b, pad) { pad = pad || 0; return a.x < b.x + b.w + pad && b.x < a.x + a.w + pad && a.y < b.y + b.h + pad && b.y < a.y + a.h + pad; }

    /* ================= hover: light the whole path, fade the rest ================= */
    function pathsOf(eid) { return PATHS.filter(function (p) { return p.edges.indexOf(eid) >= 0; }); }
    function applyHL() {
      if (!R) return;
      var ids = {}, eids = {};
      if (S.hoverE && R.bund[S.hoverE]) R.bund[S.hoverE].many.forEach(function (e) { eids[e.id] = 1; ids[e.a] = 1; ids[e.b] = 1; });
      else if (S.hoverE && E[S.hoverE]) {
        var ps = pathsOf(S.hoverE), list = ps.length ? [].concat.apply([], ps.map(function (p) { return p.edges; })) : [S.hoverE];
        if (list.indexOf(S.hoverE) < 0) list.push(S.hoverE);
        list.forEach(function (id) { var e = E[id]; if (!e || !edgeExists(e)) return; eids[id] = 1; ids[e.a] = 1; ids[e.b] = 1; });
        ps.forEach(function (p) { p.steps.forEach(function (s) { ids[s] = 1; }); });
      } else if (S.hover && N[S.hover]) {
        ids[S.hover] = 1;
        (edgesOf[S.hover] || []).forEach(function (e) { if (!edgeExists(e)) return; eids[e.id] = 1; ids[e.a] = 1; ids[e.b] = 1; });
      }
      var onn = !!(S.hover || S.hoverE);
      scene.classList.toggle('s3d-hl', onn);
      Array.prototype.forEach.call(scene.querySelectorAll('.s3d-on'), function (x) { x.classList.remove('s3d-on'); });
      if (!onn) return;
      Object.keys(ids).forEach(function (id) { (R.byNode[id] || []).forEach(function (x) { x.classList.add('s3d-on'); }); });
      Object.keys(eids).forEach(function (id) { (R.byEdge[id] || []).forEach(function (x) { x.classList.add('s3d-on'); }); });
    }
    function tipHTML(n) {
      var f = findsList(n);
      var h = '<b>' + esc(n.name) + '</b><div class="s3d-kind">' + esc(typeName(n)) + (n.acct && n.kind !== 'acct' && acctName(n.acct) ? ' · ' + esc(acctName(n.acct)) : '') + '</div>';
      if (n.cidr) h += '<div class="s3d-mono">' + esc(n.cidr) + '</div>';
      if (n.kind === 'acct' && !n.src.members) h += '<div class="s3d-mono">' + esc(n.id) + '</div>';
      if (n.onprem && n.src.cidrs) h += '<div class="s3d-mono">' + esc(n.src.cidrs.join(', ')) + '</div>';
      if (n.recon) h += '<div>recon: ' + n.recon.toLowerCase().replace('_', ' ') + ', ' + KNOWN[n.recon] + '</div>';
      few((n.src && n.src.detail) || [], 3, function (k) { return '+' + k + ' more'; }).forEach(function (d) { h += '<div>' + esc(d) + '</div>'; });
      if (f.length) h += '<div>' + few(f, 4, function (k) { return { severity: 'low', id: '+' + k + ' more' }; }).map(function (x) { var k = SEVK[x.severity] || 'low'; return '<span class="s3d-' + k + '">' + (k === 'crit' ? '◆' : k === 'high' ? '▲' : '■') + ' ' + esc(x.check || x.id) + '</span>'; }).join(' ') + '</div>';
      if (n.region) h += '<div class="s3d-mut">scanned footprint ' + (n.foot || 'point') + (n.src.footprint_why ? ' (' + esc(n.src.footprint_why) + ')' : '') + (n.src.connector === 'later' ? ' · connector later' : '') + '</div>';
      return h;
    }
    function bundleText(c) {
      var t = {}, w = { bad: 'control missing', unk: 'not visible to the scanner', ok: 'control present' }, m0 = c.mem[0], vpc = m0.src && m0.src.vpc && N[m0.src.vpc];
      c.many.forEach(function (m) { if (m.gate) t[m.gate] = (t[m.gate] || 0) + 1; });
      var outs = c.many.map(function (m) { return isOut(N[m.a]) ? N[m.a] : N[m.b]; }).filter(function (o, i, a) { return a.indexOf(o) === i; });
      return c.many.length + ' ' + LINES[c.e.src.kind][3].split(':')[0] + ' lines · ' + (vpc ? vpc.short + ' in ' : '') + (acctName(m0.acct) || 'no account') + ' ↔ ' + (outs.length > 1 ? outs.length + ' outside parties' : outs[0].short) +
        ['bad', 'unk', 'ok'].filter(function (k) { return t[k]; }).map(function (k, i) { return (i ? ', ' : ': ') + t[k] + ' ' + w[k]; }).join('');
    }
    function tipEdgeHTML(e) {
      var b = R && R.bund[e.id];
      if (b) return '<b>' + esc(bundleText(b)) + '</b><div>' + few(b.mem.filter(function (n, i, a) { return a.indexOf(n) === i; }).map(function (n) { return esc(n.short); }), 6, function (k) { return '+' + k + ' more'; }).join(', ') + '</div><div class="s3d-mut">click to see each line</div>';
      var ps = pathsOf(e.id);
      return '<b>' + esc(LINES[e.src.kind][3]) + '</b><div>' + esc(N[e.a].short) + ' → ' + esc(N[e.b].short) + '</div>' + (e.label ? '<div class="s3d-mut">' + esc(e.label) + (e.src.labels ? ' +' + (e.src.labels.length - 1) + ' more' : '') + '</div>' : '') + (e.gt ? '<div>gate: ' + esc(e.gt) + '</div>' : '') + (ps.length ? '<div class="s3d-kind">path: ' + esc(ps.map(function (p) { return p.title; }).join(' · ')) + '</div>' : '');
    }
    var tipAnchor = null;
    function showTip(id, eid, evt) {
      S.hover = id && N[id] ? id : ''; S.hoverE = !S.hover && eid && E[eid] ? eid : '';
      applyHL();
      if (!S.hover && !S.hoverE) { tip.hidden = true; tipAnchor = null; return; }
      tip.innerHTML = S.hover ? tipHTML(N[S.hover]) : tipEdgeHTML(E[S.hoverE]); tip.hidden = false;
      tipAnchor = S.hover ? null : evt ? [evt.clientX, evt.clientY] : null;
      positionTip();
    }
    function positionTip() {
      if (tip.hidden) return;
      var sr = svg.getBoundingClientRect(), stR = stage.getBoundingClientRect(), sx = sr.width / VW, x, y;
      if (S.hover) { var h = HEAD[S.hover]; if (!h) return; var rr = N[S.hover].globe ? (R.globe.r || 60) * 0.6 : 20; x = (sr.left - stR.left) + h[0] * sx + rr; y = (sr.top - stR.top) + h[1] * sx - 10; }
      else if (tipAnchor) { x = tipAnchor[0] - stR.left + 14; y = tipAnchor[1] - stR.top + 10; } else return;
      var tw2 = tip.offsetWidth || 220;
      if (x + tw2 > stR.width - 6) x = x - tw2 - 40;
      tip.style.transform = 'translate(' + Math.round(Math.max(4, x)) + 'px,' + Math.round(Math.max(4, y)) + 'px)';
    }

    /* ================= animation loop: one rAF, tweens, inertia, lift ================= */
    var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    var TW = {}, rafId = 0, lastT = 0, settleTimer = 0, inertia = null, gInertia = null, drag = null;
    function kick() { if (!rafId) rafId = requestAnimationFrame(frame); }
    function ease(k) { return k < 0.5 ? 4 * k * k * k : 1 - Math.pow(-2 * k + 2, 3) / 2; }
    function layRef(key) { var p = key.slice(2).split('.'), o = LAY; for (var i = 0; i < p.length - 1; i++) o = o[p[i]]; return [o, p[p.length - 1]]; }
    function setVal(key, v) { if (key.indexOf('L:') === 0) { var r = layRef(key); r[0][r[1]] = v; } else if (key.indexOf('pres.') === 0) S.pres[key.slice(5)] = v; else S[key] = v; }
    function getVal(key) { if (key.indexOf('L:') === 0) { var r = layRef(key); return r[0][r[1]]; } return key.indexOf('pres.') === 0 ? S.pres[key.slice(5)] : S[key]; }
    function animateTo(t, dur) {
      dur = reduce ? 0 : (dur == null ? 350 : dur);
      var now = performance.now();
      Object.keys(t).forEach(function (k) {
        if (k === 'pres') { Object.keys(t.pres).forEach(function (p) { add('pres.' + p, t.pres[p]); }); return; }
        var to = t[k]; if (k === 'yaw') to = S.yaw + (((to - S.yaw) % 360 + 540) % 360 - 180);
        add(k, to);
      });
      function add(key, to) { if (!dur) { setVal(key, to); delete TW[key]; return; } TW[key] = { from: getVal(key), to: to, t0: now, dur: dur }; }
      kick();
    }
    function stepTweens(now) { var any = false; Object.keys(TW).forEach(function (k) { var w = TW[k], p = Math.min(1, (now - w.t0) / w.dur); setVal(k, w.from + (w.to - w.from) * ease(p)); if (p >= 1) delete TW[k]; else any = true; }); return any; }
    function frame(now) {
      rafId = 0;
      var dt = lastT ? Math.min(50, now - lastT) : 16.7; lastT = now;
      var active = stepTweens(now);
      if (gInertia) { LAY.gspin += gInertia.v * dt; gInertia.v *= Math.pow(0.9, dt / 16.7); if (Math.abs(gInertia.v) < 0.00004) { gInertia = null; laySave(); } else active = true; }
      if (inertia) { S.yaw += inertia.v * dt; inertia.v *= Math.pow(0.92, dt / 16.7); if (Math.abs(inertia.v) < 0.004) inertia = null; else active = true; }
      ORDER.forEach(function (p) { var d = S.liftT[p] - S.lift[p]; if (Math.abs(d) > 0.05) { S.lift[p] += d * (reduce ? 1 : 1 - Math.exp(-dt / 70)); active = true; } else S.lift[p] = S.liftT[p]; });
      var dragging = drag && drag.moved;
      if (active || dragging) { if (!moving) moving = true; clearTimeout(settleTimer); }
      if (!hostShown()) { lastT = 0; return; }
      update();
      if (active || dragging) syncSliders();
      if (active) kick(); else { lastT = 0; clearTimeout(settleTimer); settleTimer = setTimeout(settle, 120); }
    }
    function settle() { RECT = null; moving = false; if (!S.expand && S.expTree && S.expAmt < 0.01) { S.expTree = ''; build(); return; } if (R && lodLevel() !== R.lod) { build(); syncSliders(); return; } update(); sortTokens(); place(); syncSliders(); }
    function hostShown() { return root.offsetWidth > 0 && root.offsetHeight > 0; }

    /* ================= controls ================= */
    function visPres() {
      var o = {};
      if (S.expand) { ORDER.forEach(function (p) { o[p] = p === S.expand ? 1 : 0; }); o.outside = 0; return o; }
      ORDER.forEach(function (p) { o[p] = S.vis[p] ? 1 : 0; }); o.outside = S.vis.outside ? 1 : 0; return o;
    }
    function syncSliders() {
      var zo = q('[data-out="zoom"]'), zt = (Math.round(S.zoom * 10) / 10).toFixed(1) + '×'; if (zo && zo.textContent !== zt) zo.textContent = zt;
      [['tilt', '°'], ['explode', ''], ['yaw', '°']].forEach(function (r) {
        var e2 = q('[data-rng="' + r[0] + '"]'), v = Math.round(S[r[0]]);
        if (r[0] === 'yaw') v = Math.round(((S.yaw % 360) + 540) % 360 - 180);
        if (+e2.value !== v) e2.value = v;
        var o = q('[data-out="' + r[0] + '"]'), t = v + r[1]; if (o.textContent !== t) o.textContent = t;
      });
      var ob = q('.s3d-orbit'); if (ob) ob.setAttribute('aria-valuenow', String(Math.round(((S.yaw % 360) + 540) % 360 - 180)));
    }
    function applyLayers(animate) {
      readLayers();
      if (!S.vis.outside && !ORDER.some(function (p) { return S.vis[p]; })) { /* nothing on: keep the slabs faint rather than empty */ }
      build();
      var vp = visPres();
      if (animate) { animateTo({ pres: vp }); fitNow(true, { pres: vp }); } else { S.pres = vp; fitNow(false); build(); }
    }
    function applyPreset(name) {
      var c = CAM[name] || CAM.overview;
      if (S.expand) { S.expand = ''; S.expAmt = 0; S.expTree = ''; root.classList.remove('s3d-expanded'); backBtn.hidden = true; }
      S.preset = name; S.emph = c.emph || ''; inertia = null;
      readLayers(); build();
      var vp = visPres();
      animateTo({ yaw: c.yaw, tilt: c.tilt, explode: c.explode, pres: vp });
      fitNow(true, { yaw: c.yaw, tilt: c.tilt, explode: c.explode, pres: vp });
    }
    function selectLocal(id, opts) {
      S.sel = id && N[id] ? id : ''; S.selE = opts && opts.edge && E[opts.edge] ? opts.edge : ''; S.selPath = opts && opts.path ? opts.path : null; S.openB = '';
      build();
    }
    function openBundle(c) {
      var lis = c.many.map(function (m) {
        var o = isOut(N[m.a]) ? N[m.a] : N[m.b], i = o === N[m.a] ? N[m.b] : N[m.a];
        return '<li>' + CM.link(CM.kindOf(i.id), i.id, i.short) + ' · ' + CM.link(CM.kindOf(o.id), o.id, o.short) + (m.label ? ' <span class="cm-empty">' + esc(m.label) + '</span>' : '') + '</li>';
      });
      showTip(''); S.openB = c.key; build();
      CM.show({ title: bundleText(c), html: '<p>Drawn on their own on the map until you select something or press Escape.</p><ul>' + lis.join('') + '</ul>' });
    }
    function emitSelect(id) { bus.emit('select', id ? { kind: CM.kindOf(id), id: id } : null); }
    function panelPlane(pid) {
      var list = NODES.filter(function (n) { return n.plane === pid && nodeExists(n); });
      CM.show({ title: PL[pid].n + ' ' + PL[pid].name + ' plane', html: '<p>' + list.length + ' items on this plane in the current layers.</p><ul>' + list.map(function (n) { return '<li>' + CM.link('node', n.id, n.short) + ' <span class="cm-empty">' + esc(acctName(n.acct)) + '</span></li>'; }).join('') + '</ul>' });
    }

    on(root, 'click', function (ev) {
      var t = ev.target;
      var xb = t.closest('[data-expand],[data-back]');
      if (xb && root.contains(xb)) { if (xb.hasAttribute('data-back')) collapsePlane(); else expandPlane(xb.getAttribute('data-expand')); return; }
      var nb = t.closest('[data-dmode],[data-arrange],[data-resetlay],[data-tour],[data-gstep],[data-quiet]');
      if (nb && root.contains(nb)) {
        if (nb.hasAttribute('data-dmode')) { S.dragMode = nb.getAttribute('data-dmode'); qa('[data-dmode]').forEach(function (b) { b.setAttribute('aria-pressed', String(b === nb)); }); }
        else if (nb.hasAttribute('data-arrange')) { var onA = !root.classList.contains('s3d-arr'); root.classList.toggle('s3d-arr', onA); nb.setAttribute('aria-pressed', String(onA)); }
        else if (nb.hasAttribute('data-resetlay')) resetLayout();
        else if (nb.hasAttribute('data-tour')) tourStep(+nb.getAttribute('data-tour'));
        else if (nb.hasAttribute('data-quiet')) { var was = S.openB; S.quiet = nb.getAttribute('data-quiet') === '1'; S.openB = ''; qa('[data-quiet]').forEach(function (b) { b.setAttribute('aria-pressed', String(b === nb)); }); if (was) emitSelect(''); else build(); }
        else gStep(+nb.getAttribute('data-gstep'));
        return;
      }
      var cam = t.closest('[data-cam]');
      if (cam && root.contains(cam)) { var k = cam.getAttribute('data-cam'); if (k === 'in') zoomAt(1.4, view.scx, view.scy, 240); else if (k === 'out') zoomAt(1 / 1.4, view.scx, view.scy, 240); else if (k === 'fit') fitNow(true); else { var c = CAM[S.preset] || CAM.overview; animateTo({ yaw: c.yaw, tilt: c.tilt, explode: c.explode }); fitNow(true, { yaw: c.yaw, tilt: c.tilt, explode: c.explode }); } return; }
    });
    on(root, 'input', function (ev) {
      var t = ev.target, k = t.getAttribute && t.getAttribute('data-rng'); if (!k) return;
      delete TW[k]; inertia = null;
      S[k] = +t.value;
      q('[data-out="' + k + '"]').textContent = t.value + (k === 'explode' ? '' : '°');
      kick();
    });

    /* ================= expand one plane: the others make room; Accounts shows the OU tree from model.org ================= */
    var TREE = [], TN = {};
    (function treeData() {
      if (!HAS_ACCTS) return;
      var levels = 1 + MAXDEPTH, yTop = 26, accY = PD - 100;
      function y(depth) { return depth >= levels - 0.5 ? accY : yTop + (accY - 62 - yTop) * depth / Math.max(1, MAXDEPTH); }
      function tz(depth) { return Math.max(25, 125 - 100 * depth / Math.max(1, levels)); }
      var rootT = { id: 't-' + ROOT_ID, ref: ROOT_ID, kind: 'root', name: 'Root' + (M.scan && M.scan.org_id ? ' · ' + M.scan.org_id : ''), x: PW / 2, y: y(0), tz: tz(0), depth: 0 };
      rootT.chips = ((ORG.root && ORG.root.policies) || []).map(function (p) { return ['ok', p.name]; });
      rootT.chips = few(rootT.chips, 4, function (k) { return ['na', '+' + k + ' more']; });
      TREE.push(rootT);
      function addOU(o, parent, depth) {
        var f = FRAMES.filter(function (fr) { return fr.id === o.id; })[0]; if (!f) return;
        var a = STRIPS[f.first], b = STRIPS[f.last];
        var t = { id: 't-' + o.id, ref: o.id, parent: parent.id, kind: 'ou', name: o.name, x: (a.x0 + b.x1) / 2, y: y(depth), tz: tz(depth), depth: depth };
        t.chips = few((o.missing ? o.missing.map(function (m) { return ['bad', m]; }) : [['na', 'guardrails not read']]).concat((o.policies || []).filter(function (p) { return p.effect === 'deny'; }).map(function (p) { return ['ok', p.name]; })), 3, function (k) { return ['na', '+' + k + ' more']; });
        TREE.push(t);
        childAccts(o.id).forEach(function (ac, i) { addAcct(ac, t, depth + 1, i); });
        childOUs(o.id).forEach(function (c) { addOU(c, t, depth + 1); });
      }
      function addAcct(ac, parent, depth, i) {
        var s = STRIP[ac.id]; if (!s) return;
        var t = { id: 't-' + ac.id, ref: ac.id, parent: parent.id, kind: 'acct', name: ac.name || ac.id, sub: N[ac.id].src.members ? '' : ac.id, x: s.x0 + 14, y: accY + (STRIPS.indexOf(s) % 2) * 52, tz: 25, depth: depth };
        if (ac.is_management) t.chips = [['na', 'SCP-exempt']];
        t.tags = few(ac.delegated_admin || [], 3, function (k) { return '+' + k + ' more'; });
        TREE.push(t);
      }
      childAccts(ROOT_ID).forEach(function (ac, i) { addAcct(ac, rootT, 1, i); });
      childOUs(ROOT_ID).forEach(function (o) { addOU(o, rootT, 1); });
      TREE.forEach(function (t) { TN[t.id] = t; t.finds = (findByNode[t.ref] || []); });
    })();
    function treeOf(ref) { for (var i = 0; i < TREE.length; i++) if (TREE[i].ref === ref) return TREE[i]; return null; }
    function chainOf(t) { var c = []; while (t) { c.unshift(t); t = t.parent ? TN[t.parent] : null; } return c; }
    function effHTML(t) {
      var ch = chainOf(t), acc = acctById[t.ref], mg = acc && acc.is_management, rows = '';
      ch.forEach(function (x) {
        var src = x.kind === 'root' ? ORG.root : ouById[x.ref] || acctById[x.ref]; if (!src) return;
        (src.policies || []).forEach(function (p) { rows += '<li>' + ({ deny: '⊘ ', allow: '✓ ' }[p.effect] || '· ') + esc(x.name) + ': ' + esc(p.kind.toUpperCase()) + ' ' + esc(p.name) + (p.summary ? ' <span style="color:var(--muted)">' + esc(p.summary) + '</span>' : '') + '</li>'; });
        if (src.missing === null) rows += '<li>? ' + esc(x.name) + ': guardrails not read</li>';
        (src.missing || []).forEach(function (m) { rows += '<li style="color:var(--crit)">✗ ' + esc(x.name) + ': missing ' + esc(m) + '</li>'; });
      });
      return '<h4>Effective policy stack</h4><p style="font-family:var(--font-mono);font-size:11.5px">' + esc(ch.map(function (x) { return x.name; }).join(' → ')) + '</p>' + (mg ? '<p>SCPs do not apply to the management account.</p>' : '') + '<ul>' + rows + '</ul>';
    }
    function expandPlane(pid) {
      if (S.expand === pid) { collapsePlane(); return; }
      S.openB = '';
      if (!S.expand) S.expSaved = { yaw: S.yaw, tilt: S.tilt, zoom: S.zoom, panX: S.panX, panY: S.panY, fitS: S.fitS, fitX: S.fitX, fitY: S.fitY };
      S.expand = pid; S.expTree = pid; S.treeHover = '';
      root.classList.add('s3d-expanded'); backBtn.hidden = false; backBtn.textContent = '← Back to the stack · ' + PL[pid].name.toLowerCase() + ' expanded';
      build();
      var over = { yaw: 0, tilt: pid === 'accounts' ? 50 : 58, pres: visPres(), expAmt: 1 };
      animateTo({ yaw: over.yaw, tilt: over.tilt, pres: over.pres, expAmt: 1 }, 400);
      fitNow(true, over, 400);
      if (pid !== 'accounts') panelPlane(pid);
      else CM.show({ title: 'OU tree', html: '<p>Root → OUs → accounts with the policies attached at each level. Hover an account for its effective SCP and RCP stack; click it to select it.</p>' });
    }
    function collapsePlane() {
      if (!S.expand) return;
      var sv = S.expSaved || {}; S.expand = ''; S.treeHover = '';
      root.classList.remove('s3d-expanded'); backBtn.hidden = true;
      build();
      var t = { pres: visPres(), expAmt: 0 }; ['yaw', 'tilt', 'zoom', 'panX', 'panY', 'fitS', 'fitX', 'fitY'].forEach(function (k) { if (sv[k] != null) t[k] = sv[k]; });
      animateTo(t, 400);
    }
    function treeBuild() {
      R.tree = null; if (S.expTree !== 'accounts' || !TREE.length) return;
      var g = el('g', { 'class': 's3d-tree' }, scene), T = R.tree = { g: g, br: [], nodes: [] };
      var bg = el('g', null, g);
      TREE.forEach(function (t) { if (!t.parent) return; var e2 = el('path', { 'class': 's3d-cn s3d-k-tree', 'data-tchain': t.id }, bg); T.br.push({ t: t, el: e2 }); });
      TREE.slice().sort(function (a, b) { return a.y - b.y; }).forEach(function (t) {
        var ng = el('g', { 'class': 's3d-node s3d-tnode', 'data-tree': t.id, 'data-id': t.ref, tabindex: '0', role: 'button', 'aria-label': t.name + (t.sub ? ' ' + t.sub : '') + ', ' + t.kind + (t.chips && t.chips.length ? ', policies: ' + t.chips.map(function (c) { return (c[0] === 'bad' ? 'missing ' : '') + c[1]; }).join(', ') : '') + (t.finds.length ? ', findings ' + t.finds.map(function (f) { return f.id; }).join(' ') : '') }, g);
        el('title', null, ng).textContent = t.name + (t.sub ? ' · ' + t.sub : '');
        var big = t.kind === 'root' ? 15 : 13;
        el('rect', { 'class': 's3d-ped', x: -big, y: -big + 3, width: big * 2, height: big * 2, rx: 6 }, ng);
        el('rect', { 'class': 's3d-plate' + (S.sel === t.ref ? ' s3d-plate-sel' : ''), x: -big, y: -big, width: big * 2, height: big * 2, rx: 6 }, ng);
        var acc = acctById[t.ref];
        el('use', { href: '#ic-' + (t.kind === 'root' ? icon('organization') : t.kind === 'ou' ? icon('ou') : acc && acc.is_management ? icon('management-account', 'account') : icon('account-group')), x: -big + 3, y: -big + 3, width: big * 2 - 6, height: big * 2 - 6 }, ng);
        var ws = worstSev({ id: t.ref }); if (badgeOK(ws, { id: t.ref })) sevBadge(ws, ng, big - 1, -big + 1);
        var tx = big + 6, ty = -3, nt = el('text', { 'class': 's3d-t-name', x: tx, y: ty }, ng); nt.textContent = t.name;
        if (t.sub && t.sub !== t.name) { var st = el('text', { 'class': 's3d-t-cidr', x: tx, y: ty + 13 }, ng); st.textContent = t.sub; }
        var cy = t.sub ? ty + 20 : ty + 7;
        (t.chips || []).forEach(function (c, i) {
          var txt = (c[0] === 'bad' ? '✗ ' : c[0] === 'ok' ? '✓ ' : '') + c[1], w = tw(txt, 'sub') + 10, yy = cy + i * 16;
          el('rect', { 'class': 's3d-tchip s3d-tchip-' + c[0], x: tx, y: yy, width: w, height: 14, rx: 3 }, ng);
          var ct = el('text', { 'class': 's3d-tchip-t s3d-tchip-t-' + c[0], x: tx + 5, y: yy + 10.5 }, ng); ct.textContent = txt;
        });
        var ty2 = cy + (t.chips ? t.chips.length * 16 : 0);
        (t.tags || []).forEach(function (tg, i) { var w = tw(tg, 'sub') + 10; el('rect', { 'class': 's3d-ttag', x: tx, y: ty2 + i * 16, width: w, height: 14, rx: 7 }, ng); var tt = el('text', { 'class': 's3d-t-sub', x: tx + 5, y: ty2 + i * 16 + 10.5 }, ng); tt.textContent = tg; });
        T.nodes.push({ t: t, g: ng });
      });
    }
    function treeUpdate() {
      var T = R.tree; if (!T) return;
      var a = S.expAmt, z = view.ZL.accounts;
      T.g.style.display = a < 0.01 || S.pres.accounts < 0.01 ? 'none' : ''; if (a < 0.01) return;
      T.g.style.opacity = a;
      function wp(t) { return [t.x, t.y, z + t.tz * a]; }
      T.nodes.forEach(function (nd) { var p = P.apply(null, wp(nd.t)); nd.g.setAttribute('transform', 'translate(' + f1(p[0]) + ' ' + f1(p[1]) + ')'); HEAD[nd.t.ref] = [p[0], p[1], 1, p[3]]; });
      var lit = S.treeHover && TN[S.treeHover] ? chainOf(TN[S.treeHover]).map(function (x) { return x.id; }) : null;
      T.br.forEach(function (b) {
        var c = wp(b.t), pr = wp(TN[b.t.parent]), zm = (c[2] + pr[2]) / 2;
        var pts = [P(pr[0], pr[1], pr[2] - 14), P(pr[0], pr[1], zm), P(c[0], c[1], zm), P(c[0], c[1], c[2] + 14)];
        b.el.setAttribute('d', 'M' + pts.map(function (q2) { return f1(q2[0]) + ' ' + f1(q2[1]); }).join('L'));
        var onB = lit && lit.indexOf(b.t.id) >= 0; b.el.classList.toggle('s3d-on2', !!onB); b.el.style.opacity = lit && !onB ? 0.3 : 1;
      });
    }

    /* ================= navigation: pan, rotate (right/Alt-drag or the orbit ring), grips, globe spin ================= */
    var touches = {}, lastTap = {};
    function vb(ev) { var sr = svg.getBoundingClientRect(), k = VW / (sr.width || VW); return [(ev.clientX - sr.left) * k, (ev.clientY - sr.top) * k, k]; }
    function anchorOf(key) {
      if (key === 'globe') return comp(view, globeC(view));
      if (key === 'op') return comp(view, opC(view));
      var pid = key.slice(6); return [PW / 2, PD / 2, view.ZL[pid]];
    }
    function jac(A) {
      var p0 = P(A[0], A[1], A[2]), px = P(A[0] + 10, A[1], A[2]), py = P(A[0], A[1] + 10, A[2]), pz = P(A[0], A[1], A[2] + 10);
      return { a: (px[0] - p0[0]) / 10, b: (py[0] - p0[0]) / 10, c: (px[1] - p0[1]) / 10, d: (py[1] - p0[1]) / 10, zy: (pz[1] - p0[1]) / 10 };
    }
    function solve(J, dx, dy) { var det = J.a * J.d - J.b * J.c; if (Math.abs(det) < 1e-4) return [0, 0]; return [(J.d * dx - J.b * dy) / det, (-J.c * dx + J.a * dy) / det]; }
    function gripStart(key, ev) {
      var st = { mode: 'grip', key: key, x: ev.clientX, y: ev.clientY, moved: false, pid: ev.pointerId, J: jac(anchorOf(key)) };
      if (key.indexOf('plane:') === 0) { var p = key.slice(6); st.dz0 = LAY.dz[p] || 0; st.off0 = (LAY.off[p] || [0, 0]).slice(); }
      else st.w0 = LAY[key === 'globe' ? 'g' : 'o'].slice();
      ['dz', 'off', 'g', 'o'].forEach(function (k) { Object.keys(TW).forEach(function (t) { if (t.indexOf('L:' + k) === 0) delete TW[t]; }); });
      return st;
    }
    function reorderCheck(p, d) {
      var i = ORDER.indexOf(p), z = view.Z[p], nb = null;
      for (var j = i - 1; j >= 0; j--) if (S.pres[ORDER[j]] > 0.05) { if (z > view.Z[ORDER[j]]) nb = j; break; }
      if (nb == null) for (var k = i + 1; k < ORDER.length; k++) if (S.pres[ORDER[k]] > 0.05) { if (z < view.Z[ORDER[k]]) nb = k; break; }
      if (nb == null) return;
      var other = ORDER[nb]; ORDER[nb] = p; ORDER[i] = other; ORDER.forEach(function (q2, ii) { IDX[q2] = ii; });
      var v2 = computeView(VW, VH), adj = z - v2.Z[p]; LAY.dz[p] += adj; d.dz0 += adj;
      build();
    }
    function gripMove(d, dx, dy, shift) {
      var J = d.J;
      if (d.key.indexOf('plane:') === 0) {
        var p = d.key.slice(6), dzw = Math.abs(J.zy) > 0.03 ? dy / J.zy : 0, w = solve(J, dx, 0);
        LAY.dz[p] = d.dz0 + dzw; LAY.off[p] = [d.off0[0] + w[0], d.off0[1] + w[1]];
        view = computeView(VW, VH); reorderCheck(p, d);
      } else {
        var k = d.key === 'globe' ? 'g' : 'o';
        if (shift) { LAY[k] = [d.w0[0], d.w0[1], d.w0[2] + (Math.abs(J.zy) > 0.03 ? dy / J.zy : 0)]; }
        else { var w2 = solve(J, dx, dy); LAY[k] = [d.w0[0] + w2[0], d.w0[1] + w2[1], d.w0[2]]; }
      }
      kick();
    }
    function gripSnap(key) {
      var t = {};
      if (key.indexOf('plane:') === 0) {
        var p = key.slice(6), q2 = S.explode / 4, dz = LAY.dz[p], o = LAY.off[p];
        t['L:dz.' + p] = Math.abs(dz) < q2 * 0.5 ? 0 : Math.round(dz / q2) * q2;
        var far = Math.hypot(o[0], o[1]) >= 40; t['L:off.' + p + '.0'] = far ? Math.round(o[0] / 20) * 20 : 0; t['L:off.' + p + '.1'] = far ? Math.round(o[1] / 20) * 20 : 0;
      } else {
        var k = key === 'globe' ? 'g' : 'o', w = LAY[k];
        if (Math.hypot(w[0], w[1]) < 140 && Math.abs(w[2]) < 100) { t['L:' + k + '.0'] = 0; t['L:' + k + '.1'] = 0; t['L:' + k + '.2'] = 0; }
        else if (Math.abs(w[2]) < 60) t['L:' + k + '.2'] = 0;
      }
      animateTo(t, 260); setTimeout(laySave, 300);
    }
    function resetLayout() {
      ORDER.length = 0; ORDER0.forEach(function (p) { ORDER.push(p); }); ORDER.forEach(function (p, i) { IDX[p] = i; });
      build(); var d0 = layDefault(), t = { 'L:gspin': 0 };
      ORDER0.forEach(function (p) { t['L:dz.' + p] = 0; t['L:off.' + p + '.0'] = 0; t['L:off.' + p + '.1'] = 0; });
      [0, 1, 2].forEach(function (i) { t['L:g.' + i] = d0.g[i]; t['L:o.' + i] = d0.o[i]; });
      animateTo(t, 400);
      try { window.localStorage.removeItem(LSKEY); } catch (e) { /* ignore */ }
    }
    function miniWorld(ev) { var r = q('.s3d-mini').getBoundingClientRect(), mx = (ev.clientX - r.left) * 170 / r.width, my = (ev.clientY - r.top) * 110 / r.height; return [MINI.x0 + (mx - MINI.ox) / MINI.k, MINI.y0 + (my - MINI.oy) / MINI.k]; }
    on(stage, 'contextmenu', function (ev) { ev.preventDefault(); });
    on(stage, 'pointerdown', function (ev) {
      var t = ev.target;
      if (t.closest('button,.s3d-tip,[data-expand]')) return;
      var grip = S.expand ? null : t.closest('[data-grip]');
      if (grip) { ev.preventDefault(); inertia = null; drag = gripStart(grip.getAttribute('data-grip'), ev); grip.classList.add('s3d-gon'); drag.gripEl = grip; try { stage.setPointerCapture(ev.pointerId); } catch (e) { /* ignore */ } return; }
      if (t.closest('.s3d-mini')) { ev.preventDefault(); var w0 = miniWorld(ev); centerOnWorld(w0[0], w0[1], 0); drag = { mode: 'mini', pid: ev.pointerId, moved: true }; try { stage.setPointerCapture(ev.pointerId); } catch (e) { /* ignore */ } return; }
      if (ev.pointerType === 'touch') {
        touches[ev.pointerId] = [ev.clientX, ev.clientY];
        if (Object.keys(touches).length === 2) { var tp = Object.keys(touches).map(function (k) { return touches[k]; }); drag = { mode: 'pinch', d0: Math.hypot(tp[0][0] - tp[1][0], tp[0][1] - tp[1][1]), a0: Math.atan2(tp[1][1] - tp[0][1], tp[1][0] - tp[0][0]), yaw0: S.yaw, m0: [(tp[0][0] + tp[1][0]) / 2, (tp[0][1] + tp[1][1]) / 2], z0: S.zoom, px: S.panX, py: S.panY, moved: true, samples: [] }; return; }
      }
      var orbit = t.closest('.s3d-orbit'), alt = ev.button === 2 || ev.altKey, mid = ev.button === 1;
      if (ev.button > 2) return;
      var rot = orbit || (!mid && ((S.dragMode === 'rotate') !== alt));
      var nodeEl = t.closest('[data-id]'), edgeEl = !nodeEl && t.closest('[data-e]'), onGlobe = !orbit && !alt && !mid && t.closest('.s3d-globe,.s3d-reg');
      inertia = null; gInertia = null; delete TW.yaw; delete TW.tilt; delete TW.panX; delete TW.panY; delete TW['L:gspin'];
      if (mid || alt || orbit) ev.preventDefault();
      drag = { mode: onGlobe ? 'spin' : rot ? 'rotate' : 'pan', x: ev.clientX, y: ev.clientY, yaw: S.yaw, tilt: S.tilt, px: S.panX, py: S.panY, g0: LAY.gspin, moved: false, id: nodeEl && !orbit ? nodeEl.getAttribute('data-id') : null, eid: edgeEl ? edgeEl.getAttribute('data-e') : null, pid: ev.pointerId, samples: [], obj: !orbit && !nodeEl && t.closest('[data-plane],.s3d-op') };
    });
    on(stage, 'pointermove', function (ev) {
      if (!drag) {
        var pl = ev.target.closest ? ev.target.closest('[data-plane]') : null, pid = pl ? pl.getAttribute('data-plane') : '';
        var changed = false; ORDER.forEach(function (p) { var t = p === pid ? LIFT : 0; if (S.liftT[p] !== t) { S.liftT[p] = t; changed = true; } });
        if (changed) kick();
        return;
      }
      if (drag.mode === 'pinch') {
        if (!(ev.pointerId in touches)) return; touches[ev.pointerId] = [ev.clientX, ev.clientY];
        var tq = Object.keys(touches).map(function (k) { return touches[k]; }); if (tq.length < 2) return;
        var d1 = Math.hypot(tq[0][0] - tq[1][0], tq[0][1] - tq[1][1]), a1 = Math.atan2(tq[1][1] - tq[0][1], tq[1][0] - tq[0][0]), sr = svg.getBoundingClientRect(), scl = VW / sr.width;
        var z1 = Math.max(ZMIN, Math.min(ZMAX, drag.z0 * d1 / Math.max(10, drag.d0))), m1 = [(tq[0][0] + tq[1][0]) / 2, (tq[0][1] + tq[1][1]) / 2], mx = (m1[0] - sr.left) * scl, my = (m1[1] - sr.top) * scl;
        var s0 = S.fitS * drag.z0, s1 = S.fitS * z1, ox = view.scx + drag.px - s0 * S.fitX, oy = view.scy + drag.py - s0 * S.fitY, rx = ((drag.m0[0] - sr.left) * scl - ox) / s0, ry = ((drag.m0[1] - sr.top) * scl - oy) / s0;
        S.zoom = z1; S.panX = mx - view.scx + s1 * (S.fitX - rx); S.panY = my - view.scy + s1 * (S.fitY - ry); S.yaw = drag.yaw0 + (a1 - drag.a0) / D2R;
        delete TW.zoom; delete TW.panX; delete TW.panY; kick(); return;
      }
      if (ev.pointerId !== drag.pid) return;
      if (drag.mode === 'mini') { var w1 = miniWorld(ev); centerOnWorld(w1[0], w1[1], 0); return; }
      var dx = ev.clientX - drag.x, dy = ev.clientY - drag.y, k = VW / (svg.getBoundingClientRect().width || VW);
      if (!drag.moved) { if (Math.abs(dx) + Math.abs(dy) <= 4) return; drag.moved = true; if (drag.mode !== 'grip') try { stage.setPointerCapture(ev.pointerId); } catch (e) { /* ignore */ } stage.classList.add('s3d-drag'); showTip(''); ORDER.forEach(function (p) { S.liftT[p] = 0; }); }
      var now = performance.now();
      if (drag.mode === 'grip') { gripMove(drag, dx * k, dy * k, ev.shiftKey); return; }
      if (drag.mode === 'pan') { S.panX = drag.px + dx * k; S.panY = drag.py + dy * k; kick(); return; }
      if (drag.mode === 'spin') { LAY.gspin = drag.g0 + dx * k * 0.008; drag.samples.push([now, LAY.gspin]); while (drag.samples.length && now - drag.samples[0][0] > 90) drag.samples.shift(); kick(); return; }
      S.yaw = drag.yaw + dx * 0.4;
      S.tilt = Math.max(12, Math.min(90, drag.tilt - dy * 0.25));
      drag.samples.push([now, S.yaw]); while (drag.samples.length && now - drag.samples[0][0] > 90) drag.samples.shift();
      kick();
    });
    function velocity(sm) { if (sm.length < 2) return 0; var dtt = sm[sm.length - 1][0] - sm[0][0]; return dtt > 8 ? (sm[sm.length - 1][1] - sm[0][1]) / dtt : 0; }
    function endDrag(ev) {
      if (!drag || (ev && drag.pid != null && ev.pointerId !== drag.pid && drag.mode !== 'pinch')) return;
      if (ev && ev.pointerType === 'touch') { delete touches[ev.pointerId]; if (drag && drag.mode === 'pinch') { if (Object.keys(touches).length < 2) { drag = null; kick(); } return; } }
      var d = drag; drag = null; stage.classList.remove('s3d-drag');
      if (d.mode === 'grip') { if (d.gripEl) d.gripEl.classList.remove('s3d-gon'); if (d.moved) gripSnap(d.key); kick(); return; }
      if (d.mode === 'mini') return;
      if (!d.moved) {
        if (d.id) {
          var tn = performance.now();
          if (lastTap.id === d.id && tn - lastTap.t < 380) { lastTap = {}; flyTo(d.id); return; }
          lastTap = { id: d.id, t: tn };
          emitSelect(d.id === S.sel ? '' : d.id); return;
        }
        if (d.eid && R && R.bund[d.eid]) { openBundle(R.bund[d.eid]); return; }
        if (d.eid) { emitSelect(d.eid); return; }
        if (d.obj && d.obj.getAttribute && d.obj.getAttribute('data-plane') && !S.expand) { expandPlane(d.obj.getAttribute('data-plane')); return; }
        if (d.obj && ev) { var pv = vb(ev), w = unproject(pv[0], pv[1]); if (w) centerOnWorld(w[0], w[1], 450); }
        return;
      }
      if (!reduce && d.mode === 'spin') { var gv = velocity(d.samples); if (Math.abs(gv) > 0.0002) gInertia = { v: Math.max(-0.006, Math.min(0.006, gv)) }; else laySave(); }
      if (!reduce && d.mode === 'rotate') { var vv = velocity(d.samples); if (Math.abs(vv) > 0.02) inertia = { v: Math.max(-0.7, Math.min(0.7, vv)) }; }
      syncSliders(); kick();
    }
    on(stage, 'pointerup', endDrag);
    on(stage, 'pointercancel', function (ev) { if (ev.pointerType === 'touch') delete touches[ev.pointerId]; if (drag && drag.gripEl) drag.gripEl.classList.remove('s3d-gon'); drag = null; stage.classList.remove('s3d-drag'); });
    on(stage, 'wheel', function (ev) { ev.preventDefault(); var sr = svg.getBoundingClientRect(), scl = VW / sr.width, dy = ev.deltaMode === 1 ? ev.deltaY * 16 : ev.deltaY; zoomAt(Math.exp(-dy * (ev.ctrlKey ? 0.01 : 0.0018)), (ev.clientX - sr.left) * scl, (ev.clientY - sr.top) * scl, 140); }, { passive: false });
    on(stage, 'dblclick', function (ev) { if (ev.target.closest('[data-grip],.s3d-mini,.s3d-orbit,button,[data-id]')) return; var pl = ev.target.closest('[data-plane]'); if (pl) flyTo('plane:' + pl.getAttribute('data-plane')); });
    on(stage, 'pointerleave', function () { if (!drag) { ORDER.forEach(function (p) { S.liftT[p] = 0; }); kick(); showTip(''); } });
    on(stage, 'pointerover', function (ev) {
      if (drag && drag.moved) return;
      var tn = S.expand === 'accounts' && ev.target.closest ? ev.target.closest('[data-tree]') : null, th = tn ? tn.getAttribute('data-tree') : '';
      if (S.expand === 'accounts' && th !== S.treeHover && (!th || TN[th].kind === 'acct')) { S.treeHover = th; if (th ) CM.show({ title: TN[th].name + (TN[th].sub && TN[th].sub !== TN[th].name ? ' · ' + TN[th].sub : ''), html: effHTML(TN[th]) }); kick(); }
      var n = ev.target.closest ? ev.target.closest('.s3d-node[data-id],.s3d-lab[data-id]') : null; var eh = !n && ev.target.closest ? ev.target.closest('[data-e]') : null;
      showTip(n ? n.getAttribute('data-id') : '', eh ? eh.getAttribute('data-e') : '', ev);
    });
    on(stage, 'focusin', function (ev) { var n = ev.target.closest ? ev.target.closest('[data-id]') : null; if (n) showTip(n.getAttribute('data-id')); });
    on(stage, 'focusout', function () { showTip(''); });
    on(stage, 'keydown', function (ev) {
      var k = ev.key, nodeEl = ev.target.closest ? ev.target.closest('[data-id]') : null, grip = ev.target.closest ? ev.target.closest('[data-grip]') : null, arrow = k.indexOf('Arrow') === 0;
      var ax = k === 'ArrowLeft' ? -1 : k === 'ArrowRight' ? 1 : 0, ay = k === 'ArrowUp' ? -1 : k === 'ArrowDown' ? 1 : 0;
      if (grip && arrow) {
        var key = grip.getAttribute('data-grip');
        if (key.indexOf('plane:') === 0) { var p = key.slice(6); if (ay) { LAY.dz[p] = (LAY.dz[p] || 0) - ay * S.explode / 8; view = computeView(VW, VH); reorderCheck(p, { dz0: 0 }); } if (ax) LAY.off[p] = [(LAY.off[p] || [0, 0])[0] + ax * 20, (LAY.off[p] || [0, 0])[1]]; }
        else { var kk = key === 'globe' ? 'g' : 'o'; if (ev.shiftKey) LAY[kk][2] -= ay * 25; else { LAY[kk][0] += ax * 25; LAY[kk][1] += ay * 25; } }
        laySave(); kick(); ev.preventDefault(); return;
      }
      var orbit = ev.target.closest && ev.target.closest('.s3d-orbit');
      if (arrow && (ev.shiftKey || orbit)) {
        if (ax) animateTo({ yaw: (TW.yaw ? TW.yaw.to : S.yaw) + ax * 6 }, 160);
        if (ay) animateTo({ tilt: Math.max(12, Math.min(90, (TW.tilt ? TW.tilt.to : S.tilt) - ay * 4)) }, 160);
      } else if (arrow) animateTo({ panX: (TW.panX ? TW.panX.to : S.panX) - ax * 60, panY: (TW.panY ? TW.panY.to : S.panY) - ay * 60 }, 160);
      else if ((k === 'Enter' || k === ' ') && ev.target.closest && ev.target.closest('[data-expand]')) { expandPlane(ev.target.closest('[data-expand]').getAttribute('data-expand')); ev.preventDefault(); return; }
      else if ((k === 'Enter' || k === ' ') && nodeEl) { emitSelect(nodeEl.getAttribute('data-id')); ev.preventDefault(); return; }
      else if (k === 'Escape') { ev.preventDefault(); if (S.expand) { collapsePlane(); return; } if (S.sel || S.selE || S.selPath || S.openB) emitSelect(''); return; }
      else if (k === '+' || k === '=') zoomAt(1.4, view.scx, view.scy, 240);
      else if (k === '-' || k === '_') zoomAt(1 / 1.4, view.scx, view.scy, 240);
      else if (k === '0') fitNow(true);
      else return;
      ev.preventDefault();
    });

    /* ================= events from the shell ================= */
    function resolveSel(d) {
      if (!d) return {};
      if (d.kind === 'path') return { path: CM.get('path', d.id) };
      var id = d.kind === 'finding' ? CM.get('finding', d.id).node : d.id;
      return E[id] ? { edge: id } : { node: id };
    }
    bus.on('select', function (d) {
      var r = resolveSel(d);
      selectLocal(r.node || '', r);
    });
    bus.on('focus', function (d) {
      var r = resolveSel(d);
      if (r.path) flyToSet(r.path.steps); else flyTo(r.node || r.edge);
    });
    bus.on('layers', function (preset) {
      if (S.openB) { S.openB = ''; emitSelect(''); }
      if (S.expand) collapsePlane();
      if (preset) applyPreset(preset); else applyLayers(true);
    });

    /* ================= sizing ================= */
    function layoutMode() {
      var w = root.getBoundingClientRect().width || 1000, nar = w < 760;
      if (nar !== S.narrow) { S.narrow = nar; root.classList.toggle('s3d-narrow', nar); }
      var r = stage.getBoundingClientRect(); VW = Math.max(300, Math.round(r.width || 900)); VH = Math.max(320, Math.round(r.height || 700)); RECT = null;
    }
    function resize() { layoutMode(); var k = VW + 'x' + VH; if (k !== lastWH && R) { fitNow(false); } lastWH = k; kick(); clearTimeout(settleTimer); settleTimer = setTimeout(settle, 150); }
    var ro = null, lastWH = '';
    if (window.ResizeObserver) { ro = new ResizeObserver(function () { if (hostShown()) resize(); }); ro.observe(root); }
    else on(window, 'resize', resize);

    layLoad(); layoutMode();
    S.yaw = CAM.overview.yaw; S.tilt = CAM.overview.tilt; S.explode = CAM.overview.explode;
    S.pres = visPres(); build(); fitNow(false); build(); syncSliders(); lastWH = VW + 'x' + VH;
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(function () { mcache = {}; fontsInit(); place(); });

  };
})();
