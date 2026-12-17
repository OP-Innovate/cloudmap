// cloudmap map PoC: the 3D stack view (data-driven port of design/stack3d/stack3d.html).
// Every position is computed from CM.model: planes, a per-account floor-plan strip packed by OU,
// VPC groups with their subnets, globe regions placed by kind, on-prem from model.onprem.
// @cmap-icons: organization, ou, account, management-account, account-group, vpc-group, private-subnet, public-subnet, datacenter-group, internet, globe, generic-app, hosted-zone, vpn-gateway, vpn-connection, firewall-generic, client, users, tgw-attachment
(function () {
  'use strict';
  if (!window.CM || !CM.views || !CM.views.register) return;
  var inst = null;
  CM.views.register('stack3d', {
    title: '3D stack',
    mount: function (el, model, bus) { if (inst) inst.destroy(); inst = createStack(el, model || CM.model, bus || CM.bus); },
    unmount: function () { if (inst) inst.destroy(); inst = null; },
    resize: function () { if (inst) inst.resize(); }
  });

  function createStack(host, M, bus) {
    var D2R = Math.PI / 180, NS = 'http://www.w3.org/2000/svg';
    function esc(s) { return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); }
    function f1(n) { return Math.round(n * 10) / 10; }
    function el(tag, attrs, parent) { var e = document.createElementNS(NS, tag); if (attrs) for (var k in attrs) e.setAttribute(k, attrs[k]); if (parent) parent.appendChild(e); return e; }
    var listeners = [], offBus = [];
    function on(t, ev, fn, o) { t.addEventListener(ev, fn, o); listeners.push([t, ev, fn, o]); }

    /* ================= DOM ================= */
    var root = document.createElement('div');
    root.className = 's3d';
    root.innerHTML =
      '<div class="s3d-bar" role="toolbar" aria-label="3D stack controls">' +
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
      ['outside', 'identity', 'network', 'accounts', 'data'].map(function (p) { return '<linearGradient id="s3d-g-' + p + '" x1="0" y1="0" x2="0" y2="1"><stop offset="0" class="s3d-st-' + p + '-0"/><stop offset="1" class="s3d-st-' + p + '-1"/></linearGradient>'; }).join('') +
      '<radialGradient id="s3d-sphg" cx="0.35" cy="0.3" r="0.75"><stop offset="0" class="s3d-sg-0"/><stop offset="1" class="s3d-sg-1"/></radialGradient>' +
      '<radialGradient id="s3d-globeg" cx="0.38" cy="0.32" r="0.8"><stop offset="0" class="s3d-gg-0"/><stop offset="1" class="s3d-gg-1"/></radialGradient>' +
      '<clipPath id="s3d-miniclip"><rect x="2" y="2" width="166" height="106" rx="3"/></clipPath>' +
      '</defs><g class="s3d-scene"></g></svg>' +
      '<button type="button" class="s3d-btn s3d-back-btn" data-back hidden>← Back to the stack</button>' +
      '<div class="s3d-verdict-chip" hidden></div>' +
      '<div class="s3d-tip" role="tooltip" hidden></div>' +
      '<div class="s3d-hint" aria-hidden="true">drag: pan · right- or Alt-drag / ring: rotate · wheel: zoom · drag the globe to spin it</div>' +
      '<div class="s3d-orbit" title="drag to orbit (rotate and tilt)" role="slider" aria-label="Orbit control: drag, or focus and use the arrow keys" aria-valuenow="0" tabindex="0"><svg viewBox="-24 -24 48 48" aria-hidden="true"><circle r="17" class="s3d-orb-ring"/><path class="s3d-orb-ar" d="M-6 -19.5l6 -3 6 3M-6 19.5l6 3 6 -3M-19.5 -6l-3 6 3 6M19.5 -6l3 6 -3 6"/><circle r="4" class="s3d-orb-dot"/></svg></div>' +
      '<div class="s3d-mini" aria-label="Navigator: drag to move the view"><svg viewBox="0 0 170 110"><g class="s3d-mini-g"></g><polygon class="s3d-mini-vp" clip-path="url(#s3d-miniclip)"/></svg></div>' +
      '<div class="s3d-gnav" hidden><button type="button" class="s3d-gbtn" data-gstep="-1" aria-label="Spin the globe to the previous region">‹</button><button type="button" class="s3d-gbtn" data-gstep="1" aria-label="Spin the globe to the next region">›</button></div>' +
      '</div><div class="s3d-hidden" aria-live="polite"></div>';
    host.appendChild(root);
    function q(s) { return root.querySelector(s); }
    function qa(s) { return Array.prototype.slice.call(root.querySelectorAll(s)); }
    var svg = q('.s3d-svg'), scene = q('.s3d-scene'), stage = q('.s3d-stage'), tip = q('.s3d-tip'), verdict = q('.s3d-verdict-chip'), hiddenMsg = q('.s3d-hidden'), backBtn = q('.s3d-back-btn');
    var HAS_IC = {};
    function hasIcon(k) { if (HAS_IC[k] == null) HAS_IC[k] = !!document.getElementById('ic-' + k); return HAS_IC[k]; }
    function icon(k, fb) { return hasIcon(k) ? k : (fb && hasIcon(fb) ? fb : (hasIcon('generic-app') ? 'generic-app' : k)); }

    /* ================= model → internal scene data ================= */
    var HINTS = M.layout_hints || {};
    var ORG = M.org || { root: { id: 'root', policies: [] }, ous: [], accounts: [] };
    var ROOT_ID = (ORG.root && ORG.root.id) || 'root';
    var planesIn = (M.planes || []).slice();
    if (Array.isArray(HINTS.plane_order)) planesIn.sort(function (a, b) { var ia = HINTS.plane_order.indexOf(a.id), ib = HINTS.plane_order.indexOf(b.id); return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib); });
    else planesIn.sort(function (a, b) { return (a.order || 0) - (b.order || 0); });
    if (!planesIn.length) planesIn = [{ id: 'identity', name: 'Identity' }, { id: 'network', name: 'Network' }, { id: 'accounts', name: 'Accounts' }, { id: 'data', name: 'Data' }];
    var PL = {}, PLANE_IDS = {};
    planesIn.forEach(function (p, i) { PL[p.id] = { id: p.id, n: i + 1, name: String(p.name || p.id).toUpperCase() }; PLANE_IDS[p.id] = 1; });
    PL.outside = { id: 'outside', n: 0, name: 'OUTSIDE' };
    var ORDER0 = planesIn.map(function (p) { return p.id; }), ORDER = ORDER0.slice(), IDX = {};
    ORDER.forEach(function (p, i) { IDX[p] = i; });
    var THICK = {}; ORDER.forEach(function (p) { THICK[p] = p === 'accounts' ? 36 : 12; });
    var SLAB = 36;

    var ouById = {}, acctById = {};
    (ORG.ous || []).forEach(function (o) { ouById[o.id] = o; });
    (ORG.accounts || []).forEach(function (a) { acctById[a.id] = a; });
    var ouOrder = Array.isArray(HINTS.ou_order) ? HINTS.ou_order : [];
    function ouRank(o) { var i = ouOrder.indexOf(o.id); if (i < 0) i = ouOrder.indexOf(o.name); return i < 0 ? 999 : i; }
    function childOUs(pid) { return (ORG.ous || []).filter(function (o) { return o.parent === pid || (pid === ROOT_ID && !ouById[o.parent] && o.parent !== o.id); }).sort(function (a, b) { return ouRank(a) - ouRank(b); }); }
    function childAccts(pid) { return (ORG.accounts || []).filter(function (a) { return a.ou === pid || (pid === ROOT_ID && !ouById[a.ou]); }).sort(function (a, b) { return (b.is_management ? 1 : 0) - (a.is_management ? 1 : 0); }); }

    // nodes, regions, on-prem, accounts and OUs share one id space for the scene
    var N = {}, NODES = [], E = {}, EDGES = [];
    function addN(n) { if (N[n.id]) return N[n.id]; N[n.id] = n; NODES.push(n); return n; }
    var findByNode = {};
    (M.findings || []).forEach(function (f) { (findByNode[f.node] = findByNode[f.node] || []).push(f); });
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
    function isOrgType(n) { return n.type === 'account' || n.type === 'ou' || n.type === 'org-root' || n.type === 'root'; }
    (M.nodes || []).forEach(function (n) { if (isOrgType(n)) return; var k = n.account || '_none'; if (!STRIP[k]) addStrip(k, n.account ? n.account : 'no account', ['_other']); });
    var MAXDEPTH = FRAMES.reduce(function (m, f) { return Math.max(m, f.depth); }, 1);

    function isVpc(n) { return n.type === 'vpc' || n.icon === 'vpc-group'; }
    function isSubnet(n) { return /subnet/.test(n.type || '') || n.icon === 'private-subnet' || n.icon === 'public-subnet'; }
    function isPub(n) { var a = n.attrs || {}; return n.icon === 'public-subnet' || /public/.test(n.type || '') || a.public === true || a.public === 'true' || a.tier === 'public'; }
    function isAtt(n) { return /attach/.test(n.type || '') || n.icon === 'tgw-attachment'; }
    function hz(n) { var a = n.attrs || {}; return /^(exposed|latent)/.test(String(a.exposure || '')) || a.exposed === true || a.latent === true || a.bypassed === true || /bypass/.test(String(a.status || '')); }
    var ORGSRC = {};

    (M.nodes || []).forEach(function (src) {
      if (!PLANE_IDS[src.plane]) return;
      if (isOrgType(src)) { ORGSRC[src.id] = src; return; }
      var n = addN({ id: src.id, src: src, plane: src.plane, acct: src.account || '_none', name: src.name || src.id, short: src.short || src.name || src.id, type: src.type || '', ic: src.icon, layers: src.layers || [], cidr: src.cidr, x: 0, y: 0 });
      if (isVpc(src)) n.kind = 'vpc'; else if (isSubnet(src)) { n.kind = 'subnet'; n.pub = isPub(src); } else n.kind = isAtt(src) ? 'att' : 'tok';
      if (n.kind === 'vpc' || n.kind === 'subnet') n.flat = true;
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
    var GLOBE_ID = (M.globe && M.globe.id) || '_www', GLOBE_LAYERS = (M.globe && M.globe.layers) || ['outside', 'network'];
    var RECON = { OURS: 'OURS', NAMED: 'NAMED', VENDOR: 'VENDOR', CLOUD_RANGE: 'CLOUD', CLOUD: 'CLOUD', SPECIAL: 'SPECIAL', UNIDENTIFIED: 'UNID', UNID: 'UNID' };
    var RECON_NAME = { OURS: 'OURS', NAMED: 'NAMED', VENDOR: 'VENDOR', CLOUD: 'CLOUD RANGE', SPECIAL: 'SPECIAL', UNID: 'UNIDENTIFIED' };
    var REG_FB = { identity: 'generic-app', network: 'globe', data: 'account', recon: 'hosted-zone' };
    var gN = addN({ id: GLOBE_ID, kind: 'globe', plane: 'outside', globe: true, name: (M.globe && M.globe.label) || 'Internet (WWW)', short: 'Internet', ic: (M.globe && M.globe.icon) || 'internet', layers: GLOBE_LAYERS, x: 0, y: 0 });
    var REGIONS = ((M.globe && M.globe.regions) || []).map(function (r) {
      return addN({ id: r.id, kind: 'region', plane: 'outside', marker: true, region: true, src: r, name: r.label || r.party || r.id, short: r.label || r.party || r.id, ic: r.icon || REG_FB[r.kind] || 'globe', layers: r.layers || ['outside'], layer: r.kind || 'network', recon: RECON[r.recon_class] || null, foot: +r.footprint || 0, noconn: r.connector === 'later' && false, x: 0, y: 0 });
    });
    var OPN = null;
    if (M.onprem && M.onprem.id) OPN = addN({ id: M.onprem.id, kind: 'onprem', plane: 'outside', onprem: true, src: M.onprem, name: M.onprem.name || M.onprem.id, short: M.onprem.name || M.onprem.id, ic: M.onprem.icon || 'datacenter-group', layers: M.onprem.layers || ['outside', 'network'], recon: RECON[M.onprem.recon_class] || 'NAMED', x: 0, y: 0 });

    // edges: palette key per kind
    var KMAP = { tgw_attachment: 'att', internet: 'inet', vpn: 'vpn', endpoint: 'ep', nat_egress: 'nat', trust: 'trust', sso_assignment: 'sso', data_access: 'data', grant: 'policy', latent: 'latent', route_assoc: 'assoc', hierarchy: 'ctx', pin: 'pin', dns: 'dns' };
    var END = { att: 'circle', inet: 'arrow', nat: 'arrow', ep: 'diamond', vpn: 'bar', latent: 'bar', trust: 'arrow', sso: 'ocircle', data: 'square', policy: 'odiamond', assoc: null, dns: null, ctx: null, pin: null };
    var WIDTH = { att: 2.4, inet: 3, nat: 2.6, ep: 3.2, vpn: 2.8, latent: 2, trust: 2, sso: 2.2, data: 2.8, policy: 2.6, assoc: 1.2, dns: 1.3, ctx: 1.3, pin: 1.4 };
    var CONN_NAME = { att: 'TGW attachment', inet: 'internet path', nat: 'NAT egress', ep: 'endpoint path', vpn: 'VPN', latent: 'latent rule', trust: 'identity trust', sso: 'SSO assignment', data: 'data access', policy: 'resource-policy grant', assoc: 'route-table association', dns: 'DNS record target', ctx: 'hierarchy', pin: 'same thing on another plane' };
    function resolveEnd(id, kind) {
      if (N[id]) return id;
      if (/^(internet|www|_www|globe)$/i.test(id)) return GLOBE_ID;
      return null;
    }
    (M.edges || []).forEach(function (src) {
      var a = resolveEnd(src.from, src.kind), b = resolveEnd(src.to, src.kind);
      if (!a || !b || a === b) return;
      var k = KMAP[src.kind] || 'ctx';
      var g = src.gate ? (src.gate.state === 'pass' ? 'ok' : src.gate.state === 'fail' ? 'bad' : 'unk') : null;
      var e = { id: src.id, src: src, a: a, b: b, k: k, label: src.label || '', gate: g, gt: src.gate ? src.gate.text : '', layers: src.layers || [], arrow: src.directed !== false, tunnel: src.tunnel || 0, dead: !!src.unused };
      E[e.id] = e; EDGES.push(e);
    });
    // on-prem VPN tunnels from model.onprem.vpn when no edge carries them already
    if (OPN) (M.onprem.vpn || []).forEach(function (v) {
      if (!N[v.to_node]) return;
      var have = EDGES.some(function (e) { return e.k === 'vpn' && ((e.a === OPN.id && e.b === v.to_node) || (e.b === OPN.id && e.a === v.to_node)); });
      if (have) { EDGES.forEach(function (e) { if (e.k === 'vpn' && (e.a === OPN.id || e.b === OPN.id)) { e.tunnels = v.tunnels || 1; if (!e.tunnel) e.tunnel = 1; } }); return; }
      var e = { id: v.id || ('vpn-' + v.to_node), a: OPN.id, b: v.to_node, k: 'vpn', label: 'Site-to-Site VPN' + (v.tunnels ? ' · ' + v.tunnels + ' tunnels' : ''), layers: ['outside', 'network'], arrow: true, tunnels: v.tunnels || 1, tunnel: 1, synth: true };
      if (!E[e.id]) { E[e.id] = e; EDGES.push(e); }
    });
    var edgesOf = {};
    EDGES.forEach(function (e) { (edgesOf[e.a] = edgesOf[e.a] || []).push(e); (edgesOf[e.b] = edgesOf[e.b] || []).push(e); });
    var PATHS = (M.paths || []).map(function (p) { return { id: p.id, title: p.title || p.id, edges: (p.edges || []).filter(function (id) { return E[id]; }), steps: p.steps || [] }; });

    /* ================= floor plan: strips packed by OU, VPC groups with subnets ================= */
    // CELL is the width step. CELLY is the depth step: standing tokens are seen at the default tilt (26 deg), which compresses
    // plane depth to ~0.44, so a 26-unit head needs ~66 units of depth to clear the token behind it (no overlapping heads).
    var CELL = 50, CELLY = 70, PADX = 12, MAXV = 250;
    var mctx = document.createElement('canvas').getContext('2d'), FONTS = {}, mcache = {};
    function fontsInit() {
      var cs = getComputedStyle(root);
      var body = (cs.getPropertyValue('--font-body') || '').trim() || 'sans-serif', disp = (cs.getPropertyValue('--font-display') || '').trim() || 'sans-serif', mono = (cs.getPropertyValue('--font-mono') || '').trim() || 'monospace';
      FONTS = { name: '600 12px ' + body, ptitle: '800 11px ' + disp, sub: '11px ' + body, corner: '600 11px ' + body, mono: '11px ' + mono };
    }
    function tw(t, f) { var k = f + '|' + t; if (mcache[k] == null) { mctx.font = FONTS[f] || FONTS.sub; mcache[k] = mctx.measureText(t).width; } return mcache[k]; }
    fontsInit();
    var PW = 900, PD = 320, TILE_Y0 = 40;
    function grid(list, cols) { cols = Math.max(1, cols); return { cols: cols, rows: Math.max(1, Math.ceil(list.length / cols)) }; }
    function computeLayout() {
      var byStripPlane = {};
      NODES.forEach(function (n) { if (!PLANE_IDS[n.plane] || n.kind === 'acct' || n.kind === 'ou') return; var k = n.acct + '|' + n.plane; (byStripPlane[k] = byStripPlane[k] || []).push(n); });
      // VPC boxes (sizes do not depend on the plane depth)
      var vpcBox = {};
      NODES.forEach(function (v) {
        if (v.kind !== 'vpc') return;
        var mem = NODES.filter(function (m) { return m.src && m.src.vpc === v.id && m !== v; });
        var subs = mem.filter(function (m) { return m.kind === 'subnet'; });
        var atts = mem.filter(function (m) { return m.kind === 'att'; });
        var loose = mem.filter(function (m) { return m.kind !== 'subnet' && m.kind !== 'att' && !(m.src.subnet && N[m.src.subnet]); });
        var sb = subs.map(function (s) {
          var inS = NODES.filter(function (m) { return m.src && m.src.subnet === s.id && m.kind !== 'att'; });
          var gg = grid(inS, inS.length <= 1 ? 1 : inS.length <= 4 ? 2 : 3);
          return { n: s, list: inS, g: gg, w: Math.max(66, gg.cols * CELL + 14), h: (inS.length ? gg.rows * CELLY : 20) + 24 };
        });
        // stack subnets in columns no taller than MAXV
        var cols = [[]], ch = [0];
        sb.forEach(function (s) { var c = cols.length - 1; if (ch[c] && ch[c] + s.h > MAXV) { cols.push([]); ch.push(0); c++; } cols[c].push(s); ch[c] += s.h + 8; });
        var lg = grid(loose, Math.min(3, Math.max(1, loose.length)));
        var looseH = loose.length ? lg.rows * CELLY : 0, looseW = loose.length ? lg.cols * CELL : 0;
        var colW = cols.map(function (c) { return c.reduce(function (m, s) { return Math.max(m, s.w); }, 0); });
        var subsW = colW.reduce(function (a, b) { return a + b; }, 0) + Math.max(0, cols.length - 1) * 8;
        var w = Math.max(96, subsW, looseW, (atts.length) * 34) + 16, h = 30 + looseH + Math.max.apply(null, ch.concat([0])) + 8;
        vpcBox[v.id] = { v: v, w: w, h: h, cols: cols, colW: colW, loose: loose, lg: lg, looseH: looseH, atts: atts };
      });
      var maxBox = 0; Object.keys(vpcBox).forEach(function (k) { maxBox = Math.max(maxBox, vpcBox[k].h); });
      TILE_Y0 = 12 + MAXDEPTH * 12 + 10;
      var TOP = TILE_Y0 + 8, BOT = 24;
      PD = Math.max(320, Math.ceil(maxBox + TOP + BOT));
      var HLIM = PD - TOP - BOT;
      // pack one strip-plane: VPC boxes then free tokens into columns of height HLIM
      function pack(list) {
        var blocks = [];
        list.forEach(function (n) { if (n.kind === 'vpc') blocks.push({ w: vpcBox[n.id].w, h: vpcBox[n.id].h, vpc: n }); });
        var free = list.filter(function (n) { return n.kind !== 'vpc' && !(n.src && n.src.vpc && vpcBox[n.src.vpc]) && !(n.src && n.src.subnet && N[n.src.subnet]); });
        free.forEach(function (n) { blocks.push({ w: CELL, h: CELLY, tok: n }); });
        var x = 0, y = 0, colW = 0, out = [];
        blocks.forEach(function (b) {
          if (y && y + b.h > HLIM) { x += colW + 10; y = 0; colW = 0; }
          out.push({ b: b, x: x, y: y }); y += b.h + (b.vpc ? 10 + (CELLY - CELL) : 0); colW = Math.max(colW, b.w);
        });
        return { w: blocks.length ? x + colW : 0, items: out };
      }
      var packs = {};
      STRIPS.forEach(function (s) {
        var w = Math.max(96, tw(s.name, 'corner') + 44);
        ORDER.forEach(function (p) { var pk = packs[s.id + '|' + p] = pack(byStripPlane[s.id + '|' + p] || []); w = Math.max(w, pk.w + 2 * PADX); });
        if (HAS_ACCTS) { var ac = (byStripPlane[s.id + '|accounts'] || []).length; if (ac) w = Math.max(w, Math.ceil(ac / Math.max(1, Math.floor((PD - TILE_Y0 - 30) / CELLY))) * CELL + 2 * PADX); }
        s.w = Math.ceil(w);
      });
      // strip x positions: wider gaps where the OU changes
      var x = 22;
      STRIPS.forEach(function (s, i) {
        if (i) { var prev = STRIPS[i - 1], same = prev.path.join('/') === s.path.join('/'); x += same ? 10 : 10 + 8 * Math.max(1, MAXDEPTH - commonDepth(prev.path, s.path)); }
        s.x0 = x; s.x1 = x + s.w; x = s.x1;
      });
      PW = Math.max(600, x + 22);
      function commonDepth(a, b) { var i = 0; while (i < a.length && i < b.length && a[i] === b[i]) i++; return i - 1; }
      // place content
      STRIPS.forEach(function (s) {
        s.tile = [s.x0 + 4, TILE_Y0, s.x1 - 4, PD - 8];
        ORDER.forEach(function (p) {
          var pk = packs[s.id + '|' + p]; if (!pk) return;
          var ox = s.x0 + PADX + Math.max(0, (s.w - 2 * PADX - pk.w) / 2), oy = TOP;
          if (p === 'accounts') oy = TILE_Y0 + 22;
          pk.items.forEach(function (it) {
            var bx = ox + it.x, by = oy + it.y;
            if (it.b.tok) { it.b.tok.x = bx + CELL / 2; it.b.tok.y = by + CELLY / 2; return; }
            var B = vpcBox[it.b.vpc.id], v = B.v;
            v.rect = [bx, by, bx + B.w, by + B.h]; v.x = bx + 12; v.y = by + 12;
            B.loose.forEach(function (m, i) { m.x = bx + 8 + CELL / 2 + (i % B.lg.cols) * CELL; m.y = by + 28 + CELL / 2 - 4 + Math.floor(i / B.lg.cols) * CELLY; });
            var cx = bx + 8;
            B.cols.forEach(function (col, ci) {
              var cy = by + 30 + B.looseH;
              col.forEach(function (sb) {
                var r = [cx, cy, cx + sb.w, cy + sb.h]; sb.n.rect = r; sb.n.x = r[0] + 9; sb.n.y = r[1] + 9;
                sb.list.forEach(function (m, i) { m.x = r[0] + 7 + CELL / 2 + (i % sb.g.cols) * CELL; m.y = r[1] + 22 + CELL / 2 - 6 + Math.floor(i / sb.g.cols) * CELLY; });
                cy += sb.h + 8;
              });
              cx += B.colW[ci] + 8;
            });
            B.atts.forEach(function (m, i) { m.x = bx + B.w * (i + 1) / (B.atts.length + 1); m.y = by + B.h; m.onBorder = true; });
          });
        });
        var an = N[s.id];
        if (an && an.kind === 'acct') { an.rect = s.tile; an.x = s.tile[0] + 11; an.y = s.tile[3] - 11; }
      });
      FRAMES.forEach(function (f) {
        var n = N[f.id]; if (!n) return;
        var a = STRIPS[f.first], b = STRIPS[f.last], pad = 4 + (MAXDEPTH - f.depth) * 4;
        n.rect = [a.x0 - pad, 8 + (f.depth - 1) * 12, b.x1 + pad, PD - 3 - (f.depth - 1) * 2];
        n.x = n.rect[0] + 12; n.y = n.rect[1] + 4;
      });
    }
    computeLayout();

    // regions on the WWW globe: sectors by kind, larger footprints nearer the view axis
    var SECTOR = { identity: [118, 110], network: [12, 100], data: [236, 40], recon: [292, 70] };
    (function placeRegions() {
      var a0 = [-0.47, 0.84, 0.18], L0 = Math.hypot(a0[0], a0[1], a0[2]), ax = a0.map(function (c) { return c / L0; }), uu = [ax[1], -ax[0], 0], Lu = Math.hypot(uu[0], uu[1]), u = [uu[0] / Lu, uu[1] / Lu, 0];
      var w = [ax[1] * u[2] - ax[2] * u[1], ax[2] * u[0] - ax[0] * u[2], ax[0] * u[1] - ax[1] * u[0]]; if (w[2] < 0) w = w.map(function (c) { return -c; });
      var byKind = {};
      REGIONS.forEach(function (n) { var k = SECTOR[n.layer] ? n.layer : 'network'; (byKind[k] = byKind[k] || []).push(n); });
      Object.keys(byKind).forEach(function (k) {
        var list = byKind[k].sort(function (a, b) { return b.foot - a.foot || (a.id < b.id ? -1 : 1); }), sc = SECTOR[k], m = list.length;
        var GP = HINTS.globe_pos || {};
        list.forEach(function (n, i) {
          var t = m > 1 ? i / (m - 1) : 0.5, pa = (22 + Math.min(44, 7 * i) + (i % 2) * 8) * D2R, pb = (sc[0] + sc[1] * (t - 0.5) * (m > 1 ? 1 : 0)) * D2R;
          var hp = GP[n.id]; if (Array.isArray(hp) && hp.length === 2 && isFinite(hp[0]) && isFinite(hp[1])) { pa = hp[0] * D2R; pb = hp[1] * D2R; }
          n.dir = [0, 1, 2].map(function (c) { return ax[c] * Math.cos(pa) + (u[c] * Math.cos(pb) + w[c] * Math.sin(pb)) * Math.sin(pa); });
          n.rr = n.foot ? 0.105 * Math.sqrt(n.foot) : 0.06;
        });
      });
    })();

    /* ================= state ================= */
    var STEM = 34, LIFT = 16, RAD = 22, DCAM = 3400;
    function zeroes(v) { var o = {}; ORDER.concat(['outside']).forEach(function (p) { o[p] = v; }); return o; }
    var S = {
      yaw: -7, tilt: 26, explode: 300, focusAmt: 0, expAmt: 0, expand: '', expTree: '', treeHover: '', zoom: 1, panX: 0, panY: 0, fitS: 0, fitX: 0, fitY: 0,
      pres: zeroes(1), lift: zeroes(0), liftT: zeroes(0), vis: zeroes(1), focus: '', findings: true, resolver: false, preset: 'overview', emph: '',
      sel: '', selE: '', selPath: null, hover: '', hoverE: '', narrow: false, dragMode: 'pan'
    };
    var ON = new Set();
    var CAM = {
      overview: { yaw: -7, tilt: 26, explode: 300 }, all: { yaw: -7, tilt: 26, explode: 300 },
      network: { yaw: -5, tilt: 60, explode: 420, emph: 'network' }, identity: { yaw: -6, tilt: 40, explode: 360, emph: 'identity' },
      accounts: { yaw: -7, tilt: 38, explode: 300, emph: 'accounts' }, outside: { yaw: -7, tilt: 30, explode: 300, emph: 'outside' },
      data: { yaw: -6, tilt: 40, explode: 360, emph: 'data' }, resolver: { yaw: -7, tilt: 26, explode: 300 }
    };
    var DECISION = null, LENS_N = {}, LENS_E = {};
    var LENS_GL = { sat: '✓ satisfies', not: '✗ does not satisfy', nb: '↷ not bound', unk: '? unknown', rail: 'on the decision path' };
    function setDecision(id) {
      DECISION = id ? ((M.decisions || []).filter(function (d) { return d.id === id; })[0] || null) : null;
      LENS_N = {}; LENS_E = {};
      if (!DECISION || !DECISION.sets) return;
      [['involved', 'rail'], ['not_bound', 'nb'], ['unknown', 'unk'], ['does_not', 'not'], ['satisfies', 'sat']].forEach(function (p) {
        (DECISION.sets[p[0]] || []).forEach(function (id) { if (E[id]) LENS_E[id] = p[1]; else LENS_N[id] = p[1]; });
      });
      var es = DECISION.edge_sets || {};
      [['involved', 'rail'], ['not_bound', 'nb'], ['unknown', 'unk'], ['does_not', 'not'], ['satisfies', 'sat']].forEach(function (p) { (es[p[0]] || []).forEach(function (id) { LENS_E[id] = p[1]; }); });
      if (DECISION.edge_sets) return;
      // without edge_sets: an edge whose both ends satisfy carries the satisfying path
      EDGES.forEach(function (e) { if (!LENS_E[e.id] && LENS_N[e.a] === 'sat' && LENS_N[e.b] === 'sat') LENS_E[e.id] = 'sat'; });
    }
    setDecision(CM.state && CM.state.decision && CM.state.decision.id);

    function readLayers() {
      var l = CM.layers && CM.layers.on;
      ON = new Set(l ? Array.from(l) : ['accounts', 'network', 'identity', 'outside', 'data', 'findings', 'recon']);
      S.vis = zeroes(0); ORDER.forEach(function (p) { S.vis[p] = ON.has(p) ? 1 : 0; }); S.vis.outside = ON.has('outside') ? 1 : 0;
      S.findings = ON.has('findings'); S.resolver = ON.has('resolver') && !!DECISION;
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
    var GSIDE = HINTS.globe_side === 'left' ? -1 : 1;
    var GR = Math.round(250 * Math.max(0.9, Math.min(1.4, Math.sqrt(PW / 900))));
    function gpos(far) { var R0 = far ? GR : Math.round(GR * 0.68), dx = far ? 80 + R0 : 60 + R0; return { cx: GSIDE > 0 ? PW + dx : -dx, cy: far ? -300 : -200, R: R0 }; }
    function opos(far) { var h = far ? 175 : 125, dx = far ? 145 + h : 85 + h; return { cx: GSIDE > 0 ? -dx : PW + dx, cy: far ? -300 : -200, h: h }; }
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
    var ZMIN = 0.5, ZMAX = 8;
    var LSKEY = 'cmap-s3d-layout-v1:' + ORDER0.join(',');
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
      if (n.onprem) { var oc = opC(v); return comp(v, [oc[0] + GSIDE * OP.h, oc[1] + OP.h * 0.4, (v.Z.network != null && S.pres.network > 0.01 ? v.Z.network : v.zMid) + LAY.o[2]]); }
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

    /* ================= emphasis, selection, lens ================= */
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
    function nodeAlpha(n) {
      var a = 1;
      if (S.resolver && !LENS_N[n.id] && !n.globe) a = (n.kind === 'acct' || n.kind === 'ou') ? 0.45 : 0.3;
      if (S.emph && S.emph !== 'outside' && isOut(n) && !n.globe && !emphLinked(n)) a = Math.min(a, 0.3);
      if (S.emph === 'outside' && !isOut(n) && !emphLinked(n)) a = Math.min(a, 0.35);
      if (related && !related[n.id]) a = Math.min(a, 0.22);
      return a;
    }
    function edgeAlpha(e) {
      var a = e.dead ? 0.6 : 1;
      if (S.resolver && !LENS_E[e.id]) a = 0.13;
      if (S.emph && S.emph !== 'outside' && N[e.a].plane !== S.emph && N[e.b].plane !== S.emph) a = Math.min(a, 0.25);
      if (relE) { if (!relE[e.id]) a = Math.min(a, 0.1); }
      else if (related && !(related[e.a] && related[e.b])) a = Math.min(a, 0.1);
      if (e.k === 'assoc' && !(S.emph === 'network' || (related && related[e.a]))) a = Math.min(a, 0.45);
      return a;
    }
    function edgeInfo(e) { var k = e.k; return { k: k, w: WIDTH[k] || 2, end: END[k], hollow: k === 'trust', nocase: k === 'pin', sat: S.resolver && LENS_E[e.id] === 'sat' }; }
    function connEls(st, parent, alpha, eid) {
      var g = el('g', { 'class': 's3d-hlx s3d-conn', 'data-e': eid, style: 'opacity:' + alpha }, parent), o = { st: st, g: g };
      if (st.sat) o.glow = el('path', { 'class': 's3d-glow' }, g);
      if (!st.nocase) o.casing = el('path', { 'class': 's3d-case' }, g);
      o.main = el('path', { 'class': 's3d-cn s3d-k-' + st.k }, g);
      if (st.hollow) o.inner = el('path', { 'class': 's3d-cn s3d-k-in' }, g);
      if (st.sat) o.flow = el('path', { 'class': 's3d-flow' }, g);
      o.hit = el('path', { 'class': 's3d-ehit', 'data-e': eid }, g);
      return o;
    }
    function setConn(o, d, f) {
      var w = o.st.w * f;
      o.main.setAttribute('d', d); o.main.style.strokeWidth = f1(o.st.hollow ? w + 2.4 : w);
      if (o.casing) { o.casing.setAttribute('d', d); o.casing.style.strokeWidth = f1((o.st.hollow ? w + 2.4 : w) + 3.2); }
      if (o.inner) { o.inner.setAttribute('d', d); o.inner.style.strokeWidth = f1(Math.max(1, w - 0.6)); }
      if (o.glow) { o.glow.setAttribute('d', d); o.glow.style.strokeWidth = f1(10 * f); }
      if (o.flow) { o.flow.setAttribute('d', d); o.flow.style.strokeWidth = f1(1.4 * f); }
      o.hit.setAttribute('d', d);
    }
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
    function glyphPath(kind) {
      if (kind === 'ok' || kind === 'sat') return 'M-3 0.2l2 2.2 4-4.6';
      if (kind === 'bad' || kind === 'not') return 'M-2.4-2.4l4.8 4.8M2.4-2.4l-4.8 4.8';
      if (kind === 'nb') return 'M-3.2 1.8a3.2 3.2 0 0 1 6.4 0M1.6-0.6l1.6 2.4 1.4-2.6';
      return 'M-2-1.6a2 2 0 1 1 2.6 1.9c-.6.3-.6.7-.6 1.3M0 3.2v.2';
    }
    function sevBadge(sev, parent, x, y) {
      if (sev === 'crit') return el('path', { 'class': 's3d-b-crit s3d-bdg', d: 'M' + x + ' ' + (y - 5) + 'l5 5-5 5-5-5z' }, parent);
      if (sev === 'med' || sev === 'low') return el('rect', { 'class': 's3d-b-' + sev + ' s3d-bdg', x: x - 4, y: y - 4, width: 8, height: 8 }, parent);
      return el('path', { 'class': 's3d-b-high s3d-bdg', d: 'M' + x + ' ' + (y - 5) + 'l5.4 9.4h-10.8z' }, parent);
    }
    function reconBadge(rc, parent, x, y) {
      if (!ON.has('recon') && rc !== 'UNID') return null;
      var c = 's3d-rb s3d-c-' + rc;
      if (rc === 'OURS') return el('circle', { 'class': c, cx: x, cy: y, r: 4.2 }, parent);
      if (rc === 'NAMED') return el('rect', { 'class': c, x: x - 4, y: y - 4, width: 8, height: 8 }, parent);
      if (rc === 'VENDOR') return el('path', { 'class': c, d: 'M' + x + ' ' + (y - 5) + 'l5 5-5 5-5-5z' }, parent);
      if (rc === 'CLOUD') return el('path', { 'class': c, d: 'M' + (x - 4.6) + ' ' + y + 'l2.3-4h4.6l2.3 4-2.3 4h-4.6z' }, parent);
      if (rc === 'SPECIAL') return el('circle', { 'class': c, cx: x, cy: y, r: 4, style: 'stroke-dasharray:2 1.4' }, parent);
      return el('path', { 'class': c, d: 'M' + x + ' ' + (y - 5.5) + 'l1.6 3.6 3.9.3-3 2.5.9 3.8-3.4-2-3.4 2 .9-3.8-3-2.5 3.9-.3z' }, parent);
    }
    function findsList(n) { return findByNode[n.id] || []; }
    function worstSev(n) { var f = findsList(n); if (!f.length) return null; var order = ['crit', 'high', 'med', 'low']; var best = 9; f.forEach(function (x) { var i = order.indexOf(SEVK[x.severity] || 'low'); if (i < best) best = i; }); return order[best]; }
    function acctName(id) { var a = acctById[id]; return a ? (a.name || a.id) : (id === '_none' ? '' : id); }
    function typeName(n) { return n.globe ? 'internet globe' : n.region ? 'region on the internet globe' : n.onprem ? 'on-prem world' : n.kind === 'acct' ? 'AWS account' : n.kind === 'ou' ? (n.isRoot ? 'organization root' : 'organizational unit') : String(n.type || n.kind).replace(/_/g, ' '); }
    function ariaOf(n) {
      var f = findsList(n), lens = S.resolver ? LENS_N[n.id] : null;
      return n.name + ', ' + typeName(n) + (isOut(n) ? '' : ', ' + PL[n.plane].name.toLowerCase() + ' plane') + (n.acct && n.kind !== 'acct' && acctName(n.acct) ? ', ' + acctName(n.acct) : '') + (n.recon ? ', recon ' + RECON_NAME[n.recon] : '') + (f.length ? ', findings ' + f.map(function (x) { return x.id; }).join(' ') : '') + (lens ? ', lens: ' + LENS_GL[lens] : '');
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
    function build() {
      GLOBE = S.emph === 'network' ? GLOBE_NEAR : GLOBE_FAR; OP = S.emph === 'network' ? OP_NEAR : OP_FAR;
      computeRelated();
      gN._on = orbitOK(gN);
      NODES.forEach(function (n) { if (isOut(n) && !n.globe) n._on = orbitOK(n); });
      scene.textContent = '';
      var lodNow = lodLevel();
      R = { lod: lodNow, planes: {}, gaps: {}, sgaps: {}, toks: {}, cross: [], scab: [], sph: [], labs: [], titles: {}, corners: [], byNode: {}, byEdge: {} };
      R.backG = el('g', { 'class': 's3d-back' }, scene);
      R.globeG = el('g', null, R.backG); R.outLines = el('g', null, R.backG);
      for (var i = ORDER.length - 1; i >= 0; i--) {
        var pid = ORDER[i];
        var pg = el('g', { 'data-plane': pid }, scene), Pp = R.planes[pid] = { g: pg, ghosts: [], foots: [], vpcs: [], subs: [], edges: [], strata: [] };
        Pp.faces = el('g', null, pg);
        Pp.hull = el('polygon', { 'class': 's3d-side s3d-side-' + (THEMES[pid] || 'network') }, Pp.faces);
        if (pid === 'accounts' && ON.has('accounts')) {
          FRAMES.forEach(function (f) {
            if (f.isRoot || f.depth !== 1) return; var ou = ouById[f.id], bad = ou && ou.missing && ou.missing.length, lit = S.resolver && LENS_N[f.id];
            Pp.strata.push({ f: f, el: el('polygon', { 'class': (bad ? 's3d-facebad' : 's3d-face1') + ' s3d-node', 'data-id': f.id, style: lit ? 'stroke:var(--accent);stroke-width:2;stroke-dasharray:none' : '' }, Pp.faces), x: bad ? el('path', { 'class': 's3d-facex', d: glyphPath('bad') }, Pp.faces) : null });
          });
          var rootBad = !((ORG.root && ORG.root.policies) || []).some(function (p) { return p.kind === 'rcp' && p.effect === 'deny'; });
          Pp.rootBand = el('polygon', { 'class': (rootBad ? 's3d-facebad' : 's3d-face2') + ' s3d-node', 'data-id': ROOT_ID }, Pp.faces);
        }
        Pp.top = el('polygon', { 'class': 's3d-top', fill: 'url(#s3d-g-' + (THEMES[pid] || 'network') + ')' }, Pp.faces);
        Pp.shadow = el('polygon', { 'class': 's3d-shadow' }, Pp.faces);
        Pp.content = el('g', null, pg);
        if (pid !== 'accounts' && ON.has('accounts')) STRIPS.forEach(function (s) { if (acctById[s.id]) Pp.ghosts.push({ pts: rrect(s.tile, 8, 2), el: el('polygon', { 'class': 's3d-ghost' }, Pp.content) }); });
        var pNodes = NODES.filter(function (n) { return n.plane === pid && nodeExists(n); });
        pNodes.forEach(function (n) { if (n.kind === 'ou') { var f = { n: n, pts: rrect(n.rect, 10, 2), el: el('polygon', { 'class': 's3d-ou', style: 'opacity:' + nodeAlpha(n) + (S.resolver && LENS_N[n.id] ? ';stroke:var(--accent);stroke-width:2;stroke-dasharray:none' : '') }, Pp.content) }; Pp.foots.push(f); regN(n.id, f.el); } });
        pNodes.forEach(function (n) { if (n.kind === 'acct') { var f = { n: n, pts: rrect(n.rect, 9, 2), el: el('polygon', { 'class': 's3d-acct3', style: 'opacity:' + nodeAlpha(n) + (S.resolver && LENS_N[n.id] ? ';stroke:var(--accent);stroke-width:2.2' : '') }, Pp.content) }; Pp.foots.push(f); regN(n.id, f.el); } });
        pNodes.forEach(function (n) {
          if (n.kind !== 'vpc' || !n.rect) return;
          var al = nodeAlpha(n), lens = S.resolver ? LENS_N[n.id] : null;
          var v = { n: n, pts: rrect(n.rect, 9, 2), el: el('polygon', { 'class': 's3d-vpc3', style: 'opacity:' + al }, Pp.content) };
          regN(n.id, v.el);
          if (n.hz) v.bad = el('polygon', { 'class': 's3d-vpc-bad', style: 'opacity:' + al }, Pp.content);
          if (lens === 'sat') v.lens = el('polygon', { style: 'fill:none;stroke:var(--ok);stroke-width:2.4' }, Pp.content);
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
        var inE = EDGES.filter(function (e) { return edgeExists(e) && N[e.a].plane === pid && N[e.b].plane === pid; });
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
      el('use', { href: '#ic-' + icon('internet', 'globe'), x: -26, y: -26, width: 52, height: 52 }, gg);
      R.globe = { n: gN, g: gg }; regN(gN.id, gg);
      if (!layersOK(gN.layers)) gg.style.opacity = 0.45;
      R.regFront = el('g', null, R.globeG);
      NODES.forEach(function (n) {
        if (!isOut(n) || n.globe || !n._on) return;
        var o = n.region ? makeMarker(n) : makeOnprem(n);
        R.sph.push(o); regN(n.id, o.g);
      });
      // cables: slab to slab (split per gap), globe/region/on-prem to slab, outside to outside
      EDGES.forEach(function (e) {
        if (!edgeExists(e)) return;
        var na = N[e.a], nb = N[e.b];
        if (na.plane === nb.plane && !isOut(na)) return;
        var st = edgeInfo(e), al = edgeAlpha(e);
        if (isOut(na) || isOut(nb)) {
          var inner = isOut(na) ? nb : na;
          if ((isOut(na) && !na._on) || (isOut(nb) && !nb._on)) return;
          var bothOut = isOut(na) && isOut(nb);
          var c = { e: e, out: isOut(na) ? na : nb, inn: inner, bothOut: bothOut, st: st, al: al, o: connEls(st, bothOut ? R.outLines : R.sgaps[inner.plane], al, e.id) };
          c.ends = endEls(st, c.o.g);
          if (e.gate && !(S.resolver && !LENS_E[e.id])) c.gate = true;
          regE(e.id, c.o.g); R.scab.push(c); return;
        }
        var up = IDX[na.plane] < IDX[nb.plane], top = up ? na : nb, bot = up ? nb : na, ia = IDX[top.plane], ib = IDX[bot.plane];
        var cc = { e: e, top: top, bot: bot, ia: ia, ib: ib, st: st, al: al, bLower: up, segs: [] };
        for (var g = ia + 1; g <= ib; g++) { var so = connEls(st, R.gaps[ORDER[g]], al, e.id); cc.segs.push(so); regE(e.id, so.g); }
        var eg = el('g', { 'class': 's3d-hlx', style: 'opacity:' + al }, R.gaps[ORDER[up ? ib : ia + 1]]); cc.ends = endEls(st, eg); regE(e.id, eg);
        if (e.gate && !(S.resolver && !LENS_E[e.id])) cc.gate = true;
        R.cross.push(cc);
      });
      // gate dots, plane titles, corner names, grips
      R.gateG = el('g', { 'class': 's3d-gates' }, scene);
      R.cross.concat(R.scab).concat(ORDER.reduce(function (a, p) { return a.concat(R.planes[p].edges); }, [])).forEach(function (c) {
        if (!c.gate) return;
        var k = c.e.gate;
        c.gateEl = el('g', { 'class': 's3d-gd s3d-hlx', style: 'opacity:' + (c.al != null ? c.al : edgeAlpha(c.e)) }, R.gateG);
        el('title', null, c.gateEl).textContent = N[c.e.a].name + ' → ' + N[c.e.b].name + ': ' + (k === 'ok' ? 'control present' : k === 'bad' ? 'control missing' : 'not visible to the scanner') + (c.e.gt ? ' (' + c.e.gt + ')' : '');
        el('circle', { 'class': 's3d-gc s3d-gc-' + k, r: 6.5 }, c.gateEl);
        el('path', { 'class': 's3d-gp s3d-gp-' + k, d: glyphPath(k) }, c.gateEl);
        regE(c.e.id, c.gateEl);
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
      treeBuild();
      R.labG = el('g', { 'class': 's3d-labs' }, scene);
      verdict.hidden = !S.resolver;
      if (S.resolver && DECISION) verdict.textContent = (DECISION.verdict === 'ALLOW' ? '✓ ALLOW' : DECISION.verdict === 'DENY' ? '✗ DENY' : '◐ CONDITIONAL') + ' · decision ' + DECISION.id;
      update(); sortTokens(); place();
      if (S.hover || S.hoverE) applyHL();
    }
    var THEMES = { identity: 'identity', network: 'network', accounts: 'accounts', data: 'data' };
    function lensDot(parent, lens, x, y, sc) {
      if (!lens || lens === 'rail') return;
      var g = el('g', { transform: 'translate(' + x + ' ' + y + ') scale(' + (sc || 1) + ')' }, parent);
      el('circle', { 'class': 's3d-lg-' + lens, r: 6 }, g); el('path', { 'class': 's3d-lgp', d: glyphPath(lens) }, g);
    }
    function makeToken(n, parent) {
      var al = nodeAlpha(n), lens = S.resolver ? LENS_N[n.id] : null;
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
        var ws0 = worstSev(n); if (S.findings && ws0) sevBadge(ws0, ng, fs + 1, -fs);
        if (lens) lensDot(ng, lens, -fs - 2, -fs - 2, 0.8);
        return t;
      }
      var hs = n.kind === 'att' ? 9 : 13;
      el('rect', { 'class': 's3d-ped', x: -hs, y: -hs + 3, width: hs * 2, height: hs * 2, rx: 6 }, ng);
      var pc = 's3d-plate';
      if (n.hz) pc += ' s3d-plate-hz';
      if (S.sel === n.id) pc += ' s3d-plate-sel'; else if (lens) pc += ' s3d-plate-' + lens;
      el('rect', { 'class': pc, x: -hs, y: -hs, width: hs * 2, height: hs * 2, rx: 6 }, ng);
      el('use', { href: '#ic-' + ic, x: -(hs - 2.5), y: -(hs - 2.5), width: (hs - 2.5) * 2, height: (hs - 2.5) * 2 }, ng);
      var ws = worstSev(n);
      if (S.findings && ws) sevBadge(ws, ng, hs - 1, -hs + 1);
      if (lens && lens !== 'rail') lensDot(ng, lens, -hs + 1, -hs + 1);
      return t;
    }
    function makeOnprem(n) {
      var al = nodeAlpha(n), lens = S.resolver ? LENS_N[n.id] : null;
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
      var ng = o.ng = el('g', { 'class': 's3d-node', 'data-id': n.id, tabindex: '0', role: 'button', 'aria-label': ariaOf(n) + ', not scanned in v1' }, g);
      el('title', null, ng).textContent = ariaOf(n) + ' · reached over the Site-to-Site VPN · on-prem mapping is a future extension';
      el('rect', { 'class': 's3d-ped', x: -16, y: -13, width: 32, height: 32, rx: 6 }, ng);
      el('rect', { 'class': 's3d-plate s3d-rim-NAMED' + (S.sel === n.id ? ' s3d-plate-sel' : '') + (lens ? ' s3d-plate-' + lens : ''), x: -16, y: -16, width: 32, height: 32, rx: 6 }, ng);
      el('use', { href: '#ic-' + icon(n.ic, 'datacenter-group'), x: -12, y: -12, width: 24, height: 24 }, ng);
      reconBadge('NAMED', ng, 14, 14);
      var ws = worstSev(n); if (S.findings && ws) sevBadge(ws, ng, 14, -14);
      if (lens && lens !== 'rail') lensDot(ng, lens, -15, -15);
      return o;
    }
    function makeMarker(n) {
      var al = nodeAlpha(n), lens = S.resolver ? LENS_N[n.id] : null;
      var g = el('g', { 'class': 's3d-reg', style: 'opacity:' + al }, R.regFront);
      var patch = el('ellipse', { 'class': 's3d-regpatch s3d-rim-' + (n.recon || 'NAMED') + (S.sel === n.id ? ' s3d-plate-sel' : '') + (lens ? ' s3d-plate-' + lens : '') }, g);
      var ng = el('g', { 'class': 's3d-node', 'data-id': n.id, tabindex: '0', role: 'button', 'aria-label': ariaOf(n) }, g);
      el('title', null, ng).textContent = ariaOf(n) + ' · scanned footprint ' + (n.foot || 'point') + (n.src && n.src.connector === 'later' ? ' · connector later' : '');
      var big = n.rr >= 0.14;
      el('circle', { r: big ? 13 : 9.5, 'class': 's3d-plate', style: 'stroke:none;opacity:.92' }, ng);
      el('use', { href: '#ic-' + icon(n.ic, 'globe'), x: big ? -10 : -7, y: big ? -10 : -7, width: big ? 20 : 14, height: big ? 20 : 14 }, ng);
      if (n.recon) reconBadge(n.recon, ng, big ? 12 : 9, big ? 12 : 9);
      var ws = worstSev(n); if (S.findings && ws) sevBadge(ws, ng, big ? 12 : 9, big ? -12 : -9);
      if (lens && lens !== 'rail') lensDot(ng, lens, big ? -13 : -10, big ? -13 : -10, 0.85);
      return { n: n, g: g, ng: ng, patch: patch, marker: true, back: false };
    }

    /* ================= update: per-frame coordinates only ================= */
    var HEAD = {}, moving = false, lite = false, faceOK = false;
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
        Pp.vpcs.forEach(function (vp) { var s = ptsStr(vp.pts, z); vp.el.setAttribute('points', s); if (vp.bad) vp.bad.setAttribute('points', s); if (vp.lens) vp.lens.setAttribute('points', s); if (vp.selr) vp.selr.setAttribute('points', s); });
        Pp.subs.forEach(function (sb) { if (sb.ring) { sb.ring.el.setAttribute('points', ptsStr(sb.ring.pts, z)); return; } var s = ptsStr(sb.pts, z); sb.el.setAttribute('points', s); if (sb.selr) sb.selr.setAttribute('points', s); });
        Pp.edges.forEach(function (o) {
          var cd = curveD(o.pts.map(function (p) { return [p[0], p[1], z]; }));
          setConn(o, cd.d, cd.f);
          var mid = bez([cd.a[0], cd.a[1], 0], [cd.b[0], cd.b[1], 0], [cd.c[0], cd.c[1], 0], [cd.e[0], cd.e[1], 0], 0.5);
          var dir = norm2(cd.c, cd.e), bt = N[o.e.b].flat ? 0 : 6;
          setEnds(o.ends, [cd.a[0], cd.a[1]], [cd.e[0] - dir[0] * bt, cd.e[1] - dir[1] * bt], dir, 1);
          o.gp = mid;
          if (o.gateEl) { o.gateEl.setAttribute('transform', 'translate(' + f1(mid[0]) + ' ' + f1(mid[1]) + ')'); o.gateEl.style.opacity = edgeAlpha(o.e) * pr; }
        });
        if (pid === 'accounts' && Pp.rootBand) strataUpdate(Pp, z);
        // project every token, then fan out standing heads that would overlap on screen (data-driven: works for any
        // density and camera). Heads move apart, their stems bend from the unchanged ground point to the moved head.
        var proj = tk.list.map(function (t) {
          var n = t.n, g = P(n.x, n.y, z);
          var h = t.flat ? g : P(n.x, n.y, z + STEM), k = Math.max(0.82, Math.min(1.18, h[2])) * (S.narrow ? 0.92 : 1);
          return { t: t, g: g, h: [h[0], h[1], h[2], h[3]], k: k, r: (t.n.kind === 'att' ? 10 : 14.5) * k, ox: h[0], oy: h[1], vis: !t.flat && t.g.style.display !== 'none' };
        });
        fanOut(proj.filter(function (q) { return q.vis; }));
        proj.forEach(function (q) {
          var t = q.t, n = t.n, g = q.g, h = q.h, k = q.k;
          HEAD[n.id] = [h[0], h[1], k, h[3]]; t.depth = h[3];
          t.head.setAttribute('transform', 'translate(' + f1(h[0]) + ' ' + f1(h[1]) + ') scale(' + (Math.round(k * 100) / 100) + ')');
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
        if (c.gateEl) { c.gateEl.style.display = ''; c.gateEl.setAttribute('transform', 'translate(' + f1(q2[0]) + ' ' + f1(q2[1]) + ')'); c.gateEl.style.opacity = c.al * op; }
      });
      // cables from the globe, its regions and the on-prem block
      R.scab.forEach(function (c) {
        var e = c.e, na = N[e.a], nb = N[e.b];
        var op = po * (c.bothOut ? 1 : S.pres[c.inn.plane]);
        var vis = op > 0.01;
        c.o.g.style.display = vis ? '' : 'none'; if (c.gateEl) c.gateEl.style.display = vis ? '' : 'none';
        if (!vis) { c.gp = null; return; }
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
        var dirB = norm2(cd.c, cd.e), bk = isOut(nb) ? (nb.globe ? 3 : nb.marker ? 13 : 2) : (nb.flat ? 3 : 16);
        var dirA = norm2(cd.b, cd.a), ak = isOut(na) ? (na.globe ? 0 : na.marker ? 11 : 0) : (na.flat ? 0 : 14);
        var gm = bez(A, C1, C2, B, 0.35), q2 = P(gm[0], gm[1], gm[2]);
        setEnds(c.ends, [cd.a[0] - dirA[0] * ak, cd.a[1] - dirA[1] * ak], [cd.e[0] - dirB[0] * bk, cd.e[1] - dirB[1] * bk], dirB, 1);
        c.gp = q2;
        if (c.gateEl) { c.gateEl.setAttribute('transform', 'translate(' + f1(q2[0]) + ' ' + f1(q2[1]) + ')'); c.gateEl.style.opacity = c.al * op; }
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
        if (isOut(n)) return { w: sphereWorld(n), z: n.globe ? Math.min(ZMAX, (VH * 0.75) / (GLOBE.R * 2 * S.fitS)) : n.onprem ? Math.min(ZMAX, (VH * 0.7) / (OP.h * 2.4 * S.fitS)) : 3.2, plane: null };
        var w = [n.rect ? (n.rect[0] + n.rect[2]) / 2 : n.x, n.rect ? (n.rect[1] + n.rect[3]) / 2 : n.y, view.ZL[n.plane] + (n.rect ? 0 : STEM / 2)];
        return { w: w, z: n.rect ? Math.max(1.2, Math.min(ZMAX, (VW * 0.6) / ((n.rect[2] - n.rect[0]) * S.fitS * 1.6))) : 3.4, plane: n.plane };
      }
      return null;
    }
    function ensureVisible(n) {
      if (!n) return;
      // focus only reveals; the shell owns the layer toggles, so a hidden plane just fades in for the camera move
      if (S.expand) collapsePlane();
    }
    function flyTo(target) {
      if (!view) return;
      var wpt, zt;
      if (target === 'fit') { fitNow(true); return; }
      if (target.indexOf('plane:') === 0) { var pid = target.slice(6); if (!planeOn(pid)) return; wpt = [PW / 2, PD / 2, view.Z[pid] + 10]; zt = Math.min(ZMAX, (VW * 0.8) / (PW * S.fitS)); }
      else if (E[target]) { var e = E[target], A = worldOf(e.a), B = worldOf(e.b); if (!A || !B) return; wpt = lerp3(A.w, B.w, 0.5); zt = Math.max(1.2, Math.min(3, Math.min(A.z, B.z) * 0.6)); }
      else { var o = worldOf(target); if (!o) return; ensureVisible(N[target]); wpt = o.w; zt = o.z; }
      var r = raw(view, wpt[0], wpt[1], wpt[2]), s1 = S.fitS * zt;
      animateTo({ zoom: zt, panX: s1 * (S.fitX - r[0]), panY: s1 * (S.fitY - r[1]) }, 520);
    }
    function flyToSet(ids) {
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
      var hd = pp(c[0] - GSIDE * h * 0.55, c[1] + h, c[2] + h * 0.55); o.ng.setAttribute('transform', 'translate(' + f1(hd[0]) + ' ' + f1(hd[1]) + ')');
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
      if (R.lod >= 1 && inView(HEAD[n.id])) return true;
      return false;
    }
    function labelText(n) { var t = n.short || n.name; return t.length > 30 ? t.slice(0, 29) + '…' : t; }
    function place() {
      if (!R) return;
      R.labG.textContent = ''; R.labs = [];
      var placed = (R.titleBoxes || []).concat(R.cornerBoxes || []), obst = [], po = S.pres.outside;
      Object.keys(HEAD).forEach(function (id) { var h = HEAD[id], n = N[id]; if (!h || !n || n.globe) return; if (isOut(n) ? po < 0.5 : S.pres[n.plane] < 0.5) return; var r = (n.onprem ? 26 : n.flat ? 9 : 15) * h[2]; obst.push({ x: h[0] - r, y: h[1] - r, w: 2 * r, h: 2 * r + 2, id: id }); });
      R.cross.concat(R.scab).forEach(function (c) { if (c.gp && c.gateEl && c.gateEl.style.display !== 'none') obst.push({ x: c.gp[0] - 8, y: c.gp[1] - 8, w: 16, h: 16 }); });
      var items = NODES.filter(wantsLabel).map(function (n) { var t = labelText(n); return { n: n, t: t, w: Math.ceil(tw(t, 'name') + 12), h: 19, pri: n.id === S.sel ? 1000 : (related && related[n.id] ? 100 : 0) + (findByNode[n.id] ? 10 : 0) }; });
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
        if (!best && it.n.id === S.sel) for (var j = 0; j < c.length && !best; j++) { var b2 = { x: c[j][0], y: c[j][1], w: w, h: hh }; if (b2.x >= 2 && b2.y >= 2 && b2.x + w <= VW - 2 && b2.y + hh <= VH - 2 && !placed.some(function (p) { return overlap(p, b2, 1); })) best = b2; }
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
      hiddenMsg.textContent = hidden ? hidden + ' name' + (hidden > 1 ? 's' : '') + ' did not fit without covering an icon: hover the icons' : '';
      update();
      if (S.hover || S.hoverE) applyHL();
    }
    function overlap(a, b, pad) { pad = pad || 0; return a.x < b.x + b.w + pad && b.x < a.x + a.w + pad && a.y < b.y + b.h + pad && b.y < a.y + a.h + pad; }

    /* ================= hover: light the whole path, fade the rest ================= */
    function pathsOf(eid) { return PATHS.filter(function (p) { return p.edges.indexOf(eid) >= 0; }); }
    function applyHL() {
      if (!R) return;
      var ids = {}, eids = {};
      if (S.hoverE && E[S.hoverE]) {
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
      var f = findsList(n), lens = S.resolver ? LENS_N[n.id] : null;
      var h = '<b>' + esc(n.name) + '</b><div class="s3d-kind">' + esc(typeName(n)) + (n.acct && n.kind !== 'acct' && acctName(n.acct) ? ' · ' + esc(acctName(n.acct)) : '') + '</div>';
      if (n.cidr) h += '<div class="s3d-mono">' + esc(n.cidr) + '</div>';
      if (n.kind === 'acct') h += '<div class="s3d-mono">' + esc(n.id) + '</div>';
      if (n.onprem && n.src.cidrs) h += '<div class="s3d-mono">' + esc(n.src.cidrs.join(', ')) + '</div>';
      if (n.recon) h += '<div>recon: ' + RECON_NAME[n.recon] + '</div>';
      ((n.src && n.src.detail) || []).slice(0, 3).forEach(function (d) { h += '<div>' + esc(d) + '</div>'; });
      if (lens) h += '<div>lens: ' + LENS_GL[lens] + '</div>';
      if (f.length) h += '<div>' + f.slice(0, 4).map(function (x) { var k = SEVK[x.severity] || 'low'; return '<span class="s3d-' + k + '">' + (k === 'crit' ? '◆' : k === 'high' ? '▲' : '■') + ' ' + esc(x.check || x.id) + '</span>'; }).join(' ') + '</div>';
      if (n.region) h += '<div class="s3d-mut">scanned footprint ' + (n.foot || 'point') + (n.src.footprint_why ? ' (' + esc(n.src.footprint_why) + ')' : '') + (n.src.connector === 'later' ? ' · connector later' : '') + '</div>';
      return h;
    }
    function tipEdgeHTML(e) {
      var ps = pathsOf(e.id);
      return '<b>' + esc(CONN_NAME[e.k] || e.k) + '</b><div>' + esc(N[e.a].short) + ' → ' + esc(N[e.b].short) + '</div>' + (e.label ? '<div class="s3d-mut">' + esc(e.label) + '</div>' : '') + (e.gt ? '<div>gate: ' + esc(e.gt) + '</div>' : '') + (ps.length ? '<div class="s3d-kind">path: ' + esc(ps.map(function (p) { return p.title; }).join(' · ')) + '</div>' : '');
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
    var TW = {}, rafId = 0, lastT = 0, settleTimer = 0, inertia = null, gInertia = null, drag = null, ST = { tok: null }, dead = false;
    function kick() { if (!rafId && !dead) rafId = requestAnimationFrame(frame); }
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
      rafId = 0; if (dead) return;
      var dt = lastT ? Math.min(50, now - lastT) : 16.7; lastT = now;
      var active = stepTweens(now);
      if (gInertia) { LAY.gspin += gInertia.v * dt; gInertia.v *= Math.pow(0.9, dt / 16.7); if (Math.abs(gInertia.v) < 0.00004) { gInertia = null; laySave(); } else active = true; }
      if (inertia) { S.yaw += inertia.v * dt; inertia.v *= Math.pow(0.92, dt / 16.7); if (Math.abs(inertia.v) < 0.004) inertia = null; else active = true; }
      ORDER.forEach(function (p) { var d = S.liftT[p] - S.lift[p]; if (Math.abs(d) > 0.05) { S.lift[p] += d * (reduce ? 1 : 1 - Math.exp(-dt / 70)); active = true; } else S.lift[p] = S.liftT[p]; });
      var dragging = drag && drag.moved;
      if (active || dragging) { if (!moving) moving = true; clearTimeout(settleTimer); }
      if (!hostShown()) { lastT = 0; return; }
      var t0 = performance.now(); update(); var ut = performance.now() - t0;
      if (active || dragging) syncSliders();
      stats(ut, now);
      if (active) kick(); else { lastT = 0; clearTimeout(settleTimer); settleTimer = setTimeout(settle, 120); }
    }
    function settle() { if (dead) return; RECT = null; moving = false; if (!S.expand && S.expTree && S.expAmt < 0.01) { S.expTree = ''; build(); return; } if (R && lodLevel() !== R.lod) { build(); syncSliders(); return; } update(); sortTokens(); place(); syncSliders(); }
    function stats(ut, now) {
      var tok = root.getAttribute('data-s3d-debug'); if (tok == null) return;
      if (tok !== ST.tok) ST = { tok: tok, n: 0, sum: 0, max: 0, gaps: [], last: 0 };
      ST.n++; ST.sum += ut; if (ut > ST.max) ST.max = ut;
      if (ST.last) ST.gaps.push(now - ST.last); ST.last = now;
      if (ST.n % 10 === 0 || !moving) {
        var g = ST.gaps.slice().sort(function (a, b) { return a - b; });
        root.setAttribute('data-s3d-perf', JSON.stringify({ frames: ST.n, avgUpdateMs: +(ST.sum / ST.n).toFixed(2), maxUpdateMs: +ST.max.toFixed(2), avgFrameIntervalMs: g.length ? +(g.reduce(function (a, b) { return a + b; }, 0) / g.length).toFixed(2) : 0, p95FrameIntervalMs: g.length ? +g[Math.floor(g.length * 0.95)].toFixed(2) : 0 }));
      }
    }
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
      S.sel = id && N[id] ? id : ''; S.selE = opts && opts.edge && E[opts.edge] ? opts.edge : ''; S.selPath = opts && opts.path ? opts.path : null;
      build();
    }
    function kindOf(n) { return n.region ? 'region' : n.globe ? 'globe' : n.onprem ? 'onprem' : n.kind === 'acct' ? 'account' : n.kind === 'ou' ? 'ou' : 'node'; }
    function emitSelect(id) {
      if (!id) { selectLocal(''); bus.emit('select', { kind: null, id: null }); return; }
      var n = N[id]; if (n) { bus.emit('select', { kind: kindOf(n), id: id }); return; }
      if (E[id]) bus.emit('select', { kind: 'edge', id: id });
    }
    function panelPlane(pid) {
      var list = NODES.filter(function (n) { return n.plane === pid && nodeExists(n); });
      var html = '<p>' + list.length + ' items on this plane in the current layers.</p><ul>' + list.slice(0, 80).map(function (n) { return '<li><button type="button" class="cm-link" data-kind="' + kindOf(n) + '" data-id="' + esc(n.id) + '">' + esc(n.short) + '</button> <span style="color:var(--muted)">' + esc(acctName(n.acct)) + '</span></li>'; }).join('') + '</ul>';
      if (CM.panel && CM.panel.show) CM.panel.show({ title: PL[pid].n + ' ' + PL[pid].name.charAt(0) + PL[pid].name.slice(1).toLowerCase() + ' plane', html: html });
    }

    on(root, 'click', function (ev) {
      var t = ev.target;
      var xb = t.closest('[data-expand],[data-back]');
      if (xb && root.contains(xb)) { if (xb.hasAttribute('data-back')) collapsePlane(); else expandPlane(xb.getAttribute('data-expand')); return; }
      var nb = t.closest('[data-dmode],[data-arrange],[data-resetlay],[data-tour],[data-gstep]');
      if (nb && root.contains(nb)) {
        if (nb.hasAttribute('data-dmode')) { S.dragMode = nb.getAttribute('data-dmode'); qa('[data-dmode]').forEach(function (b) { b.setAttribute('aria-pressed', String(b === nb)); }); }
        else if (nb.hasAttribute('data-arrange')) { var onA = !root.classList.contains('s3d-arr'); root.classList.toggle('s3d-arr', onA); nb.setAttribute('aria-pressed', String(onA)); }
        else if (nb.hasAttribute('data-resetlay')) resetLayout();
        else if (nb.hasAttribute('data-tour')) tourStep(+nb.getAttribute('data-tour'));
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
      rootT.chips = ((ORG.root && ORG.root.policies) || []).slice(0, 4).map(function (p) { return ['ok', p.name]; });
      TREE.push(rootT);
      function addOU(o, parent, depth) {
        var f = FRAMES.filter(function (fr) { return fr.id === o.id; })[0]; if (!f) return;
        var a = STRIPS[f.first], b = STRIPS[f.last];
        var t = { id: 't-' + o.id, ref: o.id, parent: parent.id, kind: 'ou', name: o.name, x: (a.x0 + b.x1) / 2, y: y(depth), tz: tz(depth), depth: depth };
        t.chips = (o.missing || []).map(function (m) { return ['bad', m]; }).concat((o.policies || []).filter(function (p) { return p.effect === 'deny'; }).map(function (p) { return ['ok', p.name]; })).slice(0, 3);
        TREE.push(t);
        childAccts(o.id).forEach(function (ac, i) { addAcct(ac, t, depth + 1, i); });
        childOUs(o.id).forEach(function (c) { addOU(c, t, depth + 1); });
      }
      function addAcct(ac, parent, depth, i) {
        var s = STRIP[ac.id]; if (!s) return;
        var t = { id: 't-' + ac.id, ref: ac.id, parent: parent.id, kind: 'acct', name: ac.name || ac.id, sub: ac.id, x: s.x0 + 14, y: accY + (STRIPS.indexOf(s) % 2) * 52, tz: 25, depth: depth };
        if (ac.is_management) t.chips = [['na', 'SCP-exempt']];
        t.tags = (ac.delegated_admin || []).slice(0, 3);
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
        var src = x.kind === 'root' ? ORG.root : ouById[x.ref]; if (!src) return;
        (src.policies || []).forEach(function (p) { rows += '<li>' + (p.effect === 'deny' ? '⊘ ' : '✓ ') + esc(x.name) + ': ' + esc(p.kind.toUpperCase()) + ' ' + esc(p.name) + (p.summary ? ' <span style="color:var(--muted)">' + esc(p.summary) + '</span>' : '') + '</li>'; });
        (src.missing || []).forEach(function (m) { rows += '<li style="color:var(--crit)">✗ ' + esc(x.name) + ': missing ' + esc(m) + '</li>'; });
      });
      return '<h4>Effective policy stack</h4><p style="font-family:var(--font-mono);font-size:11.5px">' + esc(ch.map(function (x) { return x.name; }).join(' → ')) + '</p>' + (mg ? '<p>SCPs do not apply to the management account.</p>' : '') + '<ul>' + rows + '</ul>';
    }
    function expandPlane(pid) {
      if (S.expand === pid) { collapsePlane(); return; }
      if (!S.expand) S.expSaved = { yaw: S.yaw, tilt: S.tilt, zoom: S.zoom, panX: S.panX, panY: S.panY, fitS: S.fitS, fitX: S.fitX, fitY: S.fitY };
      S.expand = pid; S.expTree = pid; S.treeHover = '';
      root.classList.add('s3d-expanded'); backBtn.hidden = false; backBtn.textContent = '← Back to the stack · ' + PL[pid].name.toLowerCase() + ' expanded';
      build();
      var over = { yaw: 0, tilt: pid === 'accounts' ? 50 : 58, pres: visPres(), expAmt: 1 };
      animateTo({ yaw: over.yaw, tilt: over.tilt, pres: over.pres, expAmt: 1 }, 400);
      fitNow(true, over, 400);
      if (pid !== 'accounts') panelPlane(pid);
      else if (CM.panel && CM.panel.show) CM.panel.show({ title: 'OU tree', html: '<p>Root → OUs → accounts with the policies attached at each level. Hover an account for its effective SCP and RCP stack; click it to select it.</p>' });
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
        var ws = worstSev({ id: t.ref }); if (ws && S.findings) sevBadge(ws, ng, big - 1, -big + 1);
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
          if (lastTap.id === d.id && tn - lastTap.t < 380) { lastTap = {}; var n2 = N[d.id]; if (n2) bus.emit('focus', { kind: kindOf(n2), id: d.id }); else flyTo(d.id); return; }
          lastTap = { id: d.id, t: tn };
          emitSelect(d.id === S.sel ? '' : d.id); return;
        }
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
      if (S.expand === 'accounts' && th !== S.treeHover && (!th || TN[th].kind === 'acct')) { S.treeHover = th; if (th && CM.panel && CM.panel.show) CM.panel.show({ title: TN[th].name + (TN[th].sub && TN[th].sub !== TN[th].name ? ' · ' + TN[th].sub : ''), html: effHTML(TN[th]) }); kick(); }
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
      else if (k === 'Escape') { ev.preventDefault(); if (S.expand) { collapsePlane(); return; } if (S.sel || S.selE || S.selPath) emitSelect(''); return; }
      else if (k === '+' || k === '=') zoomAt(1.4, view.scx, view.scy, 240);
      else if (k === '-' || k === '_') zoomAt(1 / 1.4, view.scx, view.scy, 240);
      else if (k === '0') fitNow(true);
      else return;
      ev.preventDefault();
    });

    /* ================= bus wiring ================= */
    function busOn(type, fn) { var r = bus.on(type, fn); offBus.push(typeof r === 'function' ? r : function () { if (bus.off) bus.off(type, fn); }); }
    function resolveSel(d) {
      if (!d) return {};
      var id = d.id;
      if (d.kind === 'edge') return E[id] ? { edge: id } : {};
      if (d.kind === 'path') { var p = PATHS.filter(function (x) { return x.id === id; })[0]; return p ? { path: p } : {}; }
      if (d.kind === 'finding') { var f = (M.findings || []).filter(function (x) { return x.id === id; })[0]; return f && N[f.node] ? { node: f.node } : {}; }
      if (d.kind === 'cell') {
        var c = CM.index && CM.index.cellsById && CM.index.cellsById.get ? CM.index.cellsById.get(id) : null, cells = (M.matrix && M.matrix.cells) || [];
        if (!c) c = cells.filter(function (x) { return (x.row + '|' + x.col) === id || x.id === id; })[0];
        if (!c) { var parts = String(id).split(/[|:]/); c = cells.filter(function (x) { return x.row === parts[0] && x.col === parts[1]; })[0]; }
        if (c && c.paths && c.paths.length) { var ps = PATHS.filter(function (x) { return c.paths.indexOf(x.id) >= 0; }); if (ps.length) return { path: { id: 'cell', steps: [].concat.apply([], ps.map(function (x) { return x.steps; })), edges: [].concat.apply([], ps.map(function (x) { return x.edges; })) } }; }
        return {};
      }
      return N[id] ? { node: id } : {};
    }
    busOn('select', function (d) {
      var r = resolveSel(d);
      selectLocal(r.node || '', { edge: r.edge, path: r.path });
    });
    busOn('focus', function (d) {
      var r = resolveSel(d);
      if (!view) return;
      if (r.node) { if (S.sel !== r.node) selectLocal(r.node); flyTo(r.node); }
      else if (r.edge) flyTo(r.edge);
      else if (r.path) flyToSet(r.path.steps.filter(function (s) { return N[s]; }));
    });
    busOn('layers', function () { if (S.expand) collapsePlane(); applyLayers(true); });
    busOn('preset', function (d) { applyPreset(d && d.name || 'overview'); });
    busOn('decision', function (d) { setDecision(d && d.id); readLayers(); build(); });
    var shownOnce = false;
    busOn('view', function (d) {
      if (!d || d.name !== 'stack3d') return;
      var k0 = VW + 'x' + VH; layoutMode();
      if (!shownOnce || VW + 'x' + VH !== k0) { var keep = { z: S.zoom, x: S.panX, y: S.panY }; fitNow(false); if (shownOnce) { S.zoom = keep.z; S.panX = keep.x; S.panY = keep.y; } }
      shownOnce = true; lastWH = VW + 'x' + VH; build();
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
    var initPreset = (CM.state && CM.state.preset && CM.state.preset.name) || 'overview', c0 = CAM[initPreset] || CAM.overview;
    S.yaw = c0.yaw; S.tilt = c0.tilt; S.explode = c0.explode; S.emph = c0.emph || '';
    S.pres = visPres(); build(); fitNow(false); build(); syncSliders(); lastWH = VW + 'x' + VH;
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(function () { if (dead) return; mcache = {}; fontsInit(); place(); });

    // a small handle for tests and debugging
    var api = {
      root: root, state: S, layout: function () { return { PW: PW, PD: PD, strips: STRIPS.map(function (s) { return { id: s.id, name: s.name, x0: s.x0, x1: s.x1 }; }) }; },
      node: function (id) { var n = N[id]; return n ? { id: n.id, kind: n.kind, plane: n.plane, x: n.x, y: n.y, rect: n.rect, visible: nodeVisible(n), on: n._on } : null; },
      head: function (id) { return HEAD[id] ? HEAD[id].slice() : null; },
      ids: function () { return NODES.map(function (n) { return n.id; }); },
      resize: resize,
      destroy: function () {
        dead = true; if (rafId) cancelAnimationFrame(rafId); clearTimeout(settleTimer);
        listeners.forEach(function (l) { l[0].removeEventListener(l[1], l[2], l[3]); }); offBus.forEach(function (f) { try { f(); } catch (e) { /* ignore */ } });
        if (ro) ro.disconnect(); if (root.parentNode) root.parentNode.removeChild(root);
      }
    };
    root.__s3d = api; // test handle on the view's own element (no globals)
    return api;
  }
})();
