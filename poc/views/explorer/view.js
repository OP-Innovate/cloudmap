/* cloudmap map PoC: Explorer view.
   A data-driven, interactive SVG rendering of the approved Explorer design.
   Columns follow the attack sequence (0 outside, 1 doors, 2 transit, 3 landing, 4 jewels);
   rows follow OU order, then account order. Every position is computed from CM.model by a small
   deterministic layout; nothing about the organization is hard-coded here. */
// @cmap-icons: organization, ou, account-group, management-account, vpc-group, public-subnet, private-subnet, datacenter-group, internet
(function () {
  'use strict';
  if (!window.CM || !CM.views) { return; }

  // ------------------------------------------------------------------ connection palette (shared with the design)
  // kind -> palette key; every key has its own colour, dash and end marker (never colour alone)
  var KIND = { tgw_attachment: 'att', internet: 'inet', vpn: 'vpn', endpoint: 'vpce', nat_egress: 'nat',
    trust: 'trust', sso_assignment: 'sso', data_access: 'data', grant: 'grant', latent: 'lat',
    route_assoc: 'assoc', dns: 'dns' };
  var MARK = { att: 'dot', inet: 'arrow', vpn: 'diamond', vpce: 'arrow', nat: 'arrow', trust: 'open', sso: 'open',
    data: 'circle', grant: 'diamond', lat: 'bar', assoc: null, dns: 'circle' };
  var LEG = [['att', 'TGW attachment'], ['inet', 'internet path'], ['nat', 'NAT egress'], ['vpn', 'VPN'],
    ['vpce', 'endpoint path'], ['lat', 'latent rule'], ['trust', 'identity trust'], ['sso', 'SSO assignment'],
    ['data', 'data access'], ['grant', 'resource grant'], ['assoc', 'RT association'], ['dns', 'DNS record']];
  var KIND_ORDER = ['tgw_attachment', 'route_assoc', 'dns', 'vpn', 'internet', 'nat_egress', 'endpoint', 'latent',
    'trust', 'sso_assignment', 'data_access', 'grant'];
  var SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3 };
  var TOKENS = ['accounts', 'network', 'identity', 'outside', 'data', 'findings', 'recon', 'resolver', 'detail'];
  var PRESETS = { // fallback only: the shell owns the preset table and normally emits `layers` itself
    overview: ['accounts', 'network', 'identity', 'outside', 'data', 'findings', 'recon'],
    network: ['network', 'outside', 'findings', 'detail'],
    identity: ['identity', 'outside', 'findings', 'detail'],
    accounts: ['accounts', 'findings'],
    outside: ['outside', 'recon', 'network', 'identity', 'data'],
    data: ['data', 'identity', 'outside', 'findings'],
    resolver: ['accounts', 'network', 'identity', 'outside', 'data', 'resolver']
  };

  // ------------------------------------------------------------------ fixed geometry (layout grid, not facts)
  var COAST = 250, DOOR = 300, RTX = 386, TRUNK = 430, ATT = 462, VX = 490, LAND = 540, JX = 772;
  var TOP = 96, ROW = 36, HDR = 26, VPC_H = 62;

  function esc(s) {
    return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }
  function f(n) { return Math.round(n * 10) / 10; }
  function tw(s, mono) { return String(s).length * (mono === 'cap' ? 9.2 : mono ? 6.65 : 6.5); }
  function clip(s, px, mono) {
    s = String(s); var n = Math.floor(px / (mono ? 6.65 : 6.5));
    return s.length <= n ? s : (n <= 1 ? '' : s.slice(0, n - 1) + '…');
  }
  function lay(arr) { return esc((arr || []).join(' ')); }
  function uniq(a) { var s = {}, o = []; a.forEach(function (x) { if (x && !s[x]) { s[x] = 1; o.push(x); } }); return o; }

  // ================================================================== classification
  function low(n) { return ((n.type || '') + ' ' + (n.icon || '')).toLowerCase(); }
  function isVpc(n) { var t = (n.type || '').toLowerCase(); return t === 'vpc' || n.icon === 'vpc-group'; }
  function isSubnet(n) { return /subnet/.test(low(n)); }
  // accounts, OUs and the root also exist as accounts-plane nodes: they are drawn as frames, not icons
  function isFrame(n) { return n.plane === 'accounts' && /^(org-root|root|organization|ou|account)$/i.test(n.type || ''); }
  function role(n, M) {
    var t = low(n);
    if (/attach/.test(t)) return 'att';
    if (/route[_ -]?table|rtb|router/.test(t)) return 'rt';
    if (/transit|tgw/.test(t)) return 'tgw';
    if (/vpn/.test(t)) return 'door';
    if (/identity[_ -]?center|sso[_ -]?instance|hosted[_ -]?zone|route53|idp|saml|oidc/.test(t)) return 'door';
    if (/policy/.test(t)) return 'land';
    if (/s3|bucket|rds|database|dynamo|secret|kms|jewel/.test(t)) return 'jewel';
    if (M.outsideIn[n.id]) return 'door';
    if (/role|permission|sso|iam|credential/.test(t)) {
      var out = (M.out[n.id] || []).filter(function (e) { return e.kind === 'trust' || e.kind === 'sso_assignment'; });
      var inn = (M.inn[n.id] || []).filter(function (e) { return e.kind === 'trust' || e.kind === 'sso_assignment'; });
      if (!out.length && inn.length) return 'jewel';   // the end of an escalation chain: an admin role
    }
    return 'land';
  }
  var COLX = { door: DOOR, rt: RTX, att: RTX, tgw: TRUNK, land: LAND, jewel: JX };
  var COLORD = { door: 0, tgw: 1, rt: 2, att: 3, land: 4, jewel: 5 };

  // ================================================================== layout
  function layout(model) {
    var M = { nodes: model.nodes || [], edges: model.edges || [], regions: (model.globe && model.globe.regions) || [],
      onprem: model.onprem || null, byId: {}, out: {}, inn: {}, outsideIn: {}, pos: {}, boxes: [], ouRows: [],
      acctBoxes: [], warn: [] };
    var regionIds = {};
    M.regions.forEach(function (r) { regionIds[r.id] = 1; });
    if (M.onprem && M.onprem.id) regionIds[M.onprem.id] = 1;
    M.frames = {};
    M.nodes = M.nodes.filter(function (n) { if (isFrame(n)) { M.frames[n.id] = n; return false; } return true; });
    M.nodes.forEach(function (n) { M.byId[n.id] = n; });
    M.globeId = (model.globe && model.globe.id) || 'www';
    regionIds[M.globeId] = 1;
    // synthesize VPN edges from onprem.vpn[] when the edge list does not carry them
    M.edges = M.edges.slice();
    if (M.onprem && M.onprem.vpn) {
      M.onprem.vpn.forEach(function (v) {
        if (!v.to_node) return;
        var has = M.edges.some(function (e) {
          return (e.from === M.onprem.id && e.to === v.to_node) || (e.to === M.onprem.id && e.from === v.to_node);
        });
        if (!has) M.edges.push({ id: 'ex-syn-' + (v.id || v.to_node), kind: 'vpn', from: M.onprem.id, to: v.to_node,
          layers: ['outside', 'network'], label: v.id + (v.tunnels ? ' · ' + v.tunnels + ' tunnels' : ''), synthetic: true });
      });
    }
    M.edges.forEach(function (e) {
      (M.out[e.from] = M.out[e.from] || []).push(e);
      (M.inn[e.to] = M.inn[e.to] || []).push(e);
      if (regionIds[e.from] && !regionIds[e.to]) M.outsideIn[e.to] = 1;
      if (regionIds[e.to] && !regionIds[e.from] && !e.directed) M.outsideIn[e.from] = 1;
    });
    function nbrs(id) {
      return (M.out[id] || []).map(function (e) { return e.to; }).concat((M.inn[id] || []).map(function (e) { return e.from; }));
    }

    // ---- containers: VPCs and subnets (real nodes, or virtual from node.vpc / node.subnet)
    var vpcs = {}, vpcOrder = [];
    function vpcFor(key, acct) {
      if (!key) return null;
      if (!vpcs[key]) {
        var n = M.byId[key];
        if (!n) {
          M.nodes.forEach(function (m) { if (!n && isVpc(m) && (m.name === key || m.cidr === key)) n = m; });
        }
        if (n && vpcs[n.id]) { vpcs[key] = vpcs[n.id]; return vpcs[key]; }
        var v = { id: n ? n.id : key, node: n || null, name: n ? n.name : key, account: (n && n.account) || acct,
          cidr: n ? n.cidr : null, subnets: [], subById: {}, members: [], edgeMembers: [] };
        vpcs[key] = v; if (n) vpcs[n.id] = v; vpcOrder.push(v);
      }
      return vpcs[key];
    }
    M.nodes.forEach(function (n) { if (isVpc(n)) vpcFor(n.id, n.account); });
    function subFor(v, key) {
      if (!v.subById[key]) {
        var n = M.byId[key];
        var s = { id: n ? n.id : key, node: n || null, name: n ? n.name : key, members: [],
          pub: n ? (/public/.test(low(n)) || (n.attrs && n.attrs.public === true)) : /pub/i.test(key) };
        v.subById[key] = s; if (n) v.subById[n.id] = s; v.subnets.push(s);
      }
      return v.subById[key];
    }
    M.nodes.forEach(function (n) {
      if (isSubnet(n) && !isVpc(n)) { var v = vpcFor(n.vpc, n.account); if (v) subFor(v, n.id); }
    });
    M.roleOf = {};
    M.nodes.forEach(function (n) {
      if (isVpc(n) || isSubnet(n)) return;
      var r = role(n, M); M.roleOf[n.id] = r;
      if (r === 'att' || r === 'tgw' || r === 'rt') { if (r === 'att' && n.vpc) { vpcFor(n.vpc, n.account).edgeMembers.push(n); } return; }
      if (n.vpc) {
        var v = vpcFor(n.vpc, n.account);
        if (n.subnet) subFor(v, n.subnet).members.push(n); else v.members.push(n);
      }
    });
    // attachments without node.vpc: bind them to a VPC they connect to
    M.nodes.forEach(function (n) {
      if (M.roleOf[n.id] !== 'att' || n.vpc) return;
      var hit = null;
      nbrs(n.id).forEach(function (o) {
        if (hit) return;
        if (vpcs[o]) hit = vpcs[o];
        else if (M.byId[o] && M.byId[o].vpc && M.roleOf[o] !== 'tgw') hit = vpcFor(M.byId[o].vpc, M.byId[o].account);
      });
      if (hit) { hit.edgeMembers.push(n); n.__vpc = hit.id; }
    });

    // ---- accounts in OU order
    var org = model.org || { ous: [], accounts: [] };
    var hints = model.layout_hints || {};
    var ous = (org.ous || []).slice();
    var ouIdx = {};
    (hints.ou_order || []).forEach(function (id, i) { ouIdx[id] = i; });
    ous.forEach(function (o, i) { if (ouIdx[o.id] == null) ouIdx[o.id] = 1000 + i; });
    var accts = (org.accounts || []).slice();
    var acctIdx = {}; accts.forEach(function (a, i) { acctIdx[a.id] = i; });
    accts.sort(function (a, b) {
      var am = a.is_management ? -1 : 0, bm = b.is_management ? -1 : 0;
      if (am !== bm) return am - bm;
      var oa = ouIdx[a.ou] == null ? 5000 : ouIdx[a.ou], ob = ouIdx[b.ou] == null ? 5000 : ouIdx[b.ou];
      return oa - ob || acctIdx[a.id] - acctIdx[b.id];
    });
    var known = {}; accts.forEach(function (a) { known[a.id] = 1; });
    var orphans = M.nodes.filter(function (n) { return !known[n.account] && !isVpc(n) && !isSubnet(n); });
    if (orphans.length) accts.push({ id: '__none', name: 'unassigned', ou: null });
    function acctOf(n) { return known[n.account] ? n.account : '__none'; }
    var ouById = {}; ous.forEach(function (o) { ouById[o.id] = o; });

    // ---- per-account bands
    var y = TOP + 34, prevOu = '#';
    var rootId = org.root && org.root.id;
    M.rootRowY = TOP + 22;
    var pending = [];   // consecutive empty accounts in one OU share a folded row
    function flushPending() {
      if (!pending.length) return;
      var w = (JX + 96 - COAST - 12) / pending.length;
      pending.forEach(function (a, i) {
        M.acctBoxes.push({ id: a.id, a: a, x0: COAST + 6 + i * w, y0: y, x1: COAST + 6 + (i + 1) * w - 8, y1: y + 24, fold: true });
      });
      y += 32; pending = [];
    }
    accts.forEach(function (a) {
      if (a.ou !== prevOu) {
        flushPending();
        if (a.ou && ouById[a.ou] && !a.is_management) { M.ouRows.push({ ou: ouById[a.ou], y: y + 10 }); y += 24; }
        prevOu = a.ou;
      }
      var mine = M.nodes.filter(function (n) { return acctOf(n) === a.id && !isVpc(n) && !isSubnet(n); });
      var myVpcs = vpcOrder.filter(function (v, i) { return vpcOrder.indexOf(v) === i && v.account === a.id; });
      if (!mine.length && !myVpcs.length) { pending.push(a); return; }
      flushPending();
      var top = y;
      // free nodes: not inside a VPC, not a VPC attachment
      var free = mine.filter(function (n) {
        var r = M.roleOf[n.id];
        if (r === 'att') return !(n.vpc || n.__vpc);
        if (r === 'tgw' || r === 'rt') return true;
        return !n.vpc;
      });
      free.sort(function (p, q) { return COLORD[M.roleOf[p.id]] - COLORD[M.roleOf[q.id]] || M.nodes.indexOf(p) - M.nodes.indexOf(q); });
      var rows = [], rowOf = {};
      free.forEach(function (n) {
        var c = M.roleOf[n.id], placed = -1;
        nbrs(n.id).forEach(function (o) {
          if (c === 'rt') return;   // the route table gets its own row so the VPN line does not cross it
          if (placed < 0 && rowOf[o] != null && !rows[rowOf[o]][c]) placed = rowOf[o];
        });
        if (placed < 0 && c !== 'rt') {
          // no neighbour row: share the first row whose column is free and that no straight edge crosses here
          for (var ri = 0; ri < rows.length && placed < 0; ri++) {
            if (rows[ri][c]) continue;
            var blocked = Object.keys(rows[ri]).some(function (c2) {
              return Object.keys(rows[ri]).some(function (c3) {
                if (c2 === c3) return false;
                var x2 = COLX[c2], x3 = COLX[c3], lo = Math.min(x2, x3), hi = Math.max(x2, x3);
                if (!(COLX[c] > lo && COLX[c] < hi)) return false;
                var a = rows[ri][c2].id, b = rows[ri][c3].id;
                return (M.out[a] || []).concat(M.inn[a] || []).some(function (e) { return e.from === b || e.to === b; });
              });
            });
            if (!blocked) placed = ri;
          }
        }
        if (placed < 0) { rows.push({}); placed = rows.length - 1; }
        rows[placed][c] = n; rowOf[n.id] = placed;
      });
      var ry = top + HDR + 14;
      rows.forEach(function (r) {
        Object.keys(r).forEach(function (c) {
          var n = r[c];
          var size = c === 'tgw' ? 36 : (c === 'att' ? 18 : (c === 'door' || c === 'rt' ? 26 : 26));
          M.pos[n.id] = { kind: 'node', x: COLX[c], y: ry, s: size, col: c, row: r };
          var lt = fullLabel(n, c, model); if (lt && c !== 'att') M.pos[n.id].labW = Math.min(tw(lt), roomFor(M.pos[n.id]));
        });
        ry += ROW;
      });
      // VPC rows
      myVpcs.forEach(function (v) {
        var vt = ry - 8, cy = vt + 40, x = VX + 36;
        v.y0 = vt; v.y1 = vt + VPC_H; v.x0 = VX; v.attY = vt + VPC_H - 9;
        // members without subnet first (IGW sits on the left edge)
        var edgeLeft = [], loose = [];
        v.members.forEach(function (n) { (/igw|internet[_ -]?gateway/.test(low(n)) ? edgeLeft : loose).push(n); });
        edgeLeft.forEach(function (n, i) { M.pos[n.id] = { kind: 'node', x: VX, y: vt + 30 + i * 18, s: 22, col: 'edge' }; });
        var subs = v.subnets.slice().sort(function (p, q) {
          function rank(s) {
            if (s.members.some(function (n) { return M.roleOf[n.id] === 'jewel'; })) return 2;
            return s.pub ? 0 : 1;
          }
          return rank(p) - rank(q) || v.subnets.indexOf(p) - v.subnets.indexOf(q);
        });
        function place(n, xx) {
          var lab = labelText(n);
          M.pos[n.id] = { kind: 'node', x: xx + 14, y: cy, s: 24, col: 'vpc', label: lab, labW: lab ? Math.min(tw(lab, false), 96) : 0 };
          return 28 + (lab ? Math.min(tw(lab, false), 96) + 8 : 4);
        }
        subs.forEach(function (s) {
          if (s.members.some(function (n) { return M.roleOf[n.id] === 'jewel'; }) && x < JX - 40) x = JX - 40;
          var sx = x, xx = x + 16;
          s.members.forEach(function (n) { xx += place(n, xx); });
          var w = Math.max(xx - sx + 4, 70);
          s.x0 = sx; s.x1 = sx + w; s.y0 = vt + 20; s.y1 = vt + VPC_H - 6;
          x = sx + w + 10;
        });
        loose.forEach(function (n) { x += place(n, x); });
        v.x1 = Math.max(x + 4, VX + 210);
        M.boxes.push(v);
        ry += VPC_H + 14;
      });
      var bottom = ry - 6;
      M.acctBoxes.push({ id: a.id, a: a, x0: COAST + 6, y0: top, x1: 0, y1: bottom, fold: false });
      y = bottom + 10;
    });
    flushPending();
    // attachments bound to a VPC: on the attachment column, at the VPC's attachment row
    vpcOrder.forEach(function (v) {
      if (v.y0 == null) return;
      v.edgeMembers.forEach(function (n, i) { M.pos[n.id] = { kind: 'node', x: ATT, y: v.attY - i * 14, s: 18, col: 'att' }; });
    });
    // VPCs that belong to no drawn account still need a box: stack them at the end
    vpcOrder.forEach(function (v) { if (v.y0 == null && v.node) { M.warn.push('vpc without account ' + v.id); } });

    // ---- horizontal extent
    var right = JX + 96;
    M.boxes.forEach(function (v) { right = Math.max(right, v.x1 + 14); });
    M.nodes.forEach(function (n) { var p = M.pos[n.id]; if (p && p.col === 'jewel') right = Math.max(right, p.x + 100); });
    M.RAIL = right; M.ORG_X1 = right + 16;
    M.acctBoxes.forEach(function (b) { if (!b.fold) b.x1 = M.ORG_X1 - 6; });
    // stretch folded rows to the full width
    var foldRows = {};
    M.acctBoxes.forEach(function (b) { if (b.fold) (foldRows[b.y0] = foldRows[b.y0] || []).push(b); });
    Object.keys(foldRows).forEach(function (k) {
      var r = foldRows[k], w = (M.ORG_X1 - 6 - COAST - 6) / r.length;
      r.forEach(function (b, i) { b.x0 = COAST + 6 + i * w; b.x1 = COAST + 6 + (i + 1) * w - (i < r.length - 1 ? 8 : 0); });
    });
    M.ORG_Y0 = TOP; M.ORG_Y1 = y + 4;
    M.PX0 = M.ORG_X1 + 22; M.PX1 = M.PX0 + 290;
    M.W = M.PX1 + 14;

    // ---- the WWW globe and its regions (sized by footprint: area ∝ footprint)
    var gy = (M.ORG_Y0 + M.ORG_Y1) / 2;
    var gr = Math.max(230, (M.ORG_Y1 - M.ORG_Y0) * 0.36);
    var gx = COAST - 46 - gr;
    M.globe = { x: gx, y: gy, r: gr };
    function rim(yy) { var d = yy - gy; return gx + Math.sqrt(Math.max(gr * gr - d * d, 0)); }
    M.rim = rim;
    var K = 8;
    var regs = M.regions.map(function (r, i) {
      var tgt = null;
      (M.out[r.id] || []).concat(M.inn[r.id] || []).forEach(function (e) {
        var o = e.from === r.id ? e.to : e.from;
        if (!tgt && M.pos[o]) tgt = M.pos[o];
      });
      return { r: r, i: i, rad: Math.max(K * Math.sqrt(Math.max(r.footprint || 0, 0.25)), 5), want: tgt ? tgt.y : null };
    });
    var lastY = gy + gr * 0.2;
    regs.forEach(function (o) { if (o.want == null) { o.want = lastY; lastY += 30; } });
    regs.sort(function (p, q) { return p.want - q.want || p.i - q.i; });
    var prev = null;
    regs.forEach(function (o) {
      var yy = o.want;
      if (prev) yy = Math.max(yy, prev.y + prev.rad + o.rad + 8);
      o.y = yy; prev = o;
    });
    var yLo = gy - gr * 0.8, yHi = gy + gr * 0.8;
    if (regs.length) {
      var over = regs[regs.length - 1].y + regs[regs.length - 1].rad - yHi;
      if (over > 0) regs.forEach(function (o) { o.y -= over; });
      var under = yLo - (regs[0].y - regs[0].rad);
      for (var qi = 0; qi < regs.length && under > 0; qi++) {
        // push the top ones down again, keeping spacing
        var need = qi === 0 ? yLo + regs[0].rad : regs[qi - 1].y + regs[qi - 1].rad + regs[qi].rad + 8;
        if (regs[qi].y < need) regs[qi].y = need; else break;
      }
    }
    regs.forEach(function (o) {
      var named = !o.r.icon || o.rad < 9;
      var labW = named ? Math.min(tw(o.r.label || o.r.party, true), 130) + 8 : 0;
      var cx = rim(o.y) - o.rad * 0.35;
      if (cx < 14 + o.rad + labW) cx = 14 + o.rad + labW;
      M.pos[o.r.id] = { kind: 'region', x: cx, y: o.y, s: o.rad * 2, rad: o.rad, reg: o.r };
    });
    // on-prem: off the globe, opposite side of its VPN, reached without the internet
    if (M.onprem && M.onprem.id) {
      var tid = null;
      (M.out[M.onprem.id] || []).concat(M.inn[M.onprem.id] || []).forEach(function (e) {
        var o = e.from === M.onprem.id ? e.to : e.from; if (!tid && M.pos[o]) tid = o;
      });
      var oy = tid ? M.pos[tid].y : M.ORG_Y0 + 60;
      var ox = Math.min(DOOR - 110, Math.max(rim(oy) + 34, 70));
      // step clear of any globe region (and its label) at that height
      regs.forEach(function (o) {
        if (Math.abs(o.y - oy) < o.rad + 22 && Math.abs(M.pos[o.r.id].x - ox) < o.rad + 24) ox = Math.max(ox, M.pos[o.r.id].x + o.rad + 30);
      });
      ox = Math.min(ox, DOOR - 44);
      M.pos[M.onprem.id] = { kind: 'onprem', x: ox, y: oy, s: 30 };
    }
    // the globe body as an endpoint (`www`): anchors land on its rim at the height of the other end
    M.pos[M.globeId] = { kind: 'www', x: rim(gy) - 26, y: gy - gr * 0.3, rad: 10 };
    // accounts, OUs and the root as decision-lens targets
    M.acctBoxes.forEach(function (b) { M.pos[b.id] = { kind: 'box', frame: true, x: b.x0, y: (b.y0 + b.y1) / 2, x0: b.x0, y0: b.y0, x1: b.x1, y1: b.y1, s: 0 }; });
    M.ouRows.forEach(function (r) { M.pos[r.ou.id] = { kind: 'box', frame: true, x: COAST + 6, y: r.y, x0: COAST + 6, y0: r.y - 10, x1: M.ORG_X1 - 6, y1: r.y + 8, s: 0 }; });
    if (rootId) M.pos[rootId] = { kind: 'box', frame: true, x: COAST + 6, y: M.rootRowY, x0: COAST + 6, y0: M.rootRowY - 10, x1: M.ORG_X1 - 6, y1: M.rootRowY + 8, s: 0 };
    // containers as edge endpoints
    M.boxes.forEach(function (v) {
      if (v.node) M.pos[v.node.id] = { kind: 'box', x: v.x0, y: (v.y0 + v.y1) / 2, x0: v.x0, y0: v.y0, x1: v.x1, y1: v.y1, s: 0, vpc: v };
      v.subnets.forEach(function (s) {
        if (s.node && s.x0 != null) M.pos[s.node.id] = { kind: 'box', x: s.x0, y: (s.y0 + s.y1) / 2, x0: s.x0, y0: s.y0, x1: s.x1, y1: s.y1, s: 0 };
      });
    });
    M.H = M.ORG_Y1 + 20;
    return M;
  }

  function fullLabel(n, c, model) {
    var lab = labelText(n);
    if (!lab) return '';
    if ((c === 'door' || c === 'jewel' || c === 'land') && n.plane === 'identity' && n.account) lab += ' · ' + acctName(model, n.account);
    return lab;
  }
  function roomFor(p) {
    var next = 1e9;
    Object.keys(p.row || {}).forEach(function (c) { var x = COLX[c]; if (x > p.x + 1 && x < next) next = x; });
    return Math.max(Math.min(next - 20, p.x + 240) - (p.x + p.s / 2 + 5), 30);
  }
  function labelText(n) {
    var r = (n.type || '').toLowerCase();
    if (/attach|transit|tgw|route[_ -]?table|igw|internet[_ -]?gateway/.test(r)) return '';
    return n.short || n.name || n.id;
  }

  // ================================================================== edge routing (orthogonal, lanes)
  function router(M) {
    var corr = [
      { k: 'out', x0: COAST - 36, x1: COAST - 8 },
      { k: 'door', x0: DOOR + 22, x1: RTX - 18 },
      { k: 'att', x0: TRUNK + 14, x1: ATT - 12 },
      { k: 'land', x0: VX + 14, x1: VX + 30 },
      { k: 'jewel', x0: JX - 36, x1: JX - 20 },
      { k: 'rail', x0: M.RAIL - 14, x1: M.RAIL - 2 }
    ];
    var lanes = {}, rowsUsed = {}, detours = {};
    function lane(c, key) {
      var L = lanes[c.k] = lanes[c.k] || { keys: {}, n: 0 };
      if (L.keys[key] == null) L.keys[key] = L.n++;
      var span = Math.max(c.x1 - c.x0, 4), i = L.keys[key];
      return c.x1 - ((i * 5) % span);
    }
    function anchor(id, tx, ty, other) {
      var p = M.pos[id];
      if (!p) return null;
      if (p.kind === 'www') {
        var G = M.globe, yy0 = Math.min(Math.max(ty, G.y - G.r * 0.92), G.y + G.r * 0.92);
        return { x: M.rim(yy0), y: yy0 };
      }
      if (p.kind === 'region') {
        var dir = tx >= p.x ? 1 : -1;
        return { x: p.x + dir * p.rad, y: p.y };
      }
      if (p.kind === 'box') {
        var yy = Math.min(Math.max(ty, p.y0 + 10), p.y1 - 8);
        if (other && other.col === 'att') yy = other.y;
        if (tx < p.x0) return { x: p.x0, y: yy };
        if (tx > p.x1) return { x: p.x1, y: yy };
        return { x: Math.min(Math.max(tx, p.x0 + 20), p.x1 - 10), y: ty < p.y0 ? p.y0 : p.y1 };
      }
      var h = (p.s || 24) / 2 + 1;
      if (tx > p.x + 3 && p.labW && (p.lab_ok !== false)) return { x: p.x + h + 6 + p.labW, y: p.y };
      if (Math.abs(tx - p.x) > 3) return { x: p.x + (tx > p.x ? h : -h), y: p.y };
      return { x: p.x, y: p.y + (ty > p.y ? h : -h) };
    }
    return function route(e) {
      var a = M.pos[e.from], b = M.pos[e.to];
      if (!a || !b) return null;
      var pts;
      if (e.kind === 'tgw_attachment' && (a.col === 'tgw' || b.col === 'tgw')) {
        var t = a.col === 'tgw' ? a : b, o = a.col === 'tgw' ? b : a, oid = a.col === 'tgw' ? e.to : e.from;
        var start = anchor(oid, TRUNK, o.y, t);
        if (Math.abs(start.y - t.y) < 1) pts = [start, { x: t.x + (start.x < t.x ? -19 : 19), y: t.y }];
        else pts = [start, { x: TRUNK, y: start.y }, { x: TRUNK, y: t.y + (start.y > t.y ? 19 : -19) }];
        if (t === a) pts.reverse();
        return pts;
      }
      var pa = anchor(e.from, b.x, b.y, b), pb = anchor(e.to, a.x, a.y, a);
      if (!pa || !pb) return null;
      if (Math.abs(pa.y - pb.y) < 1) {
        var yk = Math.round(pa.y), x0 = Math.min(pa.x, pb.x), x1 = Math.max(pa.x, pb.x);
        var occ = rowsUsed[yk] = rowsUsed[yk] || [];
        var clash = occ.some(function (iv) { return iv[0] < x1 - 2 && iv[1] > x0 + 2; });
        if (!clash || a.kind !== 'node' || b.kind !== 'node') { occ.push([x0, x1]); return [pa, pb]; }
        // the row is taken between these two: detour below both icons
        var k2 = (detours[yk] = (detours[yk] || 0) + 1);
        var dy = Math.max(a.s, b.s) / 2 + 4 + 5 * k2;
        return [{ x: a.x, y: a.y + a.s / 2 + 1 }, { x: a.x, y: pa.y + dy }, { x: b.x, y: pa.y + dy }, { x: b.x, y: b.y + b.s / 2 + 1 }];
      }
      if (Math.abs(pa.x - pb.x) < 1) return [pa, pb];
      var lo = Math.min(pa.x, pb.x), hi = Math.max(pa.x, pb.x), toRight = pb.x > pa.x;
      var cands = corr.filter(function (c) { return c.x0 > lo + 4 && c.x1 < hi - 4; });
      var c = cands.length ? (toRight ? cands[cands.length - 1] : cands[0]) : null;
      var key = e.from + '|' + e.kind;
      if (!c && hi - lo >= 8) { var mx = Math.round((lo + hi) / 2); return [pa, { x: mx, y: pa.y }, { x: mx, y: pb.y }, pb]; }
      if (!c) {
        // same column: loop out to the right through the nearest corridor beyond both
        var beyond = corr.filter(function (k) { return k.x0 > hi + 6; });
        c = beyond.length ? beyond[0] : corr[corr.length - 1];
        var lx0 = lane(c, key);
        if (pa.x < lx0 && pb.x < lx0) {
          var a2 = anchor(e.from, 1e6, pa.y, b), b2 = anchor(e.to, 1e6, pb.y, a);
          if (a2 && b2 && M.pos[e.from].kind !== 'box' && M.pos[e.to].kind !== 'box') { pa = a2; pb = b2; }
        }
        return [pa, { x: lx0, y: pa.y }, { x: lx0, y: pb.y }, pb];
      }
      var lx = lane(c, key);
      return [pa, { x: lx, y: pa.y }, { x: lx, y: pb.y }, pb];
    };
  }

  // ================================================================== drawing helpers
  function use(key, cx, cy, size, cls) {
    var x = f(cx - size / 2), y = f(cy - size / 2);
    var has = typeof document !== 'undefined' && document.getElementById('ic-' + key);
    if (!has) {
      return '<rect x="' + x + '" y="' + y + '" width="' + size + '" height="' + size + '" rx="5" class="ex-fallback"/>' +
        '<text x="' + f(cx) + '" y="' + f(cy + 4) + '" class="ex-m" text-anchor="middle">' + esc((key || '?').slice(0, 2)) + '</text>';
    }
    return '<use href="#ic-' + esc(key) + '" x="' + x + '" y="' + y + '" width="' + size + '" height="' + size + '"' +
      (cls ? ' class="' + cls + '"' : '') + '/>';
  }
  function sevGlyph(sev, cx, cy, r) {
    r = r || 6;
    if (sev === 'critical') return '<polygon class="ex-sev ex-sev-c" points="' + f(cx) + ',' + f(cy - r) + ' ' + f(cx + r) + ',' + f(cy) + ' ' + f(cx) + ',' + f(cy + r) + ' ' + f(cx - r) + ',' + f(cy) + '"/>';
    if (sev === 'high') return '<circle class="ex-sev ex-sev-h" cx="' + f(cx) + '" cy="' + f(cy) + '" r="' + f(r * 0.82) + '"/>';
    if (sev === 'medium') return '<polygon class="ex-sev ex-sev-m" points="' + f(cx) + ',' + f(cy - r) + ' ' + f(cx + r) + ',' + f(cy + r * 0.75) + ' ' + f(cx - r) + ',' + f(cy + r * 0.75) + '"/>';
    return '<rect class="ex-sev ex-sev-l" x="' + f(cx - r * 0.7) + '" y="' + f(cy - r * 0.7) + '" width="' + f(r * 1.4) + '" height="' + f(r * 1.4) + '"/>';
  }
  var RECON_T = { OURS: 'OURS', NAMED: 'NAMED', VENDOR: 'VENDOR (catalog)', CLOUD_RANGE: 'CLOUD RANGE', SPECIAL: 'PRIVATE/SPECIAL', UNIDENTIFIED: 'UNIDENTIFIED' };
  function reconChip(cls, cx, cy) {
    var g = '';
    if (cls === 'OURS') g = '<rect x="' + f(cx - 3) + '" y="' + f(cy - 3) + '" width="6" height="6" class="ex-f-paper"/>';
    else if (cls === 'NAMED') g = '<polygon points="' + f(cx) + ',' + f(cy - 4) + ' ' + f(cx + 4) + ',' + f(cy) + ' ' + f(cx) + ',' + f(cy + 4) + ' ' + f(cx - 4) + ',' + f(cy) + '" class="ex-f-ink"/>';
    else if (cls === 'VENDOR') g = '<circle cx="' + f(cx) + '" cy="' + f(cy) + '" r="3.4" class="ex-f-acc"/>';
    else if (cls === 'CLOUD_RANGE') g = '<polygon points="' + f(cx) + ',' + f(cy - 4) + ' ' + f(cx + 4) + ',' + f(cy + 3) + ' ' + f(cx - 4) + ',' + f(cy + 3) + '" class="ex-f-ink"/>';
    else if (cls === 'SPECIAL') g = '<circle cx="' + f(cx) + '" cy="' + f(cy) + '" r="3.2" class="ex-o-mut"/>';
    else g = '<circle cx="' + f(cx) + '" cy="' + f(cy) + '" r="3.6" class="ex-f-hot"/>';
    return '<g class="ex-chip"><title>' + esc(RECON_T[cls] || cls) + '</title><rect x="' + f(cx - 7) + '" y="' + f(cy - 6.5) +
      '" width="14" height="13" rx="3" class="ex-rb ex-rb-' + esc(String(cls).toLowerCase()) + '"/>' + g + '</g>';
  }
  function lensGlyph(state, x, y, r) {
    r = r || 7;
    var c = '<circle cx="' + f(x) + '" cy="' + f(y) + '" r="' + r + '" class="ex-lens ex-lens-' + state + '"/>';
    if (state === 'satisfies') return c + '<path d="M' + f(x - r * .45) + ',' + f(y) + ' l' + f(r * .32) + ',' + f(r * .38) + ' l' + f(r * .6) + ',-' + f(r * .75) + '" class="ex-lens-g"/>';
    if (state === 'does_not') return c + '<path d="M' + f(x - r * .4) + ',' + f(y - r * .4) + ' l' + f(r * .8) + ',' + f(r * .8) + ' M' + f(x + r * .4) + ',' + f(y - r * .4) + ' l-' + f(r * .8) + ',' + f(r * .8) + '" class="ex-lens-g"/>';
    if (state === 'unknown') return c + '<text x="' + f(x) + '" y="' + f(y + 3.8) + '" text-anchor="middle" class="ex-lens-q">?</text>';
    return c + '<path d="M' + f(x - r * .55) + ',' + f(y) + ' H' + f(x + r * .55) + '" class="ex-lens-g"/>';
  }
  var LENS_T = { satisfies: 'satisfies the condition', does_not: 'does not satisfy', unknown: 'unknown (data missing)', not_bound: 'not bound by this condition' };
  function endMark(k, p, q) {
    var mk = MARK[k];
    if (!mk) return '';
    var ang = Math.atan2(q.y - p.y, q.x - p.x) * 180 / Math.PI;
    var tr = ' transform="translate(' + f(q.x) + ',' + f(q.y) + ') rotate(' + f(ang) + ')"';
    if (mk === 'arrow') return '<path d="M0,0 L-8,-4 L-8,4 z"' + tr + ' class="ex-cf-' + k + '"/>';
    if (mk === 'open') return '<path d="M-8,-4.5 L0,0 L-8,4.5"' + tr + ' class="ex-c-' + k + ' ex-nodash"/>';
    if (mk === 'diamond') return '<path d="M0,0 L-5,-4 L-10,0 L-5,4 z"' + tr + ' class="ex-cf-' + k + '"/>';
    if (mk === 'circle') return '<circle cx="' + f(q.x) + '" cy="' + f(q.y) + '" r="3.2" class="ex-cf-' + k + ' ex-cdot"/>';
    if (mk === 'bar') return '<path d="M0,-6 L0,6"' + tr + ' class="ex-e-bar"/>';
    if (mk === 'dot') return '<circle cx="' + f(q.x) + '" cy="' + f(q.y) + '" r="3.4" class="ex-cf-' + k + ' ex-cdot"/>';
    return '';
  }
  function polyD(pts) { return 'M' + pts.map(function (p) { return f(p.x) + ',' + f(p.y); }).join(' L'); }

  // ================================================================== render
  function render(model, M) {
    var o = [];
    var W = M.W, H = M.H;
    var idx = { findingsByNode: {}, pathsByNode: {}, pathsByEdge: {} };
    (model.findings || []).forEach(function (fd) { (idx.findingsByNode[fd.node] = idx.findingsByNode[fd.node] || []).push(fd); });
    (model.paths || []).forEach(function (p) {
      (p.steps || []).forEach(function (s) { (idx.pathsByNode[s] = idx.pathsByNode[s] || []).push(p); });
      (p.edges || []).forEach(function (s) { (idx.pathsByEdge[s] = idx.pathsByEdge[s] || []).push(p); });
    });
    M.idx = idx;
    var ranked = (model.paths || []).slice().sort(function (a, b) {
      return (SEV_RANK[a.severity] - SEV_RANK[b.severity]) || ((a.steps || []).length - (b.steps || []).length) ||
        model.paths.indexOf(a) - model.paths.indexOf(b);
    });
    M.ranked = ranked;

    o.push('<defs><radialGradient id="ex-www-g" cx="40%" cy="35%" r="70%"><stop offset="0" class="ex-w0"/><stop offset="1" class="ex-w1"/></radialGradient>' +
      '<radialGradient id="ex-reg-g" cx="35%" cy="30%" r="75%"><stop offset="0" class="ex-g0"/><stop offset="1" class="ex-g1"/></radialGradient></defs>');
    o.push('<rect x="0" y="0" width="' + W + '" height="' + H + '" class="ex-bg" data-bg="1"/>');

    // ---- header: plain words, decision bar, layer tokens, column heads
    var crit = ranked.filter(function (p) { return p.severity === 'critical' || p.severity === 'high'; }).slice(0, 3);
    var words = crit.map(function (p) { return shortStory(p); }).join(' · ');
    var px = 16 + tw('IN PLAIN WORDS', 'cap') + 12;
    o.push('<g class="ex-plain" data-layer="findings"><text x="16" y="24" class="ex-cap">IN PLAIN WORDS</text>' +
      (crit.length ? sevGlyph(crit[0].severity, px + 6, 20, 6) : '') +
      '<text x="' + f(px + 18) + '" y="24" class="ex-t">' + esc(clip(words || 'no attack paths in this scan', M.ORG_X1 - px - 30, false)) + '</text></g>');
    o.push('<g class="ex-decbar" id="ex-decbar"></g>');
    o.push('<g class="ex-tokens" id="ex-tokens">');
    var tx = 16;
    o.push('<text x="16" y="50" class="ex-cap">LAYERS</text>');
    tx = 16 + tw('LAYERS', 'cap') + 10;
    TOKENS.forEach(function (t) {
      var w = tw(t, true) + 14;
      o.push('<g class="ex-tok" data-tok="' + t + '" tabindex="0" role="switch" aria-label="layer ' + t + '"><rect x="' + f(tx) + '" y="38" width="' + f(w) + '" height="17" rx="8.5" class="ex-tok-r"/>' +
        '<text x="' + f(tx + w / 2) + '" y="50.5" text-anchor="middle" class="ex-tok-t">' + t + '</text></g>');
      tx += w + 5;
    });
    o.push('<text x="' + f(tx + 8) + '" y="50" class="ex-mm" id="ex-preset-name"></text>');
    o.push('</g>');
    o.push('<line x1="0" y1="64" x2="' + W + '" y2="64" class="ex-hair"/>');
    [['0', 'OUTSIDE', 120], ['1', 'DOORS', DOOR], ['2', 'TRANSIT', TRUNK], ['3', 'LANDING', (VX + JX) / 2], ['4', 'JEWELS', JX + 20]]
      .forEach(function (c) {
        o.push('<text x="' + f(c[2]) + '" y="80" text-anchor="middle" class="ex-cap"><tspan class="ex-sound">' + c[0] + '</tspan>  ' + c[1] + '</text>');
      });

    // ---- globe (outside network)
    var G = M.globe;
    o.push('<g data-layer="' + lay((model.globe && model.globe.layers) || ['outside', 'network']) + '" class="ex-globe" data-rid="' + esc(M.globeId) + '" tabindex="0" role="button" aria-label="Internet (WWW)"><title>' + esc(((model.globe && model.globe.label) || 'WWW, the public internet') + ' · every IGW and NAT reaches it') + '</title>' +
      '<circle cx="' + f(G.x) + '" cy="' + f(G.y) + '" r="' + f(G.r) + '" fill="url(#ex-www-g)" class="ex-www"/>');
    [0.33, 0.66].forEach(function (k) { o.push('<ellipse cx="' + f(G.x) + '" cy="' + f(G.y) + '" rx="' + f(G.r * k) + '" ry="' + f(G.r) + '" class="ex-www-m"/>'); });
    [-0.5, 0, 0.5].forEach(function (k) {
      var dy = G.r * k, hw = Math.sqrt(G.r * G.r - dy * dy);
      o.push('<path d="M' + f(G.x - hw) + ',' + f(G.y + dy) + ' H' + f(G.x + hw) + '" class="ex-www-m"/>');
    });
    var wy = G.y + G.r * 0.62;
    o.push('<text x="' + f(Math.max(M.rim(wy) - 70, 30)) + '" y="' + f(wy) + '" class="ex-www-t" text-anchor="middle">WWW</text></g>');

    // ---- organization frame, OU rows, accounts
    var org = model.org || {};
    o.push('<g data-layer="accounts" class="ex-org"><rect x="' + COAST + '" y="' + M.ORG_Y0 + '" width="' + f(M.ORG_X1 - COAST) + '" height="' + f(M.ORG_Y1 - M.ORG_Y0) + '" rx="3" class="ex-cloud"/>' +
      use('organization', COAST + 10, M.ORG_Y0 + 10, 20) +
      '<text x="' + (COAST + 26) + '" y="' + (M.ORG_Y0 + 14) + '" class="ex-cap-ink">' + esc(org.root ? org.root.id : '') + '</text></g>');
    function chips(x, y, pols, missing) {
      var s = '';
      (pols || []).forEach(function (p) {
        if (/^FullAWSAccess$|^RCPFullAWSAccess$/i.test(p.name)) return;
        var w = tw(p.name, true) + 12;
        s += '<g><title>' + esc(p.kind.toUpperCase() + ' ' + p.name + ' · ' + p.effect + (p.summary ? ' · ' + p.summary : '')) + '</title>' +
          '<rect x="' + f(x) + '" y="' + f(y - 11) + '" width="' + f(w) + '" height="15" rx="3" class="ex-scp ex-scp-' + esc(p.kind) + '"/>' +
          '<text x="' + f(x + 6) + '" y="' + f(y) + '" class="ex-m">' + esc(p.name) + '</text></g>';
        x += w + 5;
      });
      (missing || []).forEach(function (m) {
        var w = tw('no ' + m, true) + 12;
        s += '<g><title>' + esc('missing guardrail: ' + m) + '</title><rect x="' + f(x) + '" y="' + f(y - 11) + '" width="' + f(w) + '" height="15" rx="3" class="ex-scp-miss"/>' +
          '<text x="' + f(x + 6) + '" y="' + f(y) + '" class="ex-mh">' + esc('no ' + m) + '</text></g>';
        x += w + 5;
      });
      return { s: s, x: x };
    }
    if (org.root) {
      var rc = chips(COAST + 27 + tw('ROOT', 'cap') + 8, M.rootRowY + 4, org.root.policies, org.root.missing);
      o.push('<g data-layer="accounts" class="ex-ou" data-ou="' + esc(org.root.id) + '" tabindex="0" role="button" aria-label="organization root">' +
        use('ou', COAST + 15, M.rootRowY, 14) + '<text x="' + (COAST + 27) + '" y="' + (M.rootRowY + 4) + '" class="ex-cap">ROOT</text>' + rc.s + '</g>');
    }
    M.ouRows.forEach(function (r) {
      var nm = (r.ou.name || r.ou.id).toUpperCase() + ' OU';
      var c = chips(COAST + 27 + tw(nm, 'cap') + 8, r.y + 4, r.ou.policies, r.ou.missing);
      var fnd = (M.idx.findingsByNode[r.ou.id] || [])[0];
      o.push('<g data-layer="accounts" class="ex-ou" data-ou="' + esc(r.ou.id) + '" tabindex="0" role="button" aria-label="' + esc(nm) + '">' +
        '<title>' + esc(nm + ((r.ou.policies || []).length ? ' · ' + r.ou.policies.map(function (p) { return p.kind + ' ' + p.name; }).join(', ') : ' · no policies')) + '</title>' +
        use('ou', COAST + 15, r.y, 14) + '<text x="' + (COAST + 27) + '" y="' + (r.y + 4) + '" class="ex-cap">' + esc(nm) + '</text>' + c.s + '</g>');
      if (fnd) o.push('<g data-layer="accounts findings">' + sevGlyph(fnd.severity, c.x + 6, r.y, 6) + '</g>');
    });
    M.acctBoxes.forEach(function (b) {
      var a = b.a, mg = a.is_management;
      var ttl = a.name + ' · ' + a.id + (mg ? ' · management: SCPs never apply here' : '');
      o.push('<g data-layer="accounts" class="ex-acct" data-acct="' + esc(a.id) + '" tabindex="0" role="button" aria-label="account ' + esc(a.name) + '"><title>' + esc(ttl) + '</title>' +
        '<rect x="' + f(b.x0) + '" y="' + f(b.y0) + '" width="' + f(b.x1 - b.x0) + '" height="' + f(b.y1 - b.y0) + '" rx="4" class="' + (b.fold ? 'ex-acct-fold' : 'ex-acct-r') + '"/>' +
        use(mg ? 'management-account' : 'account-group', b.x0 + 9, b.y0 + 9, 18) +
        '<text x="' + f(b.x0 + 24) + '" y="' + f(b.y0 + 13) + '" class="ex-cap-ink">' + esc(clip(String(a.name).toUpperCase(), b.x1 - b.x0 - 40, false)) + '</text>' +
        (mg ? '<rect x="' + f(b.x0 + 34 + tw(a.name.toUpperCase(), 'cap')) + '" y="' + f(b.y0 + 2) + '" width="' + f(tw('SCP-exempt', true) + 12) + '" height="15" rx="3" class="ex-scp-inh"/><text x="' + f(b.x0 + 40 + tw(a.name.toUpperCase(), 'cap')) + '" y="' + f(b.y0 + 13) + '" class="ex-mm">SCP-exempt</text>' : '') +
        '</g>');
      var fnd = (M.idx.findingsByNode[a.id] || [])[0];
      if (fnd) o.push('<g data-layer="accounts findings">' + sevGlyph(fnd.severity, b.x1 - 12, b.y0 + 10, 6) + '</g>');
    });

    // ---- VPC and subnet boxes (network)
    M.boxes.forEach(function (v) {
      var n = v.node, L = n ? n.layers : ['network'];
      var dashed = n && ((n.attrs && (n.attrs.unused || n.attrs.no_route || n.attrs.bypassed || /bypass|no route|unused/i.test(n.attrs.status || ''))) ||
        v.edgeMembers.some(function (a) { return (M.out[a.id] || []).concat(M.inn[a.id] || []).some(function (e) { return e.unused && e.kind === 'tgw_attachment'; }); }));
      var nm = v.name;
      o.push('<g data-layer="' + lay(L) + '" class="ex-vpc"' + (n ? ' data-id="' + esc(n.id) + '"' : '') + '><title>' + esc('VPC ' + nm + (v.cidr ? ' ' + v.cidr : '')) + '</title>' +
        '<rect x="' + f(v.x0) + '" y="' + f(v.y0) + '" width="' + f(v.x1 - v.x0) + '" height="' + f(v.y1 - v.y0) + '" rx="4" class="' + (dashed ? 'ex-vpc-off' : 'ex-vpc-r') + '"/>' +
        use('vpc-group', v.x0 + 8, v.y0 + 8, 16) + '<text x="' + f(v.x0 + 21) + '" y="' + f(v.y0 + 12) + '" class="ex-nmb">' + esc(nm) + '</text></g>');
      if (v.cidr) o.push('<text data-layer="' + lay(uniq(L.concat(['detail']))) + '" x="' + f(v.x1 - 4) + '" y="' + f(v.y0 - 4) + '" text-anchor="end" class="ex-mm ex-halo">' + esc(v.cidr) + '</text>');
      v.subnets.forEach(function (s) {
        if (s.x0 == null) return;
        var SL = s.node ? s.node.layers : L;
        o.push('<g data-layer="' + lay(SL) + '" class="ex-sub"' + (s.node ? ' data-id="' + esc(s.node.id) + '"' : '') + '><title>' + esc((s.pub ? 'public' : 'private') + ' subnet ' + s.name + (s.node && s.node.cidr ? ' ' + s.node.cidr : '')) + '</title>' +
          '<rect x="' + f(s.x0) + '" y="' + f(s.y0) + '" width="' + f(s.x1 - s.x0) + '" height="' + f(s.y1 - s.y0) + '" rx="3" class="' + (s.pub ? 'ex-subpub' : 'ex-subpri') + '"/>' +
          use(s.pub ? 'public-subnet' : 'private-subnet', s.x0 + 6.5, s.y0 + 6.5, 13) + '</g>');
      });
    });

    // ---- edges
    var route = router(M);
    var edges = M.edges.filter(function (e) { return KIND[e.kind] && !M.frames[e.from] && !M.frames[e.to]; }).slice();
    edges.sort(function (a, b) { return KIND_ORDER.indexOf(a.kind) - KIND_ORDER.indexOf(b.kind) || M.edges.indexOf(a) - M.edges.indexOf(b); });
    var drawn = [], placedLabels = [];
    edges.forEach(function (e) {
      var pts = route(e);
      if (!pts || pts.length < 2) { M.warn.push('unroutable edge ' + e.id); return; }
      drawn.push({ e: e, pts: pts });
    });
    M.edgePts = {};
    var segs = drawn.map(function (d) {
      var s = [];
      for (var i = 0; i < d.pts.length - 1; i++) s.push([d.pts[i], d.pts[i + 1]]);
      return s;
    });
    drawn.forEach(function (d, i) {
      var e = d.e, k = KIND[e.kind], pts = d.pts;
      if (e.tunnel > 1) { var off = (e.tunnel - 1) * 5; pts = d.pts = pts.map(function (q) { return { x: q.x, y: q.y + off }; }); }
      M.edgePts[e.id] = pts;
      var L = e.layers || [];
      var dd = polyD(pts);
      var ttl = (e.label ? e.label + ' · ' : '') + e.kind.replace(/_/g, ' ') + ' · ' + nameOf(model, M, e.from) + ' → ' + nameOf(model, M, e.to) +
        (e.gate ? ' · gate ' + e.gate.state + (e.gate.text ? ': ' + e.gate.text : '') : '');
      var s = '<g data-layer="' + lay(L) + '" class="ex-edge' + (e.unused ? ' ex-unused' : '') + '" data-eid="' + esc(e.id) + '"><title>' + esc(ttl) + '</title>' +
        '<path d="' + dd + '" class="ex-hit"/>' + '<path d="' + dd + '" class="ex-c-' + k + '"/>';
      if (k !== 'assoc') s += '<circle cx="' + f(pts[0].x) + '" cy="' + f(pts[0].y) + '" r="2.6" class="ex-cf-' + k + ' ex-cdot"/>';
      s += endMark(k, pts[pts.length - 2], pts[pts.length - 1]);
      // bridges: where this edge crosses an earlier one at a right angle, cut a gap in the earlier line
      if (k !== 'att' && k !== 'assoc') {
        for (var j = 0; j < i; j++) {
          segs[i].forEach(function (sa) {
            segs[j].forEach(function (sb) {
              var X = cross(sa, sb);
              if (!X) return;
              var hz = Math.abs(sa[0].y - sa[1].y) < 0.5;
              var p1 = hz ? { x: X.x - 6, y: X.y } : { x: X.x, y: X.y - 6 }, p2 = hz ? { x: X.x + 6, y: X.y } : { x: X.x, y: X.y + 6 };
              s += '<path d="M' + f(p1.x) + ',' + f(p1.y) + ' L' + f(p2.x) + ',' + f(p2.y) + '" class="ex-bridge"/>' +
                '<path d="M' + f(p1.x) + ',' + f(p1.y) + ' L' + f(p2.x) + ',' + f(p2.y) + '" class="ex-c-' + k + ' ex-nodash"/>';
            });
          });
        }
      }
      s += '</g>';
      o.push(s);
      // detail label: only the routing fact (a CIDR or a port), so the network preset stays readable
      var lab = e.unused ? 'no route uses it' : briefLabel(e);
      if (lab && (e.unused || (k !== 'assoc' && k !== 'dns'))) {
        var lp = labelSpot(pts), lw = tw(clip(lab, 120, true), true);
        var hit = placedLabels.some(function (q) { return Math.abs(q.y - lp.y) < 11 && lp.x < q.x + q.w + 4 && q.x < lp.x + lw + 4; });
        if (hit) { lp = { x: pts[pts.length - 1].x - lw - 12, y: pts[pts.length - 1].y - 5 }; hit = placedLabels.some(function (q) { return Math.abs(q.y - lp.y) < 11 && lp.x < q.x + q.w + 4 && q.x < lp.x + lw + 4; }); }
        if (hit) return;
        placedLabels.push({ x: lp.x, y: lp.y, w: lw });
        o.push('<text data-layer="' + lay(uniq(L.concat(['detail']))) + '" x="' + f(lp.x) + '" y="' + f(lp.y) + '" class="ex-mm ex-halo">' + esc(clip(lab, 120, true)) + '</text>');
      }
    });

    // ---- globe regions
    M.regions.forEach(function (r) {
      var p = M.pos[r.id]; if (!p) return;
      var rimc = String(r.recon_class || 'SPECIAL').toLowerCase();
      var off = r.connector === 'later';
      o.push('<g data-layer="' + lay(r.layers) + '" class="ex-reg' + (off ? ' ex-reg-off' : '') + '" data-rid="' + esc(r.id) + '" tabindex="0" role="button" aria-label="' + esc(r.label || r.party) + '">' +
        '<title>' + esc((r.label || r.party) + ' · ' + (RECON_T[r.recon_class] || r.recon_class) + ' · scanned footprint ' + r.footprint + (off ? ' · connector later' : '')) + '</title>' +
        '<circle cx="' + f(p.x) + '" cy="' + f(p.y) + '" r="' + f(p.rad) + '" fill="url(#ex-reg-g)" class="ex-sph ex-sph-' + esc(rimc) + '"/>' +
        (r.icon ? (p.rad >= 7 ? '<circle cx="' + f(p.x) + '" cy="' + f(p.y) + '" r="' + f(p.rad * 0.7) + '" class="ex-tile"/>' + use(r.icon, p.x, p.y, Math.max(p.rad * 1.25, 10), 'ex-logo') : '') : '<circle cx="' + f(p.x) + '" cy="' + f(p.y) + '" r="2.6" class="ex-f-ink"/>'));
      var showName = !r.icon || p.rad < 9;
      if (showName) o.push('<text x="' + f(p.x - p.rad - 5) + '" y="' + f(p.y + 4) + '" text-anchor="end" class="ex-m ex-halo">' + esc(clip(r.label || r.party, 130, true)) + '</text>');
      if (r.connector === 'available') o.push('<circle cx="' + f(p.x) + '" cy="' + f(p.y) + '" r="' + f(p.rad + 5) + '" class="ex-portal"><title>open context: a connector can scan this party (mock-up)</title></circle>');
      if (off) o.push('<text x="' + f(p.x - p.rad - 5) + '" y="' + f(p.y + (showName ? 17 : 4)) + '" text-anchor="end" class="ex-ti ex-halo">connector later</text>');
      o.push('</g>');
      o.push('<g data-layer="' + lay(uniq((r.layers || []).concat(['recon']))) + '">' + reconChip(r.recon_class, p.x + p.rad * 0.75 + 2, p.y + p.rad * 0.75 + 2) + '</g>');
      var fr = (M.idx.findingsByNode[r.id] || [])[0];
      if (fr) o.push('<g data-layer="' + lay(uniq((r.layers || []).concat(['findings']))) + '"><title>' + esc(fr.id + ' · ' + fr.title) + '</title>' + sevGlyph(fr.severity, p.x + p.rad * 0.72, p.y - p.rad * 0.72, 6) + '</g>');
    });
    if (M.onprem && M.pos[M.onprem.id]) {
      var op = M.pos[M.onprem.id], on = M.onprem;
      o.push('<g data-layer="' + lay(on.layers || ['outside', 'network']) + '" class="ex-node" data-oid="' + esc(on.id) + '" tabindex="0" role="button" aria-label="' + esc(on.name) + '"><title>' + esc(on.name + ' · ' + (on.cidrs || []).join(', ') + ' · on-prem, reached over VPN, not the internet') + '</title>' +
        '<rect x="' + f(op.x - 15) + '" y="' + f(op.y - 15) + '" width="30" height="30" rx="4" class="ex-acct-r"/>' + use(on.icon || 'datacenter-group', op.x - 7, op.y - 7, 16) +
        '<text x="' + f(op.x) + '" y="' + f(op.y + 30) + '" text-anchor="middle" class="ex-m ex-halo">' + esc(on.name) + '</text></g>');
      if (on.recon_class) o.push('<g data-layer="' + lay(uniq((on.layers || ['outside', 'network']).concat(['recon']))) + '">' + reconChip(on.recon_class, op.x + 17, op.y + 13) + '</g>');
      var fo = (M.idx.findingsByNode[on.id] || [])[0];
      if (fo) o.push('<g data-layer="' + lay(uniq((on.layers || ['outside', 'network']).concat(['findings']))) + '"><title>' + esc(fo.id + ' · ' + fo.title) + '</title>' + sevGlyph(fo.severity, op.x + 15, op.y - 15, 6) + '</g>');
    }

    // ---- nodes
    var order = M.nodes.filter(function (n) { return M.pos[n.id] && M.pos[n.id].kind === 'node'; });
    order.sort(function (a, b) { var p = M.pos[a.id], q = M.pos[b.id]; return p.y - q.y || p.x - q.x; });
    order.forEach(function (n) {
      var p = M.pos[n.id], L = n.layers || [];
      var ttl = n.name + ' · ' + n.type + (n.account ? ' · ' + acctName(model, n.account) : '') + (n.cidr ? ' · ' + n.cidr : '');
      var s = '<g data-layer="' + lay(L) + '" class="ex-node" data-id="' + esc(n.id) + '" tabindex="0" role="button" aria-label="' + esc(n.name + ', ' + n.type) + '">' +
        '<title>' + esc(ttl) + '</title>';
      if (p.col === 'tgw') s += '<circle cx="' + f(p.x) + '" cy="' + f(p.y) + '" r="' + f(p.s / 2 + 6) + '" class="ex-choke"/>';
      s += '<rect x="' + f(p.x - p.s / 2 - 3) + '" y="' + f(p.y - p.s / 2 - 3) + '" width="' + f(p.s + 6) + '" height="' + f(p.s + 6) + '" rx="6" class="ex-node-bg"/>';
      s += use(n.icon, p.x, p.y, p.s);
      var lab = p.label != null ? p.label : labelText(n);
      if (lab && p.col !== 'att') {
        var room = p.col === 'vpc' ? 96 : roomFor(p);
        var full = p.col === 'vpc' ? lab : fullLabel(n, p.col, model);
        s += '<text x="' + f(p.x + p.s / 2 + 5) + '" y="' + f(p.y + 4) + '" class="ex-nm ex-halo-p">' + esc(clip(full, room, false)) + '</text>';
      }
      s += '<rect x="' + f(p.x - p.s / 2 - 5) + '" y="' + f(p.y - p.s / 2 - 5) + '" width="' + f(p.s + 10) + '" height="' + f(p.s + 10) + '" rx="7" class="ex-ring"/>';
      s += '</g>';
      o.push(s);
      if (n.cidr && p.col !== 'vpc') o.push('<text data-layer="' + lay(uniq(L.concat(['detail']))) + '" x="' + f(p.x) + '" y="' + f(p.y + p.s / 2 + 12) + '" text-anchor="middle" class="ex-mm ex-halo">' + esc(n.cidr) + '</text>');
      if (p.col === 'att' || p.col === 'tgw' || /route[_ -]?table|igw/.test(low(n))) {
        o.push('<text data-layer="' + lay(uniq(L.concat(['detail']))) + '" x="' + f(p.x + (p.col === 'tgw' ? 0 : -p.s / 2 - 3)) + '" y="' + f(p.col === 'tgw' ? p.y - p.s / 2 - 10 : p.y - p.s / 2 - 2) + '" text-anchor="' + (p.col === 'tgw' ? 'middle' : 'end') + '" class="ex-mm ex-halo">' + esc(clip(n.short || n.name, 90, true)) + '</text>');
      }
      var fs = M.idx.findingsByNode[n.id] || [];
      if (fs.length) {
        var top = fs.slice().sort(function (a, b) { return SEV_RANK[a.severity] - SEV_RANK[b.severity]; })[0];
        o.push('<g data-layer="' + lay(uniq(L.concat(['findings']))) + '" class="ex-badge" data-fid="' + esc(top.id) + '"><title>' + esc(fs.map(function (x) { return x.id + ' · ' + x.title; }).join('\n')) + '</title>' + sevGlyph(top.severity, p.x + p.s / 2 - 1, p.y - p.s / 2 + 1, 6) + '</g>');
      }
    });

    // ---- lens layer (decision) and selection layer on top
    o.push('<g id="ex-lens"></g>');

    // ---- right panel: attack paths, stamp, legend
    var P = M.PX0, py = TOP;
    o.push('<line x1="' + f(P - 12) + '" y1="70" x2="' + f(P - 12) + '" y2="' + f(H - 8) + '" class="ex-hair"/>');
    o.push('<g data-layer="findings"><text x="' + P + '" y="' + py + '" class="ex-cap">ATTACK PATHS</text>');
    ranked.slice(0, 12).forEach(function (p, i) {
      var yy = py + 20 + i * 20;
      o.push('<g class="ex-pathrow" data-pid="' + esc(p.id) + '" tabindex="0" role="button" aria-label="attack path ' + esc(p.title) + '"><title>' + esc(p.title + (p.story ? ' · ' + p.story : '')) + '</title>' +
        '<rect x="' + f(P - 4) + '" y="' + f(yy - 13) + '" width="' + f(M.PX1 - P + 6) + '" height="18" rx="3" class="ex-row-bg"/>' +
        sevGlyph(p.severity, P + 6, yy - 4, 5.5) + '<text x="' + f(P + 18) + '" y="' + f(yy) + '" class="ex-nm">' + esc(clip(p.title, M.PX1 - P - 20, false)) + '</text></g>');
    });
    o.push('</g>');
    py += 20 + Math.min(ranked.length, 12) * 20 + 16;
    var rec = (model.scan && model.scan.recon) || null;
    if (rec) {
      o.push('<g data-layer="recon"><title>' + esc('recon tier ' + rec.tier + ' · ' + rec.non_aws_requests + ' requests left AWS during the scan') + '</title><rect x="' + P + '" y="' + f(py) + '" width="' + f(M.PX1 - P) + '" height="28" rx="4" class="ex-stamp"/>' +
        '<text x="' + f(P + 10) + '" y="' + f(py + 19) + '" class="ex-stamp-t">' + esc(rec.non_aws_requests + ' non-AWS requests') + '</text></g>');
      py += 44;
    }
    M.panelY = py;
    // legend (untagged, bottom of the side column)
    var ly = Math.max(py + 10, H - 196);
    o.push('<g class="ex-legend"><line x1="' + P + '" y1="' + f(ly - 14) + '" x2="' + M.PX1 + '" y2="' + f(ly - 14) + '" class="ex-hair"/><text x="' + P + '" y="' + f(ly) + '" class="ex-cap">CONNECTIONS</text>');
    LEG.forEach(function (l, i) {
      var c = i % 2, r = Math.floor(i / 2), x0 = P + c * 146, y0 = ly + 17 + r * 16;
      o.push('<path d="M' + x0 + ',' + (y0 - 4) + ' H' + (x0 + 26) + '" class="ex-c-' + l[0] + '"/>' + endMark(l[0], { x: x0, y: y0 - 4 }, { x: x0 + 26, y: y0 - 4 }) +
        '<text x="' + (x0 + 32) + '" y="' + y0 + '" class="ex-mm">' + l[1] + '</text>');
    });
    var y0 = ly + 17 + 6 * 16 + 4;
    o.push(sevGlyph('critical', P + 6, y0 - 4, 5.5) + sevGlyph('high', P + 20, y0 - 4, 5.5) + sevGlyph('medium', P + 34, y0 - 4, 5.5) + sevGlyph('low', P + 48, y0 - 4, 5.5) +
      '<text x="' + (P + 60) + '" y="' + y0 + '" class="ex-mm">crit · high · med · low</text>');
    var y1 = y0 + 18;
    ['satisfies', 'does_not', 'unknown', 'not_bound'].forEach(function (st, k) { o.push(lensGlyph(st, P + 6 + 16 * k, y1 - 4, 5.5)); });
    o.push('<text x="' + (P + 70) + '" y="' + y1 + '" class="ex-mm">ok · fails · unknown · unbound</text>');
    o.push('<text x="' + P + '" y="' + (y1 + 18) + '" class="ex-ti">globe regions: size = scanned footprint</text></g>');
    if (ly + 150 > H) { M.H = ly + 160; }
    return o.join('');
  }

  function briefLabel(e) {
    var src = (e.label || '') + ' ' + (e.routes || []).map(function (r) { return r.dest; }).join(' ');
    var m = src.match(/\d+\.\d+\.\d+\.\d+\/\d+(?:\s*·\s*\d+(?:\/tcp)?)?|\b\d+\/(?:tcp|udp)\b/g);
    if (!m) return '';
    return uniq(m).slice(0, 2).join(', ');
  }
  function cross(a, b) {
    var ah = Math.abs(a[0].y - a[1].y) < 0.5, bh = Math.abs(b[0].y - b[1].y) < 0.5;
    if (ah === bh) return null;
    var h = ah ? a : b, v = ah ? b : a;
    var x = v[0].x, y = h[0].y;
    var hx0 = Math.min(h[0].x, h[1].x), hx1 = Math.max(h[0].x, h[1].x);
    var vy0 = Math.min(v[0].y, v[1].y), vy1 = Math.max(v[0].y, v[1].y);
    if (x > hx0 + 5 && x < hx1 - 5 && y > vy0 + 5 && y < vy1 - 5) return { x: x, y: y };
    return null;
  }
  function labelSpot(pts) {
    // longest horizontal segment, near its start
    var best = null, bl = -1;
    for (var i = 0; i < pts.length - 1; i++) {
      var a = pts[i], b = pts[i + 1];
      if (Math.abs(a.y - b.y) < 0.5 && Math.abs(a.x - b.x) > bl) { bl = Math.abs(a.x - b.x); best = [a, b]; }
    }
    if (!best) return { x: pts[0].x + 6, y: pts[0].y - 5 };
    return { x: Math.min(best[0].x, best[1].x) + 10, y: best[0].y - 5 };
  }
  function roomRight(M, p) {
    var next = 1e9;
    Object.keys(p.row || {}).forEach(function (c) { var x = COLX[c]; if (x > p.x + 1 && x < next) next = x; });
    var lim = Math.min(next - 20, M.RAIL);
    return Math.max(lim - (p.x + p.s / 2 + 5), 30);
  }
  function acctName(model, id) {
    var a = ((model.org && model.org.accounts) || []).filter(function (x) { return x.id === id; })[0];
    return a ? a.name : id;
  }
  function nameOf(model, M, id) {
    if (M.byId[id]) return M.byId[id].short || M.byId[id].name;
    if (M.frames && M.frames[id]) return M.frames[id].short || M.frames[id].name;
    if (id === M.globeId) return 'Internet (WWW)';
    var r = M.regions.filter(function (x) { return x.id === id; })[0];
    if (r) return r.label || r.party;
    if (M.onprem && M.onprem.id === id) return M.onprem.name;
    return id;
  }
  function shortStory(p) {
    var s = p.story || p.title || '';
    s = s.split(/[.;:](?:\s|$)/)[0];
    return s.length > 70 ? p.title : s;
  }

  // ================================================================== panel content
  function row(k, v) { return '<tr><th>' + esc(k) + '</th><td>' + v + '</td></tr>'; }
  function scpChain(model, acctId, kind) {
    var org = model.org || {}, a = (org.accounts || []).filter(function (x) { return x.id === acctId; })[0];
    if (!a) return '';
    var ous = {}; (org.ous || []).forEach(function (o) { ous[o.id] = o; });
    var chain = [], cur = a.ou, guard = 0;
    while (cur && ous[cur] && guard++ < 20) { chain.unshift(ous[cur]); cur = ous[cur].parent; }
    var levels = [{ name: 'Root', policies: (org.root && org.root.policies) || [], missing: (org.root && org.root.missing) || [] }]
      .concat(chain.map(function (o) { return { name: o.name, policies: o.policies || [], missing: o.missing || [] }; }))
      .concat([{ name: a.name + (a.is_management ? ' (management: SCPs never apply)' : ''), policies: [], missing: [] }]);
    var h = '<ol class="ex-p-chain">';
    levels.forEach(function (l) {
      var ps = l.policies.filter(function (p) { return !kind || p.kind === kind; });
      h += '<li><b>' + esc(l.name) + '</b> ' + (ps.length ? ps.map(function (p) {
        return '<span class="ex-p-pol ex-p-' + esc(p.effect) + '" title="' + esc(p.summary || '') + '">' + esc(p.kind.toUpperCase() + ' ' + p.name) + '</span>';
      }).join(' ') : '<span class="ex-p-mut">none</span>') +
        (l.missing.length ? ' <span class="ex-p-miss">missing: ' + esc(l.missing.join(', ')) + '</span>' : '') + '</li>';
    });
    return h + '</ol>';
  }
  function routesTable(routes) {
    if (!routes || !routes.length) return '';
    return '<table class="ex-p-t"><thead><tr><th>destination</th><th>target</th></tr></thead><tbody>' + routes.map(function (r) {
      return '<tr><td class="ex-p-mono">' + esc(r.dest) + '</td><td class="ex-p-mono">' + esc(r.target) + '</td></tr>';
    }).join('') + '</tbody></table>';
  }
  function attrsHtml(attrs, skip) {
    var h = '', rest = [];
    Object.keys(attrs || {}).forEach(function (k) {
      if (skip && skip[k]) return;
      var v = attrs[k];
      if (/^(sg|sgs|security_?groups?|sg_rules|ingress|egress)$/i.test(k)) return;
      if (/^routes?$/i.test(k)) return;
      rest.push(row(k, esc(typeof v === 'object' ? JSON.stringify(v) : v)));
    });
    if (rest.length) h += '<table class="ex-p-kv">' + rest.join('') + '</table>';
    return h;
  }
  function sgHtml(attrs) {
    var h = '';
    Object.keys(attrs || {}).forEach(function (k) {
      if (!/^(sg|sgs|security_?groups?|sg_rules|ingress|egress)$/i.test(k)) return;
      var v = attrs[k], list = Array.isArray(v) ? v : [v];
      h += '<h4>Security groups · ' + esc(k) + '</h4><ul class="ex-p-list">' + list.map(function (r) {
        if (typeof r === 'string') return '<li class="ex-p-mono">' + esc(r) + '</li>';
        var s = r.id || r.name || '';
        var rules = r.rules || r.ingress || null;
        var line = Object.keys(r).filter(function (x) { return x !== 'rules' && x !== 'ingress' && x !== 'id' && x !== 'name'; })
          .map(function (x) { return x + ' ' + (typeof r[x] === 'object' ? JSON.stringify(r[x]) : r[x]); }).join(' · ');
        return '<li class="ex-p-mono"><b>' + esc(s) + '</b> ' + esc(line) + (rules ? '<ul>' + [].concat(rules).map(function (q) {
          return '<li>' + esc(typeof q === 'string' ? q : JSON.stringify(q)) + '</li>';
        }).join('') + '</ul>' : '') + '</li>';
      }).join('') + '</ul>';
    });
    return h;
  }
  function decisionHtml(model, M, d) {
    var h = '<p class="ex-p-q">' + esc(d.question) + '</p><table class="ex-p-kv">' +
      (d.principal ? row('principal', esc(d.principal)) : '') + (d.action ? row('action', '<span class="ex-p-mono">' + esc(d.action) + '</span>') : '') +
      (d.resource ? row('resource', '<span class="ex-p-mono">' + esc(d.resource) + '</span>') : '') +
      row('verdict', '<b class="ex-p-v ex-p-v-' + esc(String(d.verdict).toLowerCase()) + '">' + esc(d.verdict) + '</b>') +
      (d.condition ? row('condition', '<span class="ex-p-mono">' + esc(d.condition) + '</span>') : '') + '</table>';
    h += '<h4>Eight-layer resolver · evaluation order</h4><ol class="ex-p-layers">';
    (d.layers || []).slice().sort(function (a, b) { return (a.order || 0) - (b.order || 0); }).forEach(function (l) {
      var eff = l.effect || 'no-match';
      h += '<li class="ex-p-eff-' + esc(eff) + '"><span class="ex-p-eff">' + esc({ allow: 'ALLOW', deny: 'DENY', 'no-match': 'NO MATCH', conditional: 'COND', 'not-applicable': 'N/A' }[eff] || eff) + '</span>' +
        '<b>' + esc(l.name) + '</b>' + (l.level ? ' <span class="ex-p-mut">' + esc(l.level) + '</span>' : '') +
        (l.statement ? '<div class="ex-p-mono">' + esc(l.statement) + '</div>' : '') + (l.detail ? '<div class="ex-p-mut">' + esc(l.detail) + '</div>' : '') + '</li>';
    });
    h += '</ol>';
    var sets = d.sets || {};
    h += '<h4>Origins on the map</h4><ul class="ex-p-lens">';
    ['satisfies', 'does_not', 'unknown', 'not_bound'].forEach(function (k) {
      (sets[k] || []).forEach(function (id) {
        h += '<li><svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true">' + lensGlyph(k, 8, 8, 6.5) + '</svg> <span class="ex-p-mut">' + esc(LENS_T[k]) + '</span> · ' + link(id, nameOf(model, M, id)) + ((d.notes && d.notes[id]) ? ' <span class="ex-p-mut">' + esc(d.notes[id]) + '</span>' : '') + '</li>';
      });
    });
    h += '</ul>';
    if (d.explanation) h += '<p>' + esc(d.explanation) + '</p>';
    var inv = (sets.involved || []).concat(sets.satisfies || []);
    var caller = M.byId[d.principal] || inv.map(function (id) { return M.byId[id]; }).filter(function (n) { return n && n.plane === 'identity'; })[0] ||
      inv.map(function (id) { return M.byId[id]; }).filter(Boolean)[0];
    var res = M.byId[d.resource] || inv.map(function (id) { return M.byId[id]; }).filter(function (n) { return n && n.plane === 'data'; })[0];
    if (caller && caller.account) h += '<h4>SCP chain · caller (' + esc(acctName(model, caller.account)) + ')</h4>' + scpChain(model, caller.account, 'scp');
    if (res && res.account) h += '<h4>RCP chain · resource owner (' + esc(acctName(model, res.account)) + ')</h4>' + scpChain(model, res.account, 'rcp');
    return h;
  }
  // Explorer adds its own sections to the shell's details: route tables, security groups, the eight-layer
  // resolver with lens marks, and the SCP/RCP chain. The shell's renderer supplies the common facts.
  function extrasFor(model, M, kind, id) {
    var h = '';
    if (kind === 'node' && M.byId[id]) {
      var n = M.byId[id];
      var rts = [];
      if (n.attrs && Array.isArray(n.attrs.routes)) rts = rts.concat(n.attrs.routes);
      (M.out[id] || []).concat(M.inn[id] || []).forEach(function (e) { if (e.routes) rts = rts.concat(e.routes); });
      if (rts.length) h += '<h4>Route table</h4>' + routesTable(rts);
      h += sgHtml(n.attrs);
      var sgk = Object.keys(n.attrs || {}).filter(function (k) { return /^(SG|security group|sg rules?)$/i.test(k); });
      if (sgk.length) h += '<h4>Security group</h4><ul class="ex-p-list">' + sgk.map(function (k) { return '<li class="ex-p-mono">' + esc(typeof n.attrs[k] === 'object' ? JSON.stringify(n.attrs[k]) : n.attrs[k]) + '</li>'; }).join('') + '</ul>';
      if (n.account) h += '<h4>SCP / RCP chain · ' + esc(acctName(model, n.account)) + '</h4>' + scpChain(model, n.account);
    } else if (kind === 'edge') {
      var e = M.edges.filter(function (x) { return x.id === id; })[0];
      if (e && e.routes) h += '<h4>Routes</h4>' + routesTable(e.routes);
    } else if (kind === 'account') {
      h += '<h4>SCP / RCP chain</h4>' + scpChain(model, id);
    } else if (kind === 'path') {
      var p = (model.paths || []).filter(function (x) { return x.id === id; })[0];
      if (p) h += '<h4>Path, step by step</h4><ol class="ex-p-list">' + (p.steps || []).map(function (s) { return '<li>' + link(s, nameOf(model, M, s)) + '</li>'; }).join('') + '</ol>';
    }
    return h;
  }
  function link(id, text) {
    var r = CM.resolve ? CM.resolve(id) : null;
    var kind = r ? r.kind : 'node';
    return '<button type="button" class="ex-p-link" data-kind="' + esc(kind) + '" data-id="' + esc(id) + '">' + esc(text) + '</button>';
  }
  function panelFor(model, M, kind, id) {
    var base = CM.details ? CM.details(kind, id) : null;
    if (kind === 'decision') {
      var d = (model.decisions || []).filter(function (x) { return x.id === id; })[0];
      if (!d) return base;
      return { title: 'Decision ' + d.id + ' · ' + d.verdict, html: '<div class="ex-p">' + decisionHtml(model, M, d) + '</div>', ref: base && base.ref };
    }
    var extra = extrasFor(model, M, kind, id);
    if (!base && !extra) return null;
    return { title: base ? base.title : id, html: (base ? base.html : '') + (extra ? '<div class="ex-p ex-p-extra">' + extra + '</div>' : ''), ref: (base && base.ref) || { kind: kind, id: id } };
  }

  // ================================================================== the view
  function mount(el, model, bus) {
    model = model || CM.model;
    var M = layout(model);
    var body = render(model, M);
    var root = document.createElement('div');
    root.className = 'ex-root';
    root.innerHTML = '<div class="ex-printhead"><b>cloudmap · Explorer</b> <span id="ex-print-sub"></span></div>' +
      '<svg class="ex-svg" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + M.W + ' ' + M.H + '" role="img" aria-label="Explorer map: outside to jewels, by account">' + body + '</svg>' +
      '<div class="ex-zoom" role="group" aria-label="Zoom"><button type="button" data-z="in" aria-label="Zoom in">+</button><button type="button" data-z="out" aria-label="Zoom out">−</button><button type="button" data-z="fit" aria-label="Fit the map">fit</button></div>';
    el.appendChild(root);
    var svg = root.querySelector('svg');
    var vb = { x: 0, y: 0, w: M.W, h: M.H };
    var full = { x: 0, y: 0, w: M.W, h: M.H };
    var state = { sel: null, decision: null, preset: null, on: null };
    CM._explorer = { model: M, root: root, state: state, viewBox: vb };   // test hook (no window globals)

    function setVB() { svg.setAttribute('viewBox', f(vb.x) + ' ' + f(vb.y) + ' ' + f(vb.w) + ' ' + f(vb.h)); }
    function fit() { vb.x = full.x; vb.y = full.y; vb.w = full.w; vb.h = full.h; setVB(); }

    // ---- layers
    function applyLayers(on) {
      state.on = {}; (on || []).forEach(function (t) { state.on[t] = 1; });
      TOKENS.forEach(function (t) { svg.classList.toggle('ex-off-' + t, !state.on[t]); });
      Array.prototype.forEach.call(svg.querySelectorAll('.ex-tok'), function (g) {
        var t = g.getAttribute('data-tok'); g.classList.toggle('ex-tok-on', !!state.on[t]); g.setAttribute('aria-checked', state.on[t] ? 'true' : 'false');
      });
    }
    function currentLayers() {
      if (CM.layers && CM.layers.on) return Array.from(CM.layers.on);
      return PRESETS.overview;
    }
    applyLayers(currentLayers());

    // ---- highlight (hover) and selection
    function itemEls(ids) {
      var els = [];
      ids.nodes.forEach(function (id) {
        Array.prototype.forEach.call(svg.querySelectorAll('[data-id="' + cssq(id) + '"],[data-rid="' + cssq(id) + '"],[data-oid="' + cssq(id) + '"]'), function (x) { els.push(x); });
      });
      ids.edges.forEach(function (id) { Array.prototype.forEach.call(svg.querySelectorAll('[data-eid="' + cssq(id) + '"]'), function (x) { els.push(x); }); });
      return els;
    }
    function norm(kind, id) {
      if (M.frames[id] || kind === 'account' || kind === 'ou') {
        if (svg.querySelector('[data-acct="' + cssq(id) + '"]')) return 'account';
        if (svg.querySelector('[data-ou="' + cssq(id) + '"]')) return 'ou';
      }
      if (kind === 'globe' || kind === 'onprem') return 'node';
      if (kind === 'region') return 'node';
      return kind;
    }
    function involve(kind, id) {
      kind = norm(kind, id);
      var nodes = [], edges = [];
      if (kind === 'path') {
        var p = (model.paths || []).filter(function (x) { return x.id === id; })[0];
        if (p) { nodes = (p.steps || []).slice(); edges = (p.edges || []).slice(); }
      } else if (kind === 'edge') {
        var ps = M.idx.pathsByEdge[id];
        if (ps && ps.length) return involve('path', ps[0].id);
        var e = M.edges.filter(function (x) { return x.id === id; })[0];
        if (e) { nodes = [e.from, e.to]; edges = [id]; }
      } else if (kind === 'node') {
        var pp = M.idx.pathsByNode[id];
        if (pp && pp.length) {
          pp.forEach(function (p) { nodes = nodes.concat(p.steps || []); edges = edges.concat(p.edges || []); });
        }
        nodes.push(id);
        (M.out[id] || []).concat(M.inn[id] || []).forEach(function (e) { edges.push(e.id); nodes.push(e.from === id ? e.to : e.from); });
      } else if (kind === 'finding') {
        var fd = (model.findings || []).filter(function (x) { return x.id === id; })[0];
        if (fd) return involve('node', fd.node);
      } else if (kind === 'account') {
        nodes = M.nodes.filter(function (n) { return n.account === id; }).map(function (n) { return n.id; });
      }
      return { nodes: uniq(nodes), edges: uniq(edges) };
    }
    function highlight(kind, id) {
      clearHi();
      if (!kind) return;
      var ids = involve(kind, id);
      if (!ids.nodes.length && !ids.edges.length) return;
      svg.classList.add('ex-dim');
      itemEls(ids).forEach(function (x) { x.classList.add('ex-on'); });
      if (norm(kind, id) === 'account') { var a = svg.querySelector('[data-acct="' + cssq(id) + '"]'); if (a) a.classList.add('ex-on'); }
    }
    function clearHi() {
      svg.classList.remove('ex-dim');
      Array.prototype.forEach.call(svg.querySelectorAll('.ex-on'), function (x) { x.classList.remove('ex-on'); });
    }
    function markSel() {
      Array.prototype.forEach.call(svg.querySelectorAll('.ex-sel'), function (x) { x.classList.remove('ex-sel'); });
      if (!state.sel) return;
      var id = state.sel.id, k = norm(state.sel.kind, id), sels = [];
      if (k === 'node') sels = itemEls({ nodes: [id], edges: [] });
      else if (k === 'edge') sels = itemEls({ nodes: [], edges: [id] });
      else if (k === 'path') sels = [svg.querySelector('[data-pid="' + cssq(id) + '"]')];
      else if (k === 'account') sels = [svg.querySelector('[data-acct="' + cssq(id) + '"]')];
      else if (k === 'ou') sels = [svg.querySelector('[data-ou="' + cssq(id) + '"]')];
      else if (k === 'finding') { var fd = (model.findings || []).filter(function (x) { return x.id === id; })[0]; if (fd) sels = itemEls({ nodes: [fd.node], edges: [] }); }
      sels.forEach(function (x) { if (x) x.classList.add('ex-sel'); });
    }
    function persistentHi() {
      if (state.sel) highlight(state.sel.kind, state.sel.id); else clearHi();
    }
    function visible() { return root.offsetParent !== null && !root.closest('[hidden]'); }
    function showPanel(kind, id) {
      if (!CM.panel || !visible()) return;
      var p = panelFor(model, M, kind, id);
      if (p) CM.panel.show(p);
    }

    // ---- decision lens
    function drawDecision() {
      var g = svg.querySelector('#ex-lens'), bar = svg.querySelector('#ex-decbar');
      g.innerHTML = ''; bar.innerHTML = '';
      svg.classList.toggle('ex-has-dec', !!state.decision);
      var d = state.decision && (model.decisions || []).filter(function (x) { return x.id === state.decision; })[0];
      if (!d) return;
      var s = '', sets = d.sets || {};
      (sets.involved || []).forEach(function (id) {
        var p = M.pos[id]; if (!p) return;
        var L = layersOf(id);
        if (p.kind === 'box') s += '<rect data-layer="' + lay(L) + '" x="' + f(p.x0 - 3) + '" y="' + f(p.y0 - 3) + '" width="' + f(p.x1 - p.x0 + 6) + '" height="' + f(p.y1 - p.y0 + 6) + '" rx="6" class="ex-involved"/>';
        else { var r = (p.rad || p.s / 2) + 6; s += '<rect data-layer="' + lay(L) + '" x="' + f(p.x - r) + '" y="' + f(p.y - r) + '" width="' + f(2 * r) + '" height="' + f(2 * r) + '" rx="7" class="ex-involved"/>'; }
      });
      ['satisfies', 'does_not', 'unknown', 'not_bound'].forEach(function (k) {
        (sets[k] || []).forEach(function (id) {
          var p = M.pos[id]; if (!p) return;
          var x, y;
          if (p.kind === 'box') { x = p.x1 - 10; y = p.y0 + 2; }
          else { var r = p.rad || p.s / 2; x = p.x - r - 4; y = p.y - r - 4; }
          s += '<g data-layer="' + lay(layersOf(id)) + '" class="ex-lensmark" data-lens="' + k + '" data-for="' + esc(id) + '"><title>' + esc(nameOf(model, M, id) + ': ' + LENS_T[k]) + '</title>' + lensGlyph(k, x, y, 7) + '</g>';
        });
      });
      var es = d.edge_sets || {};
      ['satisfies', 'does_not', 'unknown', 'not_bound'].forEach(function (k) {
        (es[k] || []).forEach(function (eid) {
          var pts = M.edgePts[eid]; if (!pts) return;
          var e = M.edges.filter(function (x) { return x.id === eid; })[0];
          var L = lay(e ? e.layers : []);
          s += '<path data-layer="' + L + '" d="' + polyD(pts) + '" class="ex-lens-edge ex-lens-edge-' + k + '"/>';
          if (k !== 'satisfies') { var m = labelSpot(pts); s += '<g data-layer="' + L + '" class="ex-lensmark" data-lens="' + k + '"><title>' + esc((e && e.label || eid) + ': ' + LENS_T[k]) + '</title>' + lensGlyph(k, m.x + 2, m.y + 5, 5.5) + '</g>'; }
        });
      });
      g.innerHTML = s;
      var vg = { ALLOW: 'satisfies', DENY: 'does_not', CONDITIONAL: 'unknown' }[d.verdict] || 'unknown';
      var txt = 'DECISION · ' + (d.question || d.id);
      bar.innerHTML = '<rect x="12" y="8" width="' + f(M.ORG_X1 - 12) + '" height="24" rx="6" class="ex-decbar-r"/>' + lensGlyph(vg, 26, 20, 6.5) +
        '<text x="40" y="24" class="ex-cap-ink">' + esc(d.verdict) + '</text><text x="' + f(48 + tw(d.verdict, 'cap')) + '" y="24" class="ex-t">' + esc(clip(txt, M.ORG_X1 - 70 - tw(d.verdict, false), false)) + '</text>';
    }
    function layersOf(id) {
      if (M.byId[id]) return M.byId[id].layers || [];
      var r = M.regions.filter(function (x) { return x.id === id; })[0];
      if (r) return r.layers || [];
      if (M.onprem && M.onprem.id === id) return ['outside', 'network'];
      return [];
    }

    // ---- focus: centre the element, zooming in when the whole map is shown
    function focusOn(kind, id) {
      var p = null;
      kind = norm(kind, id);
      if (kind === 'node' || kind === 'ou') p = M.pos[id];
      else if (kind === 'finding') { var fd = (model.findings || []).filter(function (x) { return x.id === id; })[0]; if (fd) p = M.pos[fd.node]; }
      else if (kind === 'edge' && M.edgePts[id]) { var pts = M.edgePts[id]; p = { x: (pts[0].x + pts[pts.length - 1].x) / 2, y: (pts[0].y + pts[pts.length - 1].y) / 2 }; }
      else if (kind === 'path') {
        var pa = (model.paths || []).filter(function (x) { return x.id === id; })[0];
        if (pa) { var xs = [], ys = []; (pa.steps || []).forEach(function (s) { if (M.pos[s]) { xs.push(M.pos[s].x); ys.push(M.pos[s].y); } }); if (xs.length) p = { x: (Math.min.apply(0, xs) + Math.max.apply(0, xs)) / 2, y: (Math.min.apply(0, ys) + Math.max.apply(0, ys)) / 2 }; }
      } else if (kind === 'account') { var b = M.acctBoxes.filter(function (x) { return x.id === id; })[0]; if (b) p = { x: (b.x0 + b.x1) / 2, y: (b.y0 + b.y1) / 2 }; }
      if (!p) return false;
      if (vb.w >= full.w * 0.95) { vb.w = full.w / 1.8; vb.h = full.h / 1.8; }
      vb.x = p.x - vb.w / 2; vb.y = p.y - vb.h / 2; setVB();
      var el2 = itemEls({ nodes: [id], edges: [] })[0];
      if (el2 && el2.focus && visible()) { try { el2.focus({ preventScroll: true }); } catch (e) { /* older engines */ } }
      return true;
    }

    // ---- bus
    bus.on('select', function (d) {
      if (!d || !d.id) { state.sel = null; markSel(); clearHi(); return; }
      state.sel = { kind: d.kind, id: d.id };
      markSel(); persistentHi();
      showPanel(d.kind, d.id);
    });
    bus.on('focus', function (d) { if (d && d.id) focusOn(d.kind, d.id); });
    bus.on('layers', function (d) { applyLayers((d && d.on) || currentLayers()); });
    bus.on('preset', function (d) {
      state.preset = d && d.name;
      var pn = svg.querySelector('#ex-preset-name'); if (pn) pn.textContent = state.preset ? 'preset · ' + state.preset : '';
      var sub = root.querySelector('#ex-print-sub'); if (sub) sub.textContent = state.preset ? 'preset ' + state.preset : '';
      // the shell normally follows with a `layers` event; fall back to its current layer state, or the brief's table
      setTimeout(function () { applyLayers(CM.layers && CM.layers.on ? Array.from(CM.layers.on) : (PRESETS[state.preset] || PRESETS.overview)); }, 0);
    });
    bus.on('decision', function (d) {
      state.decision = d && d.id ? d.id : null;
      drawDecision();
      if (state.decision) showPanel('decision', state.decision);
    });
    bus.on('view', function (d) {
      if (d && d.name === 'explorer') { applyLayers(currentLayers()); if (state.sel) showPanel(state.sel.kind, state.sel.id); else if (state.decision) showPanel('decision', state.decision); }
    });

    // ---- pointer: hover, click, pan and zoom
    function target(ev) {
      var t = ev.target.closest && ev.target.closest('[data-id],[data-eid],[data-rid],[data-oid],[data-pid],[data-acct],[data-ou],[data-tok],[data-fid]');
      if (!t || !svg.contains(t)) return null;
      if (t.hasAttribute('data-tok')) return { kind: 'tok', id: t.getAttribute('data-tok') };
      if (t.hasAttribute('data-eid')) return { kind: 'edge', id: t.getAttribute('data-eid') };
      if (t.hasAttribute('data-rid')) { var rid = t.getAttribute('data-rid'); return { kind: rid === M.globeId ? 'globe' : 'region', id: rid }; }
      if (t.hasAttribute('data-oid')) return { kind: 'onprem', id: t.getAttribute('data-oid') };
      if (t.hasAttribute('data-pid')) return { kind: 'path', id: t.getAttribute('data-pid') };
      if (t.hasAttribute('data-acct')) return { kind: 'account', id: t.getAttribute('data-acct') };
      if (t.hasAttribute('data-ou')) return { kind: 'ou', id: t.getAttribute('data-ou') };
      if (t.hasAttribute('data-fid')) return { kind: 'finding', id: t.getAttribute('data-fid') };
      if (t.hasAttribute('data-id')) { var id = t.getAttribute('data-id'); return { kind: M.byId[id] ? 'node' : 'node', id: id }; }
      return null;
    }
    var hoverKey = null;
    svg.addEventListener('pointerover', function (ev) {
      if (drag) return;
      var t = target(ev);
      var key = t ? t.kind + ':' + t.id : null;
      if (key === hoverKey) return;
      hoverKey = key;
      if (!t || t.kind === 'tok' || t.kind === 'ou') { persistentHi(); return; }
      highlight(t.kind, t.id);
    });
    svg.addEventListener('pointerleave', function () { hoverKey = null; persistentHi(); });
    var drag = null, moved = false;
    svg.addEventListener('pointerdown', function (ev) {
      if (ev.button !== 0) return;
      drag = { x: ev.clientX, y: ev.clientY, vx: vb.x, vy: vb.y }; moved = false;
    });
    window.addEventListener('pointermove', function (ev) {
      if (!drag) return;
      var r = svg.getBoundingClientRect();
      var dx = ev.clientX - drag.x, dy = ev.clientY - drag.y;
      if (!moved && Math.abs(dx) + Math.abs(dy) < 4) return;
      if (!moved) { moved = true; svg.classList.add('ex-panning'); }
      var s = Math.max(vb.w / r.width, vb.h / r.height);
      vb.x = drag.vx - dx * s; vb.y = drag.vy - dy * s; setVB();
    });
    window.addEventListener('pointerup', function () { drag = null; svg.classList.remove('ex-panning'); });
    svg.addEventListener('click', function (ev) {
      if (moved) { moved = false; return; }
      var t = target(ev);
      if (!t) { bus.emit('select', { kind: null, id: null }); return; }
      ev.preventDefault();
      activate(t);
    });
    function activate(t) {
      if (t.kind === 'tok') {
        var on = currentLayers().slice(), i = on.indexOf(t.id);
        if (i >= 0) on.splice(i, 1); else on.push(t.id);
        if (CM.setLayers) CM.setLayers(on); else bus.emit('layers', { on: on });
        return;
      }
      bus.emit('select', { kind: t.kind, id: t.id });
    }
    svg.addEventListener('wheel', function (ev) {
      ev.preventDefault();
      var r = svg.getBoundingClientRect();
      var k = Math.exp((ev.deltaY > 0 ? 1 : -1) * Math.min(Math.abs(ev.deltaY), 200) * 0.0015);
      zoomAt(k, (ev.clientX - r.left) / r.width, (ev.clientY - r.top) / r.height);
    }, { passive: false });
    function zoomAt(k, fx, fy) {
      var nw = Math.min(Math.max(vb.w * k, full.w / 8), full.w * 1.5), nh = nw * vb.h / vb.w;
      // preserveAspectRatio meet: map the pointer fraction through the viewBox
      vb.x += (vb.w - nw) * fx; vb.y += (vb.h - nh) * fy; vb.w = nw; vb.h = nh; setVB();
    }
    root.querySelector('.ex-zoom').addEventListener('click', function (ev) {
      var b = ev.target.closest('button'); if (!b) return;
      var z = b.getAttribute('data-z');
      if (z === 'fit') fit(); else zoomAt(z === 'in' ? 1 / 1.25 : 1.25, 0.5, 0.5);
    });

    // ---- keyboard: Tab through nodes (DOM order follows rows), Enter selects, Esc clears
    svg.addEventListener('keydown', function (ev) {
      var t = target(ev);
      if (ev.key === 'Enter' || ev.key === ' ') { if (t) { ev.preventDefault(); activate(t); } }
      else if (ev.key === 'Escape') { bus.emit('select', { kind: null, id: null }); }
      else if (ev.key === '+' || ev.key === '=') zoomAt(1 / 1.25, 0.5, 0.5);
      else if (ev.key === '-') zoomAt(1.25, 0.5, 0.5);
      else if (ev.key === '0') fit();
    });
    svg.addEventListener('focusin', function (ev) {
      // keyboard focus must not scroll the page or the section: pan the viewBox to the focused item instead
      [root, el].forEach(function (n) { if (n.scrollTop || n.scrollLeft) { n.scrollTop = 0; n.scrollLeft = 0; } });
      var t = target(ev);
      if (!t || t.kind === 'tok') return;
      highlight(t.kind, t.id);
      var p = M.pos[t.id];
      if (p && (p.x < vb.x || p.x > vb.x + vb.w || p.y < vb.y || p.y > vb.y + vb.h)) { vb.x = p.x - vb.w / 2; vb.y = p.y - vb.h / 2; setVB(); }
    });
    root.addEventListener('scroll', function () { root.scrollTop = 0; root.scrollLeft = 0; });

    // ---- print: Explorer is the print/PDF view; render the current preset, whole map, on paper
    var saved = null, unhid = [];
    window.addEventListener('beforeprint', function () {
      saved = { x: vb.x, y: vb.y, w: vb.w, h: vb.h }; fit();
      document.documentElement.classList.add('ex-printing');
      var n = root; unhid = [];
      while (n && n !== document.body) { if (n.hidden) { unhid.push(n); n.hidden = false; } n = n.parentElement; }
    });
    window.addEventListener('afterprint', function () {
      document.documentElement.classList.remove('ex-printing');
      unhid.forEach(function (n) { n.hidden = true; }); unhid = [];
      if (saved) { vb.x = saved.x; vb.y = saved.y; vb.w = saved.w; vb.h = saved.h; setVB(); }
    });

    if (M.warn.length && window.console && console.debug) console.debug('explorer layout:', M.warn.join('; '));
    root.__ex = { fit: fit, focusOn: focusOn };
  }

  function cssq(s) { return String(s).replace(/["\\]/g, '\\$&'); }

  CM.views.register('explorer', {
    title: 'Explorer',
    mount: mount,
    unmount: function (el) { el.innerHTML = ''; },
    resize: function () { /* the SVG scales with its viewBox; nothing to refit */ }
  });
  // exposed for tests and for the data-driven proof
  CM.explorerLayout = layout;
})();
