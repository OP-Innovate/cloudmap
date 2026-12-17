# cloudmap map PoC: shared contract (read this first)

Goal: prove that ONE intermediate file (`view.json`, schema `cmap-view/1`) plus ONE generator renders the three chosen views (3D stack as the default, Explorer, and the reachability Matrix) into ONE offline HTML file, with selection linked across views.

POC = /tmp/claude-1000/-mnt-c-Users-miace-Desktop-personalProjects-cloudmap/366df38c-3f7a-42e1-bfb8-df6a21bac69c/scratchpad/poc

The visual reference designs (already approved; reuse their look, interactions and code where useful):
- 3D stack: `POC/../design/stack3d/stack3d.html`. It has hard-coded data; the PoC renderer must be data-driven. Spec: `POC/../design/stack3d/spec.json`.
- Explorer: `POC/../design/explorer/layers.svg` plus its generator `gen_layers.py`, and the renders `L-*-light.png`.
- Matrix: `POC/../design/matrix/layers.svg` plus `_tools/layers.js`, and the renders.
- Icons: `POC/../design/icons/icons-sprite.svg` and `icons.json` (official AWS icons and vendor logos).
- Page tokens (colours): `POC/../design/tokens.css`.
- Shared design rules: `POC/../design/ICONS_BRIEF.md`, which covers layer tokens, the connection palette, the WWW globe with regions sized by footprint, on-prem opposite the globe, and minimal text.
- Facts for the invented organization: `POC/../design/LAYERS_BRIEF.md`, and `POC/../draft/epr.json` (resolver decision 3 is `mock.scenarios[2]`).

## 1. Files and owners
| Path | Owner |
|---|---|
| `POC/schema/cmap-view-1.schema.json` | contract (written; may be refined only by the data agent, announced in its report) |
| `POC/sample/view.json` | data agent: the invented organization, fully populated |
| `POC/generator/cloudmap_map.py` | generator agent: CLI, validation, bundling |
| `POC/generator/shell.html`, `POC/generator/shell.js`, `POC/generator/shell.css` | generator agent: page frame, tabs, selection bus, shared panel |
| `POC/views/stack3d/view.js` (+ optional `view.css`) | stack3d agent |
| `POC/views/explorer/view.js` (+ `view.css`) | explorer agent |
| `POC/views/matrix/view.js` (+ `view.css`) | matrix agent |
| `POC/out/cloudmap-map.html` | the generated output |
| `POC/tests/` | each agent adds its own Playwright or Python tests |

Write ONLY your own files. Python is plain python3 with the standard library only. For schema validation use the venv `POC/../motoenv/bin/python`, which has jsonschema. Playwright is at `POC/../shot/node_modules/playwright`.

## 2. The generator (CLI)
`python3 POC/generator/cloudmap_map.py --from POC/sample/view.json --views stack3d,explorer,matrix -o POC/out/cloudmap-map.html [--default stack3d]`
1. Load `view.json`, check `schema == "cmap-view/1"`, and validate it against the JSON Schema. Use the venv when available; otherwise run a built-in structural check. On error, print the path and message and exit 2.
2. Build one self-contained HTML file. It contains `shell.css`, `tokens.css`, the views' css, the icon sprite (only the symbols referenced by `nodes[].icon`, `regions[].icon`, `onprem.icon` and the group icons), `<script type="application/json" id="cmap-view">` holding the view.json (minified; escape `</` as `<\/`), then `shell.js` and each requested view's `view.js`.
3. No network: no external URLs. The CSP meta has `default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'`. Fonts fall back to system fonts.
4. Deterministic: the same input produces byte-identical output.
5. It never reads AWS and never reads the inventory. The real tool later adds `cloudmap map scan.cmap.sqlite` (builds the view-model first); out of scope here.

## 3. Runtime contract (JS)
`shell.js` defines a global `window.CM` with:
```js
CM.model          // the parsed view.json
CM.views.register(name, { title, mount(el, model, bus), unmount?(el), resize?(el) })
CM.bus.on(type, fn) / CM.bus.emit(type, detail)
CM.icon(key, size)   // returns an <svg><use href="#ic-key"/></svg> string
CM.index           // Maps built once by the shell: nodesById, edgesById, edgesByNode, regionsById, findingsByNode, pathsByNode, accountsById, ousById
CM.layers          // the current layer state { on: Set(tokens) } and CM.setLayers(arr)
CM.panel.show({title, html}) / CM.panel.clear()   // the shared side panel, outside the views
```
Bus events (every view must both emit and handle them):
- `select` `{kind: 'node'|'edge'|'region'|'path'|'finding'|'cell'|'account'|'ou', id}`: highlight the item in every view and show it in the panel.
- `focus` `{kind, id}`: "show me": the stack flies the camera to it, the explorer scrolls and centres it, and the matrix scrolls to its row or column.
- `layers` `{on: [...tokens]}`: the layer toggles changed.
- `preset` `{name}`: one of overview, network, identity, accounts, outside, data, resolver. The shell maps it to layers using the preset table in LAYERS_BRIEF.
- `decision` `{id}`: show resolver decision `id` (lens marks in every view).
- `view` `{name}`: tab switch, emitted by the shell.

The shell provides the tabs (3D stack · Explorer · Matrix), a shared toolbar (presets, layer chips, decision picker, search box that emits `select` and `focus`), the shared side panel and a "show on stack" button in the panel that switches to the stack tab and emits `focus`. Each view mounts into its own `<section>`. Views must work when their tab is hidden at load, so they render or refit on the `view` event or on `resize`. Keyboard: tabs are a proper tablist, and every view is navigable with Tab, Enter and Esc.

## 4. The `cmap-view/1` model (summary; the JSON Schema is authoritative)
```
schema: "cmap-view/1"
scan: {org_id, scan_id, scanned_at, inventory_sha256, partition, regions_read[], regions_unknown[], accounts_scanned, accounts_total,
       recon: {tier: "0a", non_aws_requests: 0, datasets:[{name, date}]}, fallback_roles:[{account_id, role, session_policy}], edge_ops:[] }
org: {root:{id, policies:[{name, kind:'scp'|'rcp', effect:'allow'|'deny', summary}]},
      ous:[{id, name, parent, policies:[...], missing:[...guardrail names]}],
      accounts:[{id, name, ou, email_fp, is_management, delegated_admin:[...], tags:{}}]}
planes: [{id:'identity'|'network'|'accounts'|'data', name, order}]
nodes:  [{id, type, icon, name, plane, account, region?, vpc?, subnet?, cidr?, layers:[tokens], attrs:{k:v}, evidence:{table, rowid}}]
edges:  [{id, kind, from, to, directed:true, layers:[tokens], label?, routes?:[{dest, target}], gate?:{state:'pass'|'fail'|'unknown', text}}]
        kind ∈ tgw_attachment | internet | vpn | endpoint | nat_egress | trust | sso_assignment | data_access | grant | latent | route_assoc | hierarchy | pin
globe:  {regions:[{id, party, label, kind:'identity'|'data'|'recon'|'network', recon_class, footprint, icon?, connector:'none'|'later'|'available', layers:[tokens]}]}
onprem: {id, name, cidrs[], icon, vpn:[{id, tunnels, to_node}], future:true}
findings: [{id, check, severity, title, node, detail}]
paths:  [{id, severity, title, steps:[node ids], edges:[edge ids], story}]
decisions: [{id, question, principal, action, resource, verdict:'ALLOW'|'DENY'|'CONDITIONAL', layers:[{order, name, level, statement, effect, detail}],
             condition?, sets:{satisfies:[ids], does_not:[ids], unknown:[ids], not_bound:[ids], involved:[ids]}, explanation}]
matrix: {rows:[{id, label, kind:'party'|'principal'|'workload', ref, recon_class?}], cols:[{id, label, kind:'account'|'jewel', ref, ou?}],
         cells:[{row, col, verdict:'allow'|'conditional'|'deny'|'none', paths:[path ids], note?}]}
coverage: [{scope, status:'ok'|'partial'|'denied'|'unknown'|'not_enabled', reason, detail}]
layout_hints?: {globe_side:'right', onprem_side:'left', ou_order:[...], plane_order:[...]}
```
- Layer tokens: accounts, network, identity, outside, data, findings, recon, resolver, detail (the intersection rule).
- Severities: critical, high, medium, low.
- IDs are stable strings. Every id that `edges`, `paths`, `decisions`, `findings` and `matrix` refer to must exist.

## 5. Quality bar
- No console errors. It works offline from `file://` in light and dark (`prefers-color-scheme`). There is no horizontal page scroll at 400 px wide.
- 60 fps target in the stack at demo size, and no layout code that hard-codes node positions: positions come from data plus computed layout. Small `layout_hints` are allowed.
- Text stays minimal on the canvas, with details in the panel. Every connection type uses the shared palette (colour plus dash plus end marker). Never colour alone.
- Linked selection works across all three views.
- Safety: everything stays local. Never contact AWS, never read ~/.aws, never publish.
