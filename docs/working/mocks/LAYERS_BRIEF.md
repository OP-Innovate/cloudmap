# Layered rebuild of a cloudmap map design

## Why
The user found every design option too dense: "a lot of details in one map, hard to understand what I am looking at".
They want each design split into **layers** they can switch on and off. For example, a Network view with no account
borders, showing only what connects to what: VPCs, subnets, Transit Gateway attachments, route tables and their routes,
IGW/NAT/EIP, endpoints, VPN, peering and security-group reach.

## Your job
Rebuild ONE design (your key is given in the prompt) as ONE layered SVG:
`<SP>/design/<key>/layers.svg`. Keep the design's own visual concept, geometry and look, the same invented organization
and the same facts. Your previous spec is in `<SP>/../tasks/wtgrho250.output` (JSON; `result.designs[]`, your entry has
your key). Your previous mocks are `<SP>/design/<key>/home.svg` and `epr.svg`. Do not modify those two files.

## The layer contract (identical in all six designs; the page builds its toggles from it)
Tag every drawable element, or a `<g>` around it, with `data-layer="..."` using one or more of these tokens:

| token | contents |
|---|---|
| accounts | organization, OU and account frames and their labels, account IDs, guardrail flags, SCP/RCP strata, the management-account note |
| network | VPCs, subnets, TGW and its route tables, attachments, IGW, NAT and EIP, VPC endpoints, VPN, peering, network edges and reach |
| identity | Identity Center, permission sets and SSO roles, IAM roles, trust and federation edges, assignments |
| outside | parties outside the organization: the internet, IdPs, SaaS, vendor accounts, partner and on-prem ranges, and their pipes |
| data | buckets, databases, data classes and data-access edges |
| findings | severity badges, finding labels, attack-path highlights, the plain-words risk line |
| recon | recon classification chips (OURS, NAMED, VENDOR, CLOUD RANGE, SPECIAL, UNIDENTIFIED), the Domains strip, the "0 non-AWS requests" stamp |
| resolver | the policy resolver's demo decision 3 overlay: the condition lens marks (satisfies / does not / unknown / not bound), the permission stack panel, the reverse lookup and OU inheritance |
| detail | extra detail that is too dense for the overview: route-table entries (destination → target), CIDRs, SG rules, attachment IDs, trust conditions (aud/sub, ExternalId), permission-set contents |

**Visibility rule: an element is shown only when every token it carries is switched on** (intersection). So:
- An internet pipe into prod's IGW is `data-layer="outside network"`, and a GitHub OIDC trust pipe is `outside identity`.
- A route-table entry list is `network detail`, and the role trust condition text is `identity detail`.
- Untagged elements are always visible. Keep them to the title, the "sample data" label and the layer legend box.

Presets the page will offer. Each must read cleanly on its own, so check every one:
- **all**: accounts, network, identity, outside, data, findings, recon. This is the overview, so do not tag it detail or resolver.
- **network**: network, outside, findings, detail. No account frames. The routing story should be readable: which route table, which routes, the bypassed inspection VPC, prod's own IGW, NAT 3.120.0.10, vpce-0a1b, the VPN.
- **identity**: identity, outside, findings, detail. Who can become what, and where. Each identity element must name its account in its own text (for example "ci-deploy · prod"), because account frames are off.
- **accounts**: accounts, findings. The org/OU/account structure, guardrails and SCP/RCP inheritance.
- **outside**: outside, recon, network, identity, data. Every outside party, where it lands, its recon class and the Domains strip.
- **data**: data, identity, outside, findings. Who can reach which data.
- **resolver**: accounts, network, identity, outside, data, resolver. Decision 3 (prod app servers → s3:GetObject on artifacts; satisfied via vpce-0a1b over the TGW, and from dev via NAT 3.120.0.10; not satisfied by partner-office, GitHub runners or the internet; hq-datacenter unknown). The lens marks must not rely on colour alone.

Layout guidance:
- Positions stay fixed across presets. Do not move elements per layer, so the user can flip layers and keep their bearings.
- You MAY add new detail elements, especially for network (route tables, routes, attachments) and identity (trust conditions), tagged `detail` so they appear only in focused presets.
- Avoid detail labels that collide with elements visible in the same preset. They may overlap elements that are never visible together in any preset.
- Put a small layer legend in a corner that names which layer each mark belongs to. It can be untagged.

## Rules (same as before)
- Root: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 H">`, with H at most 950. Font sizes at least 11.
- One `<style>`. Prefix every class with `<key>-`. Colours only through the page tokens (var(--ink), var(--surface), var(--paper), var(--muted), var(--rule), var(--water), var(--water-line), var(--zone), var(--accent), var(--accent-soft), var(--overprint), var(--crit), var(--high), var(--med), var(--low), var(--ok)). Fonts through var(--font-display|body|mono). No scripts, no foreignObject and no external images.
- Check every preset with the renderer:
  `node <SP>/design/render.js <SP>/design/<key>/layers.svg <SP>/design/<key>/L-<preset> --layers <comma list>`
  This writes `-light.png` and `-dark.png` and reports overlapping text, out-of-bounds text and small text, for that preset only. Look at the PNGs with Read and fix problems. Spend at most about 3 rounds per preset, and put most effort into all, network and identity.
- Everything stays local: write only under `<SP>/design/<key>/`, never contact AWS, never read ~/.aws, never publish.

## Return (final message, plain text)
1. The path of layers.svg.
2. The render report for each of the seven presets (overlap count).
3. For each preset, one line on what it shows.
4. Anything you could not fit.
