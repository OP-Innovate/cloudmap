# Revision: official icons, AWS diagram style, far less text

The user's feedback, which applies to ALL designs:
1. Use the real symbols: AWS's official Architecture Icons for AWS resources, and each company's own logo for outside parties (Okta, GitHub / GitHub Actions, Datadog, Snowflake, Google Workspace, Statuspage). Never use home-made icons.
2. Match the map's style to those symbols. Draw group boxes the way AWS reference architectures do, using the AWS group icons:
   - the AWS Cloud / organization frame;
   - account boxes with the account group icon in the top-left corner;
   - VPC boxes with a purple border and the VPC group icon;
   - private and public subnet boxes with their tinted group icons;
   - the corporate data center box for on-prem;
   - region boxes dashed.
   Keep the page's colour tokens for everything that is not an icon (lines, text, findings magenta, resolver lens), so light and dark still work. The AWS icons keep their own official colours.
3. Far less text in the map. The symbol replaces type words like "IAM ROLE", "VPC", "S3", "TGW", "SAAS" and "OIDC".
   - In the overview, label an element only when its identity matters: the account name on its box, a short resource name (prod, dev, ci-deploy, artifacts), or a CIDR only in the network preset.
   - Move longer explanations, gate texts, finding descriptions, trust conditions and route entries into the `detail` layer (off in the overview), into `<title>` tooltips, or into one compact side or bottom panel.
   - Findings become small severity badges on the icon (shape plus colour, with the ID in the `<title>`). Recon classes become small chips, with an abbreviation only.
   - Target: at most about a third of the visible text elements your current `layers.svg` shows in the "all" preset.

## The icon library
- Sprite: `<SP>/design/icons/icons-sprite.svg`. Each symbol is `<symbol id="ic-<key>" viewBox=...>`.
- Catalogue: `<SP>/design/icons/icons.json` (key → title, source, file). A visual sheet is `<SP>/design/icons/_preview.png`; look at it.
- Keys:
  - **Organization and accounts:** organization, account, management-account, ou, account-group, aws-cloud, region-group.
  - **Network groups:** vpc-group, private-subnet, public-subnet, datacenter-group.
  - **Network resources:** tgw, tgw-attachment, router (route table), igw, nat, eip, vpc-endpoint, vpn-connection, vpn-gateway, alb, network-firewall, route53, hosted-zone, flow-logs.
  - **Compute and data:** ec2-instance, rds, s3-bucket.
  - **Identity:** iam-role, iam-permissions, identity-center, credentials.
  - **Security and logging:** cloudtrail, guardduty, security-hub.
  - **General:** internet, internet-dark, users, users-dark, client, firewall-generic, generic-app (unknown SaaS / vendor account), globe (IP range / partner).
  - **Vendor logos:** okta, github, githubactions, datadog, snowflake, google, statuspage.
- **How to use it:** the mock must stay self-contained. Copy the `<symbol>` elements you use into your SVG's `<defs>`, and place them with `<use href="#ic-<key>" x y width height/>`. Use 28–40 px for resources and 16–20 px for group-box corner icons.
- **Unidentified account (999988887777):** use account or generic-app plus your UNIDENTIFIED chip.
- **On-prem hq-datacenter:** datacenter-group plus vpn-connection.

## Everything else stays
Keep the layer contract and presets from `<SP>/design/LAYERS_BRIEF.md`. Keep the facts, including decision 3 as in `<SP>/draft/epr.json` mock.scenarios[2]:
- condition: SourceVpce = vpce-0a1b OR SourceIp = 3.120.0.10;
- satisfied: prod via the endpoint, and dev via NAT 3.120.0.10;
- not satisfied: partner-office, GitHub runners, the internet;
- unknown: hq-datacenter;
- not bound: 999988887777.

Also keep:
- the render checker (`node <SP>/design/render.js <svg> <outprefix> --layers <list>`), which now correctly ignores hidden groups;
- the safety rules: local only, no AWS, no publishing.

Report:
- the visible-text count per preset, before and after;
- the overlap counts per preset;
- the icons you used;
- anything you could not map to an icon.

## Network view must show connections explicitly (user feedback, from a screenshot of the 3D Network plane)
"When you show only the network it's hard to distinguish what is connected to what." The screenshot showed icons floating inside VPC boxes with a few short grey stubs, and no way to tell which VPC attaches where or where traffic goes. Fix this in every design:
- Draw every network connection as an explicit line from end to end. Never use a stub that stops short.
  - Each VPC to its TGW attachment to the TGW.
  - The VPN to the TGW and to hq-datacenter.
  - The IGW to the VPC it serves, and to the internet.
  - NAT 3.120.0.10 in the egress VPC to the egress IGW.
  - vpce-0a1b inside the shared VPC.
  - The inspection VPC with its attachment, marked "no route uses it".
  - Peering: none.
- Give each connection type its own line style and say so in the legend: TGW attachment, internet path, VPN, endpoint path, latent rule.
- Show traffic direction with arrowheads where routes send traffic: for example dev 0.0.0.0/0 → TGW → egress → NAT → IGW, and prod 0.0.0.0/0 → its own IGW.
- Every resource icon sits clearly inside its VPC or subnet box, and the box has the VPC name in the corner, so containment is unambiguous.
- Draw the TGW route table as its own node (the `router` icon) with association lines to each attachment.
- Interactive designs (stack3d): hovering or selecting a network node highlights its neighbours and the connecting lines, and fades the rest.
- Static designs: in the network preset, label each connection line briefly (for example "att-dev", "0.0.0.0/0") inside the `detail` layer.

## Every path and connection must be distinguishable (user feedback, highest priority)
"Make sure all paths and connections are distinguishable. Change the palette or the design to match that. A rectangle is not a must; anything will go."
You may depart from the page tokens and from rectangular boxes if that makes connections clearer.
- **A dedicated connection palette, validated for colour-blind safety.** Give each connection type one hue, used in both light and dark:
  - TGW attachment
  - internet path
  - VPN
  - endpoint path
  - NAT egress
  - identity trust
  - SSO assignment
  - data access
  - resource-policy grant
  - latent rule

  Run the validator with the mode's surface before using the palette:
  `node /tmp/claude-1000/bundled-skills/2.1.316/ffe6595b89299e852d6ea4cdae3880fc/dataviz/scripts/validate_palette.js "<hex,...>" --mode light`, then the same with `--mode dark`. Never rely on colour alone. Pair each hue with a distinct dash pattern or line weight, and with an end marker (arrow, circle, bar, diamond).
- **No two lines share a corridor unless they are bundled and labelled.** Route lines in separate lanes or offsets. Where lines must cross, cross at right angles with a small gap or bridge, so the reader can follow each one.
- **Each path is traceable from end to end.** Endpoints are visibly attached to their icons (a small connector dot), not ending near them. Long paths get a short label at each end in the `detail` layer.
- **Shapes are free.** Use rounded hulls, pills, circles, ribbons or a hexagonal layout if they separate things better than nested rectangles. Containment should be obvious at a glance.
- **Highlighting works.** In interactive designs, hovering a line or node lights its whole path and fades the rest. In static designs, the network and identity presets must still read clearly with every line visible.
- **Check it.** In your render step, look specifically at whether any two connections could be confused, and report how you ensured they can't. Include the validator output.

## The outside world is spheres around the estate, not a layer (user feedback)
"Anything outside should look like a sphere outside and not a layer. So it would always appear that an IGW is connected to the internet, represented by a globe (WWW). Then hopefully the globes in the background could be used as a way to jump from SaaS to SaaS (or different clouds) contexts, along with the additional extensions to the tool and the data."
- **The internet** is one large globe (WWW) behind or around the estate. Every IGW, NAT/EIP and public ALB visibly connects to it with the internet-path line style, so "this is how it reaches the internet" is always obvious. Ranges that arrive over the internet attach to the globe's surface as small markers: partner-office 203.0.113.0/24, the 18.200.0.0/16 cloud range, GitHub-hosted runners and the dangling 3.120.55.21.
- **Each outside party** is its own smaller sphere, carrying its logo or recon chip: Okta, GitHub, Datadog, Snowflake, Google Workspace, Statuspage, Northwind MSP, the unidentified 999988887777 and hq-datacenter (which reaches over the VPN, not the internet).
  - The spheres sit outside the estate, in the background ring or orbit.
  - Each connects to what it reaches with the matching connection style.
  - Spheres for parties that come through the internet sit on or near the WWW globe. VPN or private links bypass it.
- **Spheres are future context portals.** Each sphere is a door into that party's own context, because later connectors (GitHub, Okta, Snowflake, other clouds) will scan the party behind the pipe.
  - In the mock, show this affordance: a subtle "open context" ring or arrow on hover in interactive designs, or an annotation in static designs.
  - Show one sphere as "connector not installed" (dimmed, "scan with a connector · later"), and one as an example of the jump: GitHub, showing that its repositories and workflows would appear as its own small stack or plane when opened. This is a mock-up only.
- **Recon classes** (OURS, NAMED, VENDOR, CLOUD RANGE, SPECIAL, UNIDENTIFIED) appear as the sphere's rim style and a small chip, not as words.
- **Layer contract:** spheres and their pipes keep the `outside` token. The WWW globe itself is `outside network`.
- **Stack3d:** remove the Outside plane. Render the spheres in 3D around the stack: the WWW globe large and behind; parties orbit at the identity or network height of the plane they connect to. Keep them shaded as spheres (radial gradient from tokens), billboarded logos, and sorted by depth correctly. Hovering a sphere lights its pipes.
- **2D designs:** turn the outside band into a ring or arc of spheres around the organization, with the WWW globe as the large backdrop sphere where the layout allows. Keep the pipes explicit.

## REPLACES the party spheres: regions on the WWW globe, sized by scanned footprint (user feedback, latest)
"No party spheres, but maybe regions on the globe to represent the services the internet has. The sizes of the regions (or points) should be affected by how big the operations that were scanned by the scanner are."
- Remove the separate party spheres. There is ONE WWW globe. Each internet-reachable outside party is a region (a patch or blob on the globe's surface) or, if small, a point, with its logo or recon chip on it.
- **Size encodes the scanned footprint:** the area is proportional to footprint, so the radius is proportional to sqrt(footprint). The footprint is the number of inventory relationships the scanner found that link the party to the estate (trusts, grants, assignments, SG rules, DNS records, routes), weighted by privilege: admin ×3, write ×2, read or network ×1. Say this in the legend ("size = scanned footprint") and show the number in the `<title>`.
- Use exactly these sample footprints, so all designs agree:

  | party | footprint | why |
  |---|---|---|
  | Okta | 10 | SAML into Identity Center (1), plus AdministratorAccess assigned in 3 accounts (3 × admin 3) |
  | GitHub Actions | 4 | OIDC provider (1), plus a trust to ci-deploy, which escalates to admin (3) |
  | Northwind MSP 555544443333 | 3 | trust to msp-support with AdministratorAccess |
  | Snowflake | 2 | a trust and a datalake read |
  | 999988887777 (unidentified) | 2 | write grant on artifacts |
  | Datadog | 1 | a read-only trust |
  | partner-office 203.0.113.0/24 | 1 | SG rule 443 |
  | 18.200.0.0/16 cloud range | 1 | latent SG rule |
  | legacy.example.com → 3.120.55.21 | 1 | dangling DNS |
  | Google Workspace | 1 | MX record |
  | Statuspage | 1 | CNAME |

- **Placement on the globe:** group regions loosely by kind (IdPs and CI together, SaaS, vendor accounts, IP ranges and cloud space, DNS-only services). Recon class is the region's rim style plus a tiny chip.
- **Pipes leave the globe from each region's location,** in that party's connection style, and go to what it reaches. Every IGW, NAT/EIP and public ALB connects to the globe's body with the internet-path style.
- **hq-datacenter is not on the internet.** Show it as a separate anchor off the globe (datacenter group icon) linked by the VPN style.
- **Portal affordance moves onto the regions:** GitHub's region shows "open context", and Snowflake's is dimmed as "connector later".
- **Stack3d:** the globe stays large behind or around the stack. Regions sit on its 3D surface and rotate with it, kept facing the viewer by shading and occlusion. Region sizes follow the footprint table.

## The globe obeys the layers (user feedback, important)
"If I want to look only at the network layer, I don't care about Okta, but I want the visualization of the IGW internet connection or a VPN."
- Tag every globe region by what kind of relationship it has, and let the layer rule hide the rest.
  - **Identity parties are `outside identity`:** Okta, GitHub Actions (OIDC), Northwind MSP, Datadog, Snowflake. They vanish in the network preset.
  - **Data-only parties are `outside data`:** 999988887777's grant.
  - **DNS-only services are `outside recon`:** Google Workspace, Statuspage, legacy.example.com.
  - **Network parties are `outside network`:** the internet itself, partner-office 203.0.113.0/24, the 18.200.0.0/16 cloud range and GitHub-hosted runners, as internet sources.
- **The WWW globe body is `outside network`.** In the network preset the globe must read clearly as the internet. Show prominently:
  - **Internet gateways:** every IGW (prod's own, egress) connected to the globe body, in the internet-path style with direction arrows.
  - **Egress:** NAT 3.120.0.10, and its EIP as a point where it meets the globe.
  - **Inbound public:** the public ALB and its 0.0.0.0/0 and 443-from-partner inbound.
  - **VPN:** hq-datacenter over the Site-to-Site VPN (off the globe, VPN style) into the TGW attachment, with its tunnels shown in `network detail`.
- **Footprint size is per kind.** A network region's size uses its network footprint: partner-office 1, 18.200.0.0/16 1, internet inbound to prod (0.0.0.0/0 on the ALB and IGW) 3. Identity regions keep the identity footprints from the table above.
- **Check the network preset specifically:** it must show no IdP, SaaS or vendor regions. It must show the internet globe, every IGW/NAT/EIP connection to it, public inbound, and the VPN to hq-datacenter, each traceable from end to end.
