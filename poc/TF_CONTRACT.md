# cloudmap terraform PoC: shared contract

POC = /tmp/claude-1000/-mnt-c-Users-miace-Desktop-personalProjects-cloudmap/366df38c-3f7a-42e1-bfb8-df6a21bac69c/scratchpad/poc
SP  = POC/..

**Goal:** prove that the lossless inventory (the sealed SQLite file) is the intermediate from which `cloudmap terraform` generates valid, reviewable Terraform for a hand-built (ClickOps) estate. The output has references instead of literals, import blocks so nothing is recreated, sensitive variables for redacted values, one provider alias per account and region, deterministic output, and a three-tier gap ledger (expressible / partially expressible / not expressible) for everything Terraform can't carry.

**Why not view.json:** view.json is the map's drawing model and drops most configuration. The inventory keeps the full Config-item-shaped `configuration` for each resource, so Terraform comes from the inventory. Later, the view-model builder reads the same inventory.

## Files and owners
| Path | Owner |
|---|---|
| `POC/inventory/schema.sql` | copy of `SP/build/inventory/schema.sql` (schema 1.0, 39 tables); the inventory agent may add rows to `type_map` / `edge_kind` only |
| `POC/inventory/build_sample.py` → `POC/inventory/sample.cmap.sqlite` | inventory agent |
| `POC/inventory/reader.py` | inventory agent; the API below |
| `POC/terraform/tfgen.py` (+ `POC/terraform/mappings/*.py`) | generator agent |
| `POC/terraform/provider_schema.py` | schema agent; offline AWS provider schema access and HCL attribute checks |
| `POC/out/terraform/` | generated output |
| `POC/tests/tf_*` | each agent's tests |

Write only your own files. Python 3 with the standard library only (sqlite3, json, hashlib).

## Reader API (`POC/inventory/reader.py`)
```python
inv = open_inventory(path)            # read-only (file: URI mode=ro), checks the meta.schema_version
inv.scan()                            # dict: org_id, scan_id, partition, regions_read...
inv.accounts()                        # [{account_id, name, ou_path, is_management, access_status...}]
inv.org()                             # {root, ous:[...], policies:[{id,name,kind,content(json),targets:[...]}]}
inv.resources(type=None, account=None, region=None)   # iterator of Resource rows (dicts with configuration/supplementary/tags parsed)
inv.get(uid)                          # one resource or None
inv.edges(src=None, rel=None, dst=None)
inv.redactions_for(uid)               # [{json_pointer, kind, fp, len_bucket}] for the resource's source call
inv.gaps()                            # coverage gaps
```
Resource `configuration` follows the AWS API / AWS Config item shape for its `resource_type`: `AWS::EC2::VPC`, `AWS::EC2::Subnet`, `AWS::EC2::RouteTable`, `AWS::EC2::InternetGateway`, `AWS::EC2::NatGateway`, `AWS::EC2::EIP`, `AWS::EC2::TransitGateway`, `AWS::EC2::TransitGatewayAttachment`, `AWS::EC2::TransitGatewayRouteTable`, `AWS::EC2::VPCEndpoint`, `AWS::EC2::SecurityGroup`, `AWS::EC2::NetworkAcl`, `AWS::EC2::VPNConnection`, `AWS::EC2::CustomerGateway`, `AWS::EC2::VPNGateway`, `AWS::EC2::Instance`, `AWS::ElasticLoadBalancingV2::LoadBalancer`, `::Listener`, `::TargetGroup`, `AWS::RDS::DBInstance`, `AWS::S3::Bucket` (with supplementary policy, public access block, encryption, versioning, ownership controls), `AWS::IAM::Role` (with inline and attached policies, trust policy), `AWS::IAM::InstanceProfile`, `AWS::IAM::OIDCProvider`, `AWS::IAM::SAMLProvider`, `AWS::SSO::PermissionSet` and `AWS::SSO::Assignment`, `AWS::Organizations::OrganizationalUnit`, `::Account`, `::Policy`, `AWS::CloudTrail::Trail`, `AWS::GuardDuty::Detector`, `AWS::Route53::HostedZone` and `::RecordSet`, `AWS::NetworkFirewall::Firewall`, `AWS::KMS::Key` (optional).

Secrets are never stored. A redacted value appears as the inventory marker string `"⟦redacted:hmac-sha256:<kid>:<hex>⟧"` (or as defined by the inventory design's `canon.py` / marker rules in `SP/build/inventory/`). The generator must turn every marker into a `sensitive` variable, never a literal.

## Generator CLI
```
python3 POC/terraform/tfgen.py --inventory POC/inventory/sample.cmap.sqlite -o POC/out/terraform [--accounts ID,...] [--regions ...] [--mode codify|repro]
```
Output layout:
```
out/terraform/
  README.md                        # how to review, init offline, plan and import
  versions.tf                      # required_providers aws pinned to the mirror's version
  providers.tf                     # one aliased provider per account x region (assume_role ARN variable, never credentials)
  variables.tf                     # sensitive variables for every redacted value and every role ARN
  org/                             # Organizations: OUs, accounts (import only), SCPs/RCPs and their attachments
  <account_name>-<id>/<region>/
     network.tf  compute.tf  data.tf  iam.tf  security.tf  dns.tf
     imports.tf                    # import { to = ..., id = ... } for every generated resource
  gap_ledger.json  gap_ledger.md   # per resource: tier, missing or approximated attributes, reason, inventory uid and evidence
```
Rules:
- **References, not literals:** use references inside the same account and region (`aws_vpc.prod.id`). Across accounts or regions use data sources or variables, documented in the ledger.
- **Names:** stable, readable resource names derived from Name tags or the id, deduplicated deterministically.
- **No defaults:** never emit provider defaults or read-only attributes (the schema tool decides).
- **Determinism:** sorted output, the same input produces byte-identical files, and `terraform fmt -check` passes.
- **Ledger tiers:**
  - *expressible*: every captured attribute maps.
  - *partial*: some attributes are missing or approximated; list them.
  - *not expressible*: no Terraform resource exists, or creating it is not safe or not possible. Examples: Organizations accounts can only be imported, and Control Tower-managed resources are only partially expressible.
- **Read-only by design:** the generator reads the inventory only. It never calls AWS.

## Validation (offline, no credentials)
Run Terraform through the hermetic wrapper `SP/build/terraform-repro/tfenv.sh` with `SP/bin/terraform` (Terraform 1.17.2). The CLI config `SP/build/terraform-repro/tf.rc` points at a local provider mirror; reuse it or the mirror at `SP/build/terraform-repro/review/mirror`. The flow is `terraform init` (from the mirror only), then `terraform validate`, then `terraform fmt -check`. No plan or apply against AWS. Validating import blocks offline is limited to syntax; note that honestly.

## Quality bar
- Valid HCL for the whole sample estate.
- Every redacted value is a sensitive variable.
- Every attribute name exists in the provider schema.
- The gap ledger is complete (every inventory resource accounted for: generated, import-only, partial, or not expressible).
- Deterministic output.

Safety: local only, never AWS, never ~/.aws, never publish.

## Amendment (2026-11-20, user): full duplicate, copy-paste components, restore
The user's goals: (1) the Terraform builds a COMPLETE duplicate of the environment, up to the AWS cloud boundary, into a NEW organization, with the same behaviour, architecture and configuration. (2) Every component, down to a single resource, can be copied and pasted on its own. (3) Main use case: an app broke because of ClickOps, and DevOps wants to revert to a known-working state.

### Modes
- `--mode clone` (new org, create everything). Nothing is imported. Every identity-bound value becomes an input:
  - account ids → `var.account_ids[<logical>]`, emails → sensitive vars, the org root and OU ids → created resources;
  - every ARN that embeds an account id or partition is rebuilt from vars/references, never a literal of the old account;
  - globally unique names (S3 buckets, domain names, etc.) → `name_suffix` / explicit vars, ledgered.
  - Bootstrap order: org + OUs + accounts + SCPs, then per-account providers via `OrganizationAccountAccessRole` (configurable), then the workloads.
  - Delegated admins, trusted service access, Identity Center instance, CloudTrail org trail, GuardDuty org config are all reproduced.
  - The ledger lists everything that can't be duplicated (data plane, key material, EIPs, registrar delegation, AWS-owned objects, secrets the operator must supply).
- `--mode restore --good GOOD.sqlite --current CUR.sqlite` (same org). Config comes from the GOOD scan; import ids come from the CURRENT scan, matched by stable identity (id, else Name tag/logical key). Resources deleted since GOOD → create. Resources added since GOOD → listed only, with an optional `removed {}` / destroy suggestion, never automatic. Output includes `restore_diff.md` (what changed between the scans, per resource, per field) so `terraform plan` shows exactly the revert.
- `--mode codify` (same org, import as-is): the existing behaviour.

### Copy-paste components
- Every resource is emitted as a self-contained unit: its block plus the `variable`s / `data` lookups for anything outside it, and a small header comment listing its inputs and where they come from in this estate.
- Components (VPC with its subnets/routes/NACLs/SGs; an app stack (ALB + TG + instances + SGs + role); a bucket with its policy/PAB/encryption; an account baseline) are emitted as standalone modules under `components/<kind>-<name>/` (main.tf, variables.tf, outputs.tf) that work when copied alone into any root.
- An index `components/index.json` maps every inventory uid → component path, snippet path, terraform address. The map (view.json builder, later) uses it for a "Copy Terraform" action on any selected node.

The tool itself stays read-only. It only writes Terraform locally; people run plan/apply.
