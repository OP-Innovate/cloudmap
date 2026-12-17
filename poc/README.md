# cloudmap proofs of concept

Status 20 Nov 2026. Everything here runs offline: a local AWS emulator (moto) with fake credentials, and an offline Terraform with a local provider mirror. Nothing contacts AWS or reads `~/.aws`.

```
scan (scanner/) ──> inventory .cmap.sqlite ─┬─> viewmodel/ ──> view.json ──> generator/ ──> map (3D stack, Explorer, Matrix)
                                            └─> terraform/ ──> Terraform: repro | clone | restore | codify, + gap ledger
```

| Part | Folder | State |
|---|---|---|
| Scanner (engine, access, collectors, connections) | `scanner/` | works end to end on the emulator estate; 7/7 end-to-end checks |
| View-model builder | `viewmodel/` | builds a valid view.json from any inventory; map tests being made data-driven |
| Map generator | `generator/`, `views/`, `schema/` | done |
| Terraform generator | `terraform/` | done: repro, clone, restore, components |
| Sample inventories | `inventory/` | `sample.cmap.sqlite` (good) and `build_current.py` (six ClickOps breakages) |

The tests need the offline toolchain (Python venv with boto3/moto, Playwright, Terraform + provider mirror), which lives outside the project. Point `CMAP_TOOLCHAIN` at the folder holding `motoenv/`, `bin/terraform` and `build/terraform-repro/`.

---

# Map: view.json → interactive map

ONE intermediate file (`view.json`, schema `cmap-view/1`), ONE generator, ONE offline HTML file with the three chosen views: the 3D stack (default), Explorer and the reachability matrix, with selection linked between them.

## Run
```
python3 generator/cloudmap_map.py --from sample/view.json --views stack3d,explorer,matrix -o out/cloudmap-map.html
python3 generator/cloudmap_map.py --from sample/view.json --check      # validate only
python3 generator/cloudmap_map.py --list-views
```
Then open `out/cloudmap-map.html` in a browser. It works offline and makes no network requests.

## Layout
- `schema/cmap-view-1.schema.json`: the view-model contract.
- `sample/view.json`: the invented organization. `sample/build_view.py` rebuilds it.
- `generator/`: `cloudmap_map.py` (validates, filters icons, bundles, deterministic output), the shell (`shell.*`) and `assets/` (official AWS icons and vendor logos, colour tokens).
- `views/stack3d`, `views/explorer`, `views/matrix`: data-driven renderers, with no hard-coded positions or facts.
- `tests/`: Playwright and Python tests per part. They expect Playwright and jsonschema, which live in the planning workspace, so adjust the paths if you run them elsewhere.
- `CONTRACT.md`: the runtime API (`window.CM`, the selection bus, events) and the model summary.

Read-only by design: the generator reads only `view.json`, never AWS and never the inventory.

---

# Terraform PoC: inventory → Terraform

Proves that the lossless inventory (sealed SQLite, schema 1.0) is the source for `cloudmap terraform`. view.json is the map's drawing model and drops configuration, so Terraform is generated from the inventory, not from view.json. See `TF_CONTRACT.md`.

## Run
```
python3 inventory/build_sample.py                       # rebuilds inventory/sample.cmap.sqlite (byte-identical)
python3 terraform/tfgen.py --inventory inventory/sample.cmap.sqlite -o out/terraform
python3 terraform/provider_schema.py validate out/terraform --report out/terraform/schema_report.md
```
`--validate` on tfgen (and the tests) also runs offline `terraform init` / `validate` / `fmt -check`. That needs the hermetic toolchain (Terraform 1.17.2 plus a local hashicorp/aws 6.73.0 mirror), which is not copied here. Point `CMAP_TOOLCHAIN` at the folder that holds `bin/terraform` and `build/terraform-repro/`.

## Layout
- `inventory/`: `schema.sql` (39 tables), `build_sample.py` and `sample.cmap.sqlite` (151 resources, 231 edges, 15 redacted values, planted flaws), `reader.py` (read-only API), `canon.py` / `proto.py` (canonical JSON, table digests).
- `terraform/tfgen.py` + `mappings/`: one mapper per area (network, compute, data, iam, org, security, dns).
- `terraform/provider_schema.py` + `aws_provider_schema.json.gz`: offline AWS provider schema; checks every attribute, import support and coverage.
- `out/terraform/`: the generated tree. Root `versions.tf` / `providers.tf` (one assume-role provider alias per account × region, no credentials) / `variables.tf` (sensitive variables), `org/`, one module per `<account>-<id>/<region>/` with an `imports.tf`. Also `gap_ledger.json` / `.md` and `schema_report.md`.
- `tests/tf_*.py`: inventory, generator and schema tests.

## Results on the sample estate
- `terraform validate` and `fmt -check` pass; schema check 0 errors, 0 warnings; output is byte-identical across runs.
- 225 resource blocks in 9 modules, every one with an import block, so applying adopts instead of recreating.
- Gap ledger (all 151 rows): 116 fully generated, 9 partial (GuardDuty features, target group registrations, RDS write-only password), 7 import only (member accounts), 19 not expressible (Identity Center reserved roles and SAML providers, AWS-managed SCPs, apex NS/SOA, the management account, placeholder rows).
- No redacted value appears in any `.tf` file; each becomes a `sensitive` variable, or a ledger entry when Terraform has no argument for it.
- Limit: import ids are syntax-checked only. Only a `terraform plan` against the real account confirms each one resolves.
- Scanner requirement found by the PoC: collect `ec2:DescribeSecurityGroupRules`, because the rule ids are needed for import.

## Modes (added 20 Nov)
- `--mode repro` (default): every setting explicit; imports everything. Ledger tiers: full / full_operator_input (secrets) / reflected_read_only / not_captured / not_yet_mapped.
- `--mode clone`: a complete duplicate into a new organization; account ids, ARNs, emails and globally unique names are variables; two-stage bootstrap. Output `out/terraform_clone/`.
- `--mode restore --good GOOD.sqlite --current CUR.sqlite`: revert ClickOps changes; `restore_diff.md` lists every change. Output `out/terraform_restore/`.
- `components/`: copy-paste modules per component and a snippet per resource, with `index.json`.

Read-only by design: the generator reads only the inventory, never AWS.


---

# Scanner: AWS → inventory

Design: `../docs/scanner-design.html` (architecture, access, three collector tiers, completeness, coverage tables). Shared contract: `SCANNER_CONTRACT.md`.

## Run (against the emulator only)
```
cd scanner
CMAP_OFFLINE=1 python -m cloudmap_scan scan --out scan.cmap.sqlite --endpoint-url http://127.0.0.1:PORT \
    --role-template 'arn:aws:iam::{account}:role/cloudmap-readonly' --management-account 111100000000 --regions us-east-1
python -m cloudmap_scan scan --resume ...            # continue after a crash; same result
```
With `CMAP_OFFLINE=1` the scanner refuses any endpoint that is not local. Access options: `--role`, `--role-template`, `--roles`, `--hub` + `--spoke-role`, `--profile`, `--sso-start-url` + `--sso-region`, `--ambient`.

## Layout
- `cloudmap_scan/engine/`: work queue (resumable), the single call wrapper (pagination, outcome classes, retries, rate limits, circuit breaker), read-only guard, capture-time redaction, offline switch, sessions.
- `cloudmap_scan/access/`: role, role-set, hub chain, profile, SSO, ambient providers; planner with per-call fallback and provenance.
- `cloudmap_scan/discovery/`: organization and Regions.
- `cloudmap_scan/collectors/curated/`: hand-written collectors for every sample type, account settings, RAM.
- `cloudmap_scan/collectors/modeldriven/`: collectors built at runtime from botocore models for all 440 services; `overrides/*.yaml`.
- `cloudmap_scan/edges/`: generic references, network, policy, SSO, cross-account stitching, outside parties.
- `cloudmap_scan/store/writer.py`, `audit/completeness.py`: the sealed inventory, coverage rows and gaps.
- `fixtures/`: the sample org built in moto (`estate.py`), fault injection (`chaos.py`), `MOTO_GAPS.md`.

## Tests
`scanner/tests/test_core_*` (19), `test_cur_*` (48, 1 skipped), `test_tb_*` (32), `test_fx_*` (21), `test_e2e_scan` (7: scan under faults, resume after a kill, no secrets on disk, Terraform validates, map renders, writes refused, model-driven tier linked). Run with the env from `SCANNER_CONTRACT.md`:
```
cd scanner/tests && env AWS_ACCESS_KEY_ID=testing AWS_SECRET_ACCESS_KEY=testing AWS_SESSION_TOKEN=testing \
  AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true CMAP_OFFLINE=1 \
  $CMAP_TOOLCHAIN/motoenv/bin/python -W ignore -m unittest discover -p 'test_*.py'
```
Emulator limits (VPN tunnel options, 5 of 6 EC2 account-setting calls, firewall policies, and others) are listed in `fixtures/MOTO_GAPS.md`; a real account returns those fields.

---

# View-model builder: inventory → view.json

`python3 viewmodel/build_view.py --inventory X.cmap.sqlite -o view.json [--ip-ranges ip-ranges.json]`, then `python3 generator/cloudmap_map.py --from view.json --views stack3d,explorer,matrix -o map.html`.
Derives nodes, edges, globe regions, findings (`rules.py`), attack paths, resolver decisions (`resolver.py`, evaluates the policies) and the matrix from inventory data only. From the sample inventory it reproduces all 15 findings, 5 paths and 3 decisions of the hand-written sample.
