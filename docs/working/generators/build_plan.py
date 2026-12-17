"""Builds the draft PLAN + METHOD objects and injects them into the plan page."""
import json, sys, re

PAGE = sys.argv[1]

PLAN = {
 "cmd_scan": "cloudmap scan",
 "cmd_map": "cloudmap map",
 "lanes": [
  {
   "cmd": "cloudmap scan",
   "kind": "Script 1 · scanner",
   "summary": "Starts from the organization, reads every reachable account and enabled Region through read-only APIs, and writes everything it saw into one sealed inventory file, verbatim except for redacted secrets. It never writes to AWS.",
   "stages": [
    {
     "name": "Organization discovery",
     "purpose": "Step zero of every scan: find the organization, its accounts, Regions and guardrails before any resource is read. A single account is an organization of one.",
     "tech": "sts · organizations · account:ListRegions",
     "details": [
      "`sts:GetCallerIdentity` runs through a regional endpoint, and root credentials are refused. `organizations:DescribeOrganization` then tells management account, delegated administrator, member and standalone apart; `AWSOrganizationsNotInUseException` means standalone.",
      "`ListRoots`, `ListOrganizationalUnitsForParent` and `ListAccountsForParent` walk the OU tree and keep each account's state and JoinedMethod. Suspended, closed and invited accounts without a scan role stay on the map as known but unscanned (CM-ORG-009).",
      "Policies are read per policy: SCPs, RCPs, and declarative, tag, backup and S3 policies with their targets, plus delegated administrators and trusted services. Each account's guardrail chain is computed offline; when the policies cannot be read, every permission result says so and a gap is recorded.",
      "Account tags (`organizations:ListTagsForResource`), each account's effective tag policy (`DescribeEffectivePolicy`) and the Tagging API's `GetTagKeys` and `GetTagValues` are read here too, because environment labels depend on them.",
      "Regions come from `account:ListRegions`, falling back to `ec2:DescribeRegions` with `AllRegions=true`. A disabled Region is recorded as blind, because it keeps its resources and its bill.",
      "A light landing-zone fingerprint (Control Tower, LZA, AFT or hand-built) reads organization data and member artifacts, so resources a landing zone owns are labelled before any Terraform is generated."
     ]
    },
    {
     "name": "Plan access and lock to read-only",
     "purpose": "Decide exactly which roles, accounts, Regions and calls the scan will use, and refuse everything else.",
     "tech": "access plan · botocore before-call guard · regional STS",
     "details": [
      "A botocore hook, armed before the first call, allows only the exact read calls each collector declares. Anything else raises an error before the request is signed.",
      "The plan holds the hub role `cloudmap-hub` plus one role ARN per account: `cloudmap-readonly` in members and `cloudmap-mgmt-readonly` in the management account. The guard allows `sts:AssumeRole` into those ARNs only, and into the fallback bootstrap role only behind its flag; a missing role or trust mismatch becomes a gap while the scan moves on.",
      "Where an SCP is predicted to deny a Region, one probe per policy chain and Region confirms it and the remaining calls are marked skipped. This keeps access-denied storms out of CloudTrail across large organizations.",
      "`cloudmap scan --plan` runs only organization discovery, then prints every remaining API call and IAM action. The user agent `cloudmap/<version> read-only` and the SourceIdentity `cloudmap-<operator>-<run>` mark every scanner call in CloudTrail."
     ]
    },
    {
     "name": "Collect in every account and Region",
     "purpose": "Per-service collectors page through read APIs in every planned account and enabled Region, with bounded concurrency.",
     "tech": "collector manifests · paginators · standard retries",
     "details": [
      "Each collector declares the calls it makes and the IAM actions they need, with Cloud Control under its real prefix (`cloudformation:ListResources`); the same manifest generates the scanner policy, the dry run and the permission tests.",
      "Each account gets one session, renewed at about 45 minutes because chained role sessions last at most an hour. About 32 workers run in total, at most 4 per account and Region, with `AssumeRole` capped at 50 per second and Organizations calls at half their published rate.",
      "IAM comes from one paginated `GetAccountAuthorizationDetails` call per account, plus per-user access-key, MFA and login-profile calls. Global services run once per account, and per-bucket S3 calls go to the bucket's own Region.",
      "Console defaults and Region settings are always collected: default VPCs, subnets, security groups, NACLs and main route tables, EBS default encryption, IMDS defaults, serial console access and block-public-access settings.",
      "Every attempt writes a coverage row per account, Region and type: ok, empty, denied (with the policy type and ARN when AWS names them), Region disabled, not enabled, throttled, error or skipped. An error never aborts the scan, and a denied call never reads as empty.",
      "High-volume types such as snapshots, AMIs and DNS records are captured in full or counted only, by configuration. A count-only result is marked summarized, so the gap stays visible."
     ]
    },
    {
     "name": "Capture and redact",
     "purpose": "Record every request and response as AWS sent it, with secrets removed before the first byte is written.",
     "tech": "botocore hooks · wire JSON · redaction rules · keyed HMAC",
     "details": [
      "Hooks on every client capture parameters and responses for every call and page, so no collector needs its own capture code. Each thread uses its own boto3 session, which keeps the hooks thread-safe.",
      "For JSON services cloudmap parses the wire body itself, so explicit nulls, fields newer than the installed SDK and timestamps survive as sent. For XML services a drift detector records element names the SDK model does not know.",
      "Never requested by default: secret values, S3 objects, instance user data and Lambda code. Lambda functions are read with `GetFunctionConfiguration`, which returns no code URL, and `--secret-scan` is an explicit opt-in that scans user data and code in memory and stamps a banner on every output.",
      "Values the API returns anyway, such as Lambda and container environment variables and CloudFormation parameters, become markers with a length bucket and a keyed fingerprint. The key lives outside the inventory file, so a reused or changed secret shows up without the value ever being stored.",
      "Account e-mails are stored as a keyed fingerprint of the local part plus the domain, after environment tokens such as `prod` in `aws+prod-pay@` are extracted into their own field; SNS e-mail and SMS endpoints get keyed fingerprints too. SQLite runs with `secure_delete`, and a CI test greps every output for planted canary secrets and expects zero hits."
     ]
    },
    {
     "name": "Breadth sources and reconciliation",
     "purpose": "Find what the curated collectors don't model, and check every count against a second source.",
     "tech": "Tagging API · Resource Explorer (existing index only) · Cloud Control · existing Config · CloudTrail · Cost Explorer",
     "details": [
      "Free sources without side effects run by default: the Tagging API, Resource Explorer `ListResources` only after `ListIndexes` shows an active user-owned index, counts from an existing customer-managed Config recorder, and a Cloud Control identifier sweep of listable types that have no collector. A first `ListResources` or `Search` can create an index and view, which is why the index check comes first.",
      "Each source records how complete its numbers are. The Tagging API never returns resources that were never tagged, and absence from Resource Explorer proves nothing.",
      "CloudTrail `LookupEvents` reads 90 days of write events in every enabled Region. A second pass filtered by EventName reads `AssumeRole`, `AssumeRoleWithWebIdentity` and `AssumeRoleWithSAML`, which CloudTrail records as read-only events, within the per-account and per-Region rate limit.",
      "Cost Explorer runs once per scan from `cloudmap-mgmt-readonly`, grouped by linked account and Region, within a request budget (default 10 requests, about $0.10). It is the one source that can show spend in a disabled Region, once Phase 7 confirms that it accepts the Region grouping.",
      "Reconciliation gives each account, Region and type a verdict, such as collector missing items, unmodelled type or activity without a collector. Every mismatch becomes a gap, and sightings no collector produced become discovered-only rows, so the map can say \"14 ElastiCache clusters not analysed\".",
      "Calls that create something or cost money are gated: Resource Explorer `Search` is never called, IAM report jobs are never started; The same evidence is read directly: ListUsers, GetLoginProfile, ListAccessKeys, GetAccessKeyLastUsed, ListMFADevices and RoleLastUsed from GetAccountAuthorizationDetails, plus GetCredentialReport only if a report already exists, and the full Cloud Control `GetResource` sweep needs `--deep cloudcontrol`. The deep sweep skips types whose read handler needs data-plane or billable permissions, using an exclusion list built from the pinned CloudFormation schemas."
     ]
    },
    {
     "name": "Link and stitch across accounts",
     "purpose": "Turn raw IDs and ARNs into relationships, each with the evidence that proves it, across every scanned account.",
     "tech": "ID, ARN, unique-ID and AZ-ID indexes · owner precedence",
     "details": [
      "Linking starts after every account and Region has finished. Every edge records its evidence as an API call plus a JSON pointer into that response.",
      "Each resource gets one canonical row, owned by its account and filled from the owner's own view. Other accounts' views add observations, RAM shares become edges, and conflicts are kept with their source.",
      "Unresolved targets are classified: other account, AWS-managed, service principal, outside party, dangling (a deleted security group or a missing bucket, which can be a takeover candidate) or a deleted principal's unique ID. Each becomes a placeholder node with a reason and a gap.",
      "Joins across accounts use AZ IDs, because each account maps AZ names to physical zones differently. Organization membership comes from Organizations data, and RAM's own 'external' flag is ignored.",
      "From the first demo, a spoke shows the hub's Transit Gateway and shared subnets as placeholders. Full stitching of hub route tables, propagations, shared VPCs, private DNS and PrivateLink follows in the landing-zone phase."
     ]
    },
    {
     "name": "Find and label",
     "purpose": "Mark what was built by hand in the console, what another engine manages, and who changed it recently.",
     "tech": "console fingerprints · stack and tag ownership · CloudTrail event history (90 days)",
     "details": [
      "Console fingerprints include launch-wizard security groups, rds-ec2 group pairs, `<function>-role-<random>` Lambda roles and console KMS key policies. Each label carries its evidence and a strength (hint or definitive), and unverified name patterns never raise findings on their own.",
      "Resources managed by CloudFormation, Control Tower, Elastic Beanstalk, Auto Scaling or EKS are labelled with their engine, so adopting them into Terraform does not create two owners.",
      "Creator and channel (console, CLI, SDK, IaC, root) come from API creation fields and CloudTrail. Where neither covers a resource, it reads \"unknown (older than 90 days, no trail or Config)\".",
      "Effective values are marked as AWS defaults or inherited, for example S3 default encryption since 2023 or log retention set by an account policy, so the map never credits a control nobody configured."
     ]
    },
    {
     "name": "Seal the inventory",
     "purpose": "One immutable SQLite file per scan, sealed with a content hash and, when a recipient is set, encrypted with age.",
     "tech": "sqlite3 (stdlib) · single writer thread · age (pyrage)",
     "details": [
      "A single supervised writer thread commits each scope atomically, so an interrupted scan can resume; if the writer dies, the scan fails instead of hanging.",
      "The seal copies rows in primary-key order into a fresh `<org>-<scan_id>.cmap.sqlite`, numbers API calls in a fixed order and hashes the canonical export, so two seals of the same data are byte-identical. The file is written with mode 0600.",
      "With `--encrypt-to`, the sealed file becomes `<org>-<scan_id>.cmap.age` and readers decrypt it into memory; a JSON lines export written with `--export` is encrypted to the same recipients. Encryption ships in the MVP because the inventory is an attack-surface blueprint from the first scan.",
      "Working files stay on the Linux filesystem: under WSL, drvfs mounts such as `/mnt/c` cannot give files strict permissions, so cloudmap refuses to work there and warns for sealed copies. It also checks for SQLite 3.37 or newer before writing.",
      "The scan exits non-zero when an enabled Region has an error or access-denied result that nobody accepted, and every output then carries a banner."
     ]
    }
   ]
  },
  {
   "cmd": "cloudmap map",
   "kind": "Generator · security map",
   "summary": "Builds the interactive report straight from the inventory file, so settings Terraform can't express still appear. No AWS SDK and no network: results go to derived.db and one offline HTML file.",
   "stages": [
    {
     "name": "Open and verify",
     "purpose": "Open the inventory file read-only and refuse anything that looks tampered with.",
     "tech": "sqlite3 read-only URI · hardened open · age decryption in memory",
     "details": [
      "Views and triggers stored in the file are switched off, the schema is untrusted and an integrity check runs first. cloudmap creates its own per-type views, such as `aws_ec2_instance`, at open time.",
      "The content hash and schema version are checked, and files newer than the reader are refused. Encrypted inventories are decrypted into memory and never written to disk in clear.",
      "derived.db records which inventory hash it was built from, so new checks run on old scans without a rescan."
     ]
    },
    {
     "name": "Facts",
     "purpose": "Work out what is effectively true before any check runs.",
     "tech": "stdlib ipaddress · offline SCP and RCP chains",
     "details": [
      "Effective route table per subnet (explicit association, else the main table), internet routes, NACLs both ways, public addressability and the effective IMDS setting.",
      "Which role each workload holds, through instance profiles and Lambda execution roles.",
      "Guardrails per account: which SCPs and RCPs apply, which Regions they deny, and organization-level settings such as S3 Block Public Access and declarative EC2 policies.",
      "When an input could not be read, the fact is marked conditional and no value is assumed."
     ]
    },
    {
     "name": "Security graph",
     "purpose": "Containment plus typed security edges, built to answer questions about reach and control.",
     "tech": "org → OU → account → Region → VPC → AZ → subnet → resource",
     "details": [
      "Edges: network reach (with ports), load balancer forwarding, has-role, can-assume, privilege escalation, data read and write, and organization powers such as deploying StackSets to every member.",
      "Each edge carries a one-line reason, its evidence and a certainty: definite, conditional or unknown. Cross-account edges also record whether one side or both sides confirm them.",
      "Discovered-only resources appear as grey nodes and unresolved targets as dashed edges, so gaps are drawn where they are."
     ]
    },
    {
     "name": "Name outside parties",
     "purpose": "Draw every party outside the organization as a pipe into what it can reach.",
     "tech": "cloudmap.toml registry · built-in catalog",
     "details": [
      "Outside parties are external AWS accounts, IP ranges, on-premises networks behind VPN or Direct Connect, SaaS identity providers and vendors.",
      "Names come from your `cloudmap.toml` registry first, then the scanned organizations, then the built-in catalog: AWS-documented service accounts, AWS's shared OIDC issuers and a dated snapshot of community vendor-account lists. Anything unmatched is flagged unidentified (CM-EXT-001).",
      "Each pipe shows the AWS-side gate (ExternalId, subject claim, source IP, organization condition) and how broad the trust is, from one named subject to a whole platform. Ranges you mark as trusted in `cloudmap.toml` lower the exposure rating.",
      "No registry names the owner of an AWS account ID, so cloudmap never guesses one and never probes AWS to find out. Nothing leaves the machine; if offline recon (tier 0a) ships in v1, it adds bundled range lists, still with no network calls."
     ]
    },
    {
     "name": "Analyse",
     "purpose": "Run checks, graph analyses and architecture detection, with proof.",
     "tech": "rules as data · three-valued IAM engine · Dijkstra / Yen k-shortest paths",
     "details": [
      "Checks map to AWS Security Hub (FSBP) and CIS v5.0.0 control IDs, so findings line up with tools the team already uses. Each result is pass, fail or unknown, and unknown is never shown as pass.",
      "Attack paths, blast radius per resource and per account, admin closure and choke points run in Python, so results are testable and identical across runs.",
      "Architecture facets (organization model, account roles, environment, ingress and egress, identity model, logging) each carry a value, a confidence level and evidence. Intent you declare in `cloudmap.toml` turns them into verdicts."
     ]
    },
    {
     "name": "Score and summarise",
     "purpose": "Turn findings into a short story a CISO can act on.",
     "tech": "likelihood × impact",
     "details": [
      "A risk headline generated from the top attack path, the top risks, choke points and a compliance roll-up, stamped with the scan hash, tool version and scan time.",
      "Changes since the previous scan, from the same comparison `cloudmap diff` runs: added, removed, changed, replaced, and not observed because of a coverage gap. A coverage drop never reads as a deletion."
     ]
    },
    {
     "name": "Layout and render",
     "purpose": "One offline HTML file that loads nothing and can send nothing.",
     "tech": "Cytoscape.js (vendored) · preset layout computed in Python",
     "details": [
      "A deterministic AWS-style layout keeps the same estate in the same place between scans. Large estates collapse into organization, OU, account and VPC tiers, keeping about 1,500 nodes and 3,000 edges visible.",
      "The home view follows a fixed rule: environment lanes when environments are clear, the organization tree when there are two or more OUs, otherwise the account map.",
      "A strict Content Security Policy with `connect-src 'none'`; every string is escaped, and large data is stored gzip-compressed in the page.",
      "Every node shows its coverage and its gap-ledger badge, so nothing missing from the Terraform stays invisible."
     ]
    }
   ]
  },
  {
   "cmd": "cloudmap terraform",
   "kind": "Generator · Terraform and gap ledger",
   "summary": "Generates plan-only Terraform from the inventory file, one root module per account, with a gap ledger for every captured setting it cannot reproduce. It works offline except for the opt-in `--readback` check, and rebuilding is the separate, opt-in `cloudmap repro`.",
   "stages": [
    {
     "name": "Choose one owner per object",
     "purpose": "hashicorp/aws first, then awscc, then a CloudFormation stack, then a scripted SDK step. One object never gets two owners.",
     "tech": "hashicorp/aws 6.73.0 · awscc 1.110.0 · pinned provider and CloudFormation schemas",
     "details": [
      "hashicorp/aws owns an object only if it covers every required and create-only field; otherwise the object moves down the list. The order is recomputed for each pinned provider release.",
      "Default VPC objects become `aws_default_*` adoptions. AWS-managed keys, managed policies and service-linked roles are referenced, never created.",
      "Objects another engine manages (CloudFormation, Control Tower, LZA, AFT, Elastic Beanstalk, Auto Scaling, EKS) are left out and recorded in the ledger.",
      "Every captured value is written explicitly, even when it equals the provider default, because console defaults differ from API and Terraform defaults."
     ]
    },
    {
     "name": "Write readable code",
     "purpose": "References, stable names and import blocks that could later adopt the live estate.",
     "tech": "ID → address index · import blocks with identity · jsonencode()",
     "details": [
      "One root module per account uses the per-resource `region` argument, so IAM and every Region resolve references inside one state. Literal IDs become references only when the values match exactly, and names are a slug plus a short hash, stable across scans.",
      "Import blocks use resource identities where the provider defines them, and imported resources get `prevent_destroy`. Resources owned by another account, such as a shared subnet or the hub's Transit Gateway, become data blocks with the owner recorded.",
      "Policies are written with `jsonencode()` of parsed objects, and `${` and `%{` are escaped, so plans show no whitespace diffs and no accidental interpolation.",
      "Redacted secrets become sensitive variables, or write-only `*_wo` arguments where the provider has them (38 in hashicorp/aws 6.73.0). Provider blocks assume the read-only role, so an accidental apply is denied."
     ]
    },
    {
     "name": "Gap ledger",
     "purpose": "Nothing is dropped silently.",
     "tech": "consumed JSON pointers vs captured fields · write-API input shapes · curated mappings",
     "details": [
      "Each generator records which captured fields it used; every remaining settable field becomes a ledger entry with a gap class, a fill strategy, a severity and a status.",
      "Settability comes from the write APIs' input shapes, the CloudFormation schema flags and curated mappings for the 15 to 20 types that make up most hand-built estates. Reason codes reuse the CloudFormation IaC generator's warning names where they fit.",
      "Scan results feed it too: fields the scan could not read become capture gaps, and engine-managed objects become exclusions.",
      "`cloudmap terraform --readback` is the one opt-in step of `cloudmap terraform` that calls AWS: a plan of cloudmap's own code and import blocks against the source, never with `-generate-config-out`. A plan with zero changes is the acceptance check, and any captured value Terraform cannot find becomes a candidate gap.",
      "It runs under the read-only role with a session policy that also denies `ec2:DescribeInstanceAttribute` and secret reads, and the provider's `assume_role` sets the SourceIdentity; a resource whose read needs a denied call stays unverifiable. The workspace, plan file and plan JSON stay on tmpfs and are redacted before anything is written."
     ]
    },
    {
     "name": "Validate",
     "purpose": "Prove the output is valid without touching AWS.",
     "tech": "provider schema subset · Terraform as an offline oracle",
     "details": [
      "Every block is checked against a committed subset of the provider schema, and `terraform fmt` must leave the files unchanged.",
      "`terraform validate` runs offline against a local provider mirror when Terraform 1.12+ or OpenTofu 1.12+ is installed. cloudmap never bundles Terraform, which has been BSL 1.1 since 1.6.0.",
      "In CI, a plan against the moto demo organization must show every resource as an import with zero changes."
     ]
    }
   ]
  }
 ],
 "scanner": {
  "summary": "`cloudmap scan` is cloudmap's own read-only boto3 scanner for Python 3.12 and newer. The weighted tool decision chose it (7.74 out of 10), and CloudQuery is not used. Every scan starts with organization discovery, fans out through a hub role to every reachable account and enabled Region, and seals one inventory file. Breadth comes in layers: about 20 hand-written collector types in the first demo and about 56 in the MVP, then the Tagging API, existing Resource Explorer indexes and Config data, and a Cloud Control sweep for everything else. Anything it cannot model or could not read becomes a coverage row or a gap, so unscanned is never clean.",
  "stages": [],
  "mvp_coverage": [
   {
    "group": "Organization and Regions",
    "why": "Step zero of every scan. It defines which accounts exist, which guardrails change what is effective, and who counts as outside the organization.",
    "tf_types": [
     "aws_organizations_organization",
     "aws_organizations_organizational_unit",
     "aws_organizations_account",
     "aws_organizations_policy",
     "aws_organizations_policy_attachment",
     "aws_organizations_delegated_administrator",
     "aws_account_region"
    ]
   },
   {
    "group": "Identity",
    "why": "Who can do what, and who can become whom. One authorization-details pass per account, plus per-user key, MFA and login-profile reads (metadata only).",
    "tf_types": [
     "aws_iam_user",
     "aws_iam_group",
     "aws_iam_user_group_membership",
     "aws_iam_role",
     "aws_iam_role_policy",
     "aws_iam_role_policy_attachment",
     "aws_iam_policy",
     "aws_iam_user_policy",
     "aws_iam_instance_profile",
     "aws_iam_access_key",
     "aws_iam_user_login_profile",
     "aws_iam_service_linked_role",
     "aws_iam_openid_connect_provider",
     "aws_iam_saml_provider",
     "aws_iam_account_password_policy"
    ]
   },
   {
    "group": "Network",
    "why": "Routes, gateways, security groups and NACLs decide what the internet can reach. NACL entries get their own collector because Cloud Control cannot list them.",
    "tf_types": [
     "aws_vpc",
     "aws_subnet",
     "aws_internet_gateway",
     "aws_egress_only_internet_gateway",
     "aws_nat_gateway",
     "aws_eip",
     "aws_network_interface",
     "aws_route_table",
     "aws_route_table_association",
     "aws_main_route_table_association",
     "aws_security_group",
     "aws_vpc_security_group_ingress_rule",
     "aws_vpc_security_group_egress_rule",
     "aws_network_acl",
     "aws_flow_log"
    ]
   },
   {
    "group": "Console defaults",
    "why": "What AWS creates in every Region of a hand-built account. Recorded in every enabled Region, never skipped, and adopted with `aws_default_*` resources in Terraform.",
    "tf_types": [
     "aws_default_vpc",
     "aws_default_subnet",
     "aws_default_security_group",
     "aws_default_network_acl",
     "aws_default_route_table",
     "aws_default_vpc_dhcp_options"
    ]
   },
   {
    "group": "Connectivity between VPCs and accounts",
    "why": "Recorded from each account's side in the MVP, so a spoke shows its attachments and peerings. Stitching them into one hub-and-spoke picture follows in the landing-zone phase.",
    "tf_types": [
     "aws_ec2_transit_gateway",
     "aws_ec2_transit_gateway_vpc_attachment",
     "aws_vpc_peering_connection",
     "aws_vpc_endpoint"
    ]
   },
   {
    "group": "Compute and front doors",
    "why": "Where workloads run and how traffic gets to them, including ASG-managed instances, IMDS settings and Lambda function URLs.",
    "tf_types": [
     "aws_instance",
     "aws_launch_template",
     "aws_autoscaling_group",
     "aws_lb",
     "aws_lb_listener",
     "aws_lb_listener_rule",
     "aws_lb_target_group",
     "aws_lambda_function",
     "aws_lambda_function_url",
     "aws_lambda_permission"
    ]
   },
   {
    "group": "Data and keys",
    "why": "The crown jewels: what is public, what is encrypted and who can read it. Secrets Manager is read as metadata only, and snapshots can be counted only.",
    "tf_types": [
     "aws_s3_bucket",
     "aws_s3_bucket_policy",
     "aws_s3_bucket_public_access_block",
     "aws_s3_bucket_ownership_controls",
     "aws_s3_bucket_acl",
     "aws_s3_bucket_server_side_encryption_configuration",
     "aws_db_instance",
     "aws_rds_cluster",
     "aws_db_snapshot",
     "aws_ebs_snapshot",
     "aws_dynamodb_table",
     "aws_kms_key",
     "aws_kms_alias",
     "aws_secretsmanager_secret"
    ]
   },
   {
    "group": "Region and account settings",
    "why": "Account and Region switches such as EBS default encryption and IMDS defaults change what is effective for every resource and are read in every enabled Region. IPAM pools and allocations show which address plan each VPC came from.",
    "tf_types": [
     "aws_s3_account_public_access_block",
     "aws_ebs_encryption_by_default",
     "aws_ebs_default_kms_key",
     "aws_ec2_instance_metadata_defaults",
     "aws_ec2_serial_console_access",
     "aws_vpc_block_public_access_options",
     "aws_ec2_image_block_public_access",
     "aws_ebs_snapshot_block_public_access",
     "aws_vpc_ipam_pool",
     "aws_vpc_ipam_pool_cidr_allocation"
    ]
   },
   {
    "group": "Detection",
    "why": "Whether anyone would notice an attack: \"not enabled\" is stored as a status and raised as a finding, per account and Region. Metric filters, alarms and SNS subscriptions feed CM-LOG-005, with subscription endpoints stored as keyed fingerprints.",
    "tf_types": [
     "aws_cloudtrail",
     "aws_guardduty_detector",
     "aws_config_configuration_recorder",
     "aws_securityhub_account",
     "aws_accessanalyzer_analyzer",
     "aws_cloudwatch_log_metric_filter",
     "aws_cloudwatch_metric_alarm",
     "aws_sns_topic_subscription"
    ]
   }
  ],
  "later_coverage": [
   "Hub-and-spoke stitching (landing-zone phase): Transit Gateway route tables, associations and propagations, RAM shares, VPC sharing from both sides, private hosted zone associations across accounts, Resolver rules and Route 53 Profiles, PrivateLink services and Network Firewall.",
   "Deep landing-zone reads through the management-account role: the Control Tower landing zone, controls and baselines, LZA and AFT, and security-service enrolment per account and Region.",
   "Front doors and DNS (identity phase): API Gateway v1 and v2, CloudFront, Route 53 public and private hosted zones, Route 53 Domains, ACM and Elastic Beanstalk, which feed CM-EXP-003 and the tier-0a DNS checks. Until then they appear as discovered-only rows, and the exposure view names them as not analysed.",
   "Identity phase: Identity Center permission sets and assignments, EKS access entries, EC2 Instance Connect Endpoint and Session Manager access.",
   "Containers, messaging and other data stores: ECS, EKS, ECR, SNS topics and SQS queues with their resource policies, EFS, ElastiCache, OpenSearch, Redshift and Backup vaults, plus WAF web ACLs and IP sets.",
   "Reachability through Cloud WAN, Direct Connect, VPN and VPC Lattice. The landing-zone phase reads the Cloud WAN policy and segments, and paths through these constructs show as gaps (CM-ARCH-014) until they are modelled.",
   "Optional cross-checks from tools you install and run yourself (hardening phase): Prowler OCSF findings and a Steampipe SQLite sweep, read with `cloudmap map --import <file>` into derived.db."
  ],
  "outputs": [
   {
    "file": "~/.local/share/cloudmap/scans/<org>-<scan_id>/",
    "contents": "One folder per scan, mode 0700, holding the files below; `cloudmap map` and `cloudmap terraform` write into it by default. `<org>` is a short name from `cloudmap.toml` that defaults to the organization ID (`o-…`) or, for a standalone account, the account ID, and `<scan_id>` is the first 8 hex digits of the scan's UUIDv7 (the full ID is in `meta`, and cloudmap adds digits if two scans would share a name)."
   },
   {
    "file": "<org>-<scan_id>.cmap.sqlite",
    "contents": "The sealed inventory and single source of truth (mode 0600): raw API responses, resources, relationships with evidence, the organization tree, coverage and redactions."
   },
   {
    "file": "<org>-<scan_id>.cmap.age",
    "contents": "The age-encrypted inventory, written with `--encrypt-to` and addressed to your team's recipients. Readers decrypt it into memory."
   },
   {
    "file": "derived.db",
    "contents": "Findings, the gap ledger, the rebuild ID map, architecture facets and outside-party pipes. It attaches the sealed inventory read-only and records which inventory hash it was built from."
   },
   {
    "file": "export/*.jsonl",
    "contents": "Canonical JSON lines in primary-key order, written only with `--export`, for local diffs between scans and for other tools. With `--encrypt-to` they are encrypted to the same recipients."
   },
   {
    "file": "scan.log.jsonl",
    "contents": "Audit log of every API call (operation, account, Region, status, timing), with no payloads."
   },
   {
    "file": "cloudmap.html",
    "contents": "The offline security map, generated by `cloudmap map`, with findings.csv and findings.json beside it."
   },
   {
    "file": "terraform/<account_id>/*.tf",
    "contents": "Plan-only Terraform from `cloudmap terraform`: one root module per account, with import blocks, references and sensitive variables."
   },
   {
    "file": "terraform/ledger.jsonl",
    "contents": "The gap ledger: every captured setting the Terraform does not reproduce, with its class, fill strategy and status. Mirrored in derived.db."
   },
   {
    "file": "README.txt, .gitignore",
    "contents": "In every scan folder: the files are sensitive reconnaissance material, must never be committed, and the Terraform must not be applied to the source accounts."
   }
  ],
  "safety_controls": [
   "Read-only by default, aiming for maximum read access (your rules, 20 Nov 2026): Read and List operations, plus the STS and Identity Center calls needed for sessions, through the hub role, the management-account role and every other reachable role or permission set where cloudmap-readonly is missing, each downscoped to read-only. Edge cases only: a closed allowlist of side-effect-only calls (iam:GenerateCredentialReport, iam:GenerateServiceLastAccessedDetails and similar report or job starters) that never change a resource, policy, role or tag. They run only with --allow-reports, are recorded on the scan, logged per call and named in the output banner. Without the flag, the same evidence is read directly (ListUsers, GetLoginProfile, ListAccessKeys, GetAccessKeyLastUsed, ListMFADevices, RoleLastUsed from GetAccountAuthorizationDetails, and GetCredentialReport when a report already exists). cloudmap never deploys its own roles; it writes role templates to local files for you to deploy.",
   "Never stop on an error (your rule, 20 Nov 2026). Customers will not grant everything, on purpose or by mistake, so every API call is wrapped so that one failure never ends the scan:\n- AccessDenied (identity policy, SCP, RCP, permission boundary, resource policy or KMS key) is recorded as a coverage gap with the deny reason.\n- Opt-in or disabled regions, services not offered in a region, unsupported operations and endpoint errors are recorded as not-applicable or unknown.\n- Throttling gets adaptive backoff, and timeouts and 5xx responses are retried with limits.\n- NotFound or deleted mid-scan is recorded as a gap.\n- Malformed or partial pages are kept, flagged as truncated.\nA per-(account, region, service) storm breaker stops hammering a denied service but keeps every other collector running. The scan always completes and seals, the coverage ledger lists every gap, and the exit code reports partial coverage without hiding data. Unknown is never shown as clean.",
   "A read-only guard on every boto3 session allows only the read calls the collectors declare, cross-checked with the AWS service reference. A write call raises an error before anything is signed.",
   "`sts:AssumeRole` is allowed only into the role ARNs of the access plan. Root credentials are refused, and admin bootstrap roles such as OrganizationAccountAccessRole are used only behind an explicit flag, with a read-only session policy and a banner on every output.",
   "The scanner policy is generated from the collector manifests: SecurityAudit-based, with explicit denies on data, secret and side-effect calls, and never AWS ReadOnlyAccess as-is. Opt-in reads live in a separate generated policy, and a CI test fails if any data-plane or secret action enters the base policy.",
   "Secret values, S3 objects, instance user data and Lambda code are never requested by default. Secret scanning is opt-in and stamps a banner on every output.",
   "Redaction happens in memory before the first write, from botocore's sensitive markers, a denylist, an allowlist and value detectors. Fingerprints are keyed HMACs whose key stays outside the inventory file, and a canary test greps every output for planted secrets.",
   "The scanner never enables or creates anything in a scanned account: no Resource Explorer index or `Search`, no Config recorder, no Access Analyzer analyzer, no CloudFormation resource scan. IAM report jobs run only with `--allow-reports` (edge case); otherwise the evidence is read directly.",
   "\"Read-only\" is not the same as free of side effects or cost. Cost Explorer runs once per scan from the management-account role within a request budget (default 10 requests, about $0.10), and each scan reports its spend.",
   "Scans limit their load on production APIs: standard retries, about 32 workers with at most 4 per account and Region, and one probe per SCP-denied Region with the rest skipped.",
   "Each scan gets its own folder, mode 0700, under `~/.local/share/cloudmap/scans` on the Linux filesystem, and files are written with mode 0600. cloudmap refuses a working database on `/mnt/c` or any 9p, drvfs, cifs or nfs mount, because files there cannot get strict permissions under WSL.",
   "Each scan folder gets a `.gitignore` and a README that marks the files as sensitive. With `--encrypt-to`, the inventory and any JSON lines export are age-encrypted, while derived.db, cloudmap.html and terraform/ stay in clear and rely on mode 0600, the 0700 folder and full-disk encryption.",
   "The demo forces fake credentials and aborts unless it sees moto's fake account; CI blocks every non-local network connection.",
   "Inventories received from elsewhere are opened hardened: views and triggers off, schema untrusted, an integrity check first."
  ],
  "permissions": "Organization scans run from your machine with your own Identity Center or profile credentials, and root credentials are refused. cloudmap assumes `cloudmap-hub` in the security-tooling (audit) account once and sets the SourceIdentity `cloudmap-<operator>-<run>`, which then shows in every account's CloudTrail. The hub assumes `cloudmap-readonly` in every member account, itself included, and `cloudmap-mgmt-readonly` in the management account. The guard allows `sts:AssumeRole` into those planned ARNs only, plus the fallback bootstrap role behind its flag, and sessions are renewed about every 45 minutes because chained sessions last at most one hour.\n\nThe hub account should already be a delegated administrator (for GuardDuty or Config, for example) or be named in an Organizations delegation policy, so it can read the organization tree and its policies. The hub role gets AWSOrganizationsReadOnlyAccess plus `sts:AssumeRole`, `sts:SetSourceIdentity` and `sts:TagSession` on the two cloudmap roles, limited to your organization with `aws:ResourceOrgID`. SCPs apply to the hub account, so exempt it from hand-written Region-deny SCPs.\n\n`cloudmap-readonly` is deployed by a service-managed StackSet that targets the organization root with auto-deployment on; OU targets would miss accounts directly under Root. Its policy is generated: SecurityAudit and ViewOnlyAccess, an inline supplement with exactly the extra reads the collectors declare (such as `cloudformation:ListResources` for the Cloud Control sweep, `account:ListRegions`, `lambda:ListTags`, the Organizations tag and tag-policy reads, IPAM pool reads and the newer Network Firewall and Network Manager reads), and explicit denies. The denies cover data and secret reads (`s3:GetObject*`, `secretsmanager:GetSecretValue`, `ssm:GetParameter*`, `kms:Decrypt`, DynamoDB item reads, log-event reads, `ec2:GetPasswordData`, `ec2:GetConsoleOutput`, `cloudformation:GetTemplate`), calls that create things or bill per call (`iam:CreateServiceLinkedRole`, `resource-explorer-2:Search`, `cloudformation:StartResourceScan`, `cloudformation:CreateGeneratedTemplate`, `config:Deliver*`, `access-analyzer:Check*`) and onward `sts:AssumeRole`. It is never AWS ReadOnlyAccess as-is, which includes `s3:GetObject`, DynamoDB `Query` and `Scan`, and `sqs:ReceiveMessage`. Its trust names the exact hub role ARN, requires `aws:PrincipalOrgID` and a SourceIdentity like `cloudmap-*`, and allows only the session tags `cloudmap-run-id` and `cloudmap-version`.\n\nReads behind opt-in flags sit in a separate generated policy. By default it denies instance user data (`ec2:DescribeInstanceAttribute`, so the other instance attributes that call returns show as capture gaps), the Lambda code URL (`lambda:GetFunction`; functions are read with `GetFunctionConfiguration`). Because an explicit deny always wins over an allow, a team that approves `--secret-scan` or `--deep cloudcontrol` swaps it for the opt-in version, which also grants Cloud Control `cloudformation:GetResource`.\n\n`cloudmap-mgmt-readonly` is a plain CloudFormation stack, because StackSets never deploy to the management account. It has the same policies plus the management-only reads: Control Tower's `Get*`, `List*` and `Describe*` calls with `controltower:ListLandingZones` denied, and `ce:GetCostAndUsage`, which runs once per scan grouped by linked account and Region within the request budget. SCPs never restrict it, so keep it minimal; declining it turns the checks that need it into UNKNOWN plus a gap. cloudmap writes every template, including both versions of the opt-in policy (`cloudmap scan --plan --write-roles`), and never deploys them itself. Treat the hub as a crown jewel: short sessions and an alert on any use outside scan windows.",
  "cli": "cloudmap scan --plan --profile me --hub-role arn:aws:iam::222200000002:role/cloudmap-hub\ncloudmap scan --plan --write-roles roles/    # StackSet, management stack and opt-in policy templates\ncloudmap scan --profile me                   # hub role from cloudmap.toml; seals into scans/acme-<scan_id>/\ncloudmap scan --profile me --accounts 222200000005 --regions eu-west-1,us-east-1\ncloudmap scan --profile solo                 # a standalone account is an organization of one\ncloudmap scan --profile me --encrypt-to age1... --export   # encrypted inventory and JSON lines export\ncloudmap scan --profile me --deep cloudcontrol --secret-scan   # needs the opt-in policy\ncloudmap demo                                # moto organization with planted flaws, no AWS needed"
 },
 "visualizer": {
  "summary": "`cloudmap map` builds the security map from the sealed inventory file alone, opened read-only or decrypted in memory from its age copy, and never imports boto3 or opens a network connection. Python computes the facts, the security graph, the checks and every layout, writes findings to `derived.db`, and renders one offline `cloudmap.html` (mode 0600, kept off `/mnt/c`) whose CSP (`default-src 'none'`, `connect-src 'none'`) stops it from loading or sending anything. Every finding names its evidence and certainty, and anything unscanned, denied or not modelled shows as UNKNOWN with a link to the coverage views. Each copy is stamped with the scan hash, tool version and scan time, because the map is a point-in-time assessment that complements Security Hub and CNAPP tools.",
  "views": [
   {
    "name": "Executive summary",
    "audience": "CISO, leadership",
    "shows": "A one-sentence risk headline from the top proven attack path, the architecture fingerprint card, five question cards, the top risks, an 'External pipes' tile, coverage % and IaC-reproducible % side by side, an estate-size panel in common vendor billing units, and what changed since the last scan. Every copy is stamped with the scan hash, tool version and scan time as a point-in-time assessment.",
    "interactions": [
     "Open the evidence behind any card",
     "Compare against a previous scan",
     "Export a PNG for slides or print to PDF"
    ]
   },
   {
    "name": "Organization tree",
    "audience": "CISO, security architects",
    "shows": "A left-to-right banded tree of Root, OUs and accounts. Account tiles show name, the last 4 digits of the ID, state, JoinedMethod, role badges (MGMT, LOG, AUDIT, NET-HUB, SHARED, IDC-ADMIN), a coverage ring and a scorecard strip; a single account appears as an organization of one, and unscannable accounts are hatched with their reason.",
    "interactions": [
     "Expand or collapse an OU; OUs with more than 40 accounts start as one aggregate tile",
     "Click an account for its effective SCP and RCP stack, delegated powers, landing-zone evidence and coverage reasons",
     "Search by account ID, name, OU or email domain",
     "Switch to the facet matrix when OUs follow different patterns"
    ]
   },
   {
    "name": "Environment lanes",
    "audience": "CISO, security architects",
    "shows": "Opens first when environments are clear: outside parties on top, a platform band (network, shared services, security, log archive, deployments), one column per environment, workload rows aligned across lanes, and an Unassigned band where anything shown is a finding. Only links that cross lanes are drawn, styled by layer and coloured by severity with upward links in bold, and each lane footer reads 'isolation from other lanes: proven, latent, open or unknown'.",
    "interactions": [
     "Open the isolation matrix (Observed, Intent, Diff) at zone, account or VPC level",
     "Open the bridges list, ranked by direction and privilege, each with evidence and a fix",
     "Click a link or cell for the hop-by-hop evidence drawer",
     "Download a cloudmap.toml intent draft built in the page"
    ]
   },
   {
    "name": "Architecture map",
    "audience": "Security architects",
    "shows": "One zoomable map from OUs to accounts, Regions, VPCs, AZs, subnets and resources in a stable AWS-style layout, console defaults included. Cross-account edges are coloured by plane (governance, identity, network, DNS, data); grey nodes are discovered-only resources, dashed edges point at unresolved targets, and badges show ClickOps labels and gap-ledger status.",
    "interactions": [
     "At organization level, start from 'exceptions only' plus the hub backbone",
     "Search by name, ID, ARN, IP or CIDR",
     "Open a resource's raw API data, normalised fields, Terraform and gap-ledger rows",
     "Toggle planes and Region bands"
    ]
   },
   {
    "name": "Network hub and topology",
    "audience": "Security and network architects",
    "shows": "Per Region, the TGW or core network in rings: route tables or segments, then spoke groups by table and owner OU, with inspection on top, egress right, hybrid left and shared services below, plus AWS's scenario badge and an association and propagation matrix. The same tab offers a peering matrix, a Cloud WAN segment grid and a shared-VPC view when the estate uses them.",
    "interactions": [
     "Choose a Region",
     "Expand a spoke group into its VPC attachments",
     "Path mode: pick a source and a destination for a swimlane of route rows, inspection hops and evidence",
     "Toggle routing, sharing, DNS, PrivateLink and security-group layers"
    ]
   },
   {
    "name": "Internet exposure",
    "audience": "Architects, red and blue teams",
    "shows": "Internet → entry points (public instances, internet-facing load balancers, API stages, Lambda function URLs, CloudFront origins, public buckets) → what sits behind them → the roles they hold → the data those roles reach. A banner lists the Regions where a hop such as Block Public Access could not be read.",
    "interactions": [
     "Filter by port class, entry type or account",
     "Open the proof checklist for any hop: address, route, NACL, security group, Block Public Access"
    ]
   },
   {
    "name": "External parties",
    "audience": "CISO, security architects, vendor owners",
    "shows": "Every outside party (external accounts, IP ranges, on-prem networks, identity providers, vendors) as a card in the 'Outside the organization' band, with a pipe into what it can reach. Cards say how the party was named (registry, catalog or unidentified), pipe colour is the worst-case rating and line style shows how much is evidenced; in version 1 every card reads 'AWS-side only'.",
    "interactions": [
     "Open the party panel: reach, AWS gate, behind the pipe, rating, evidence",
     "Preview a fix: recompute the rating with the recommended trust",
     "Copy the owner checklist as Markdown or CSV, without ARNs or account IDs"
    ]
   },
   {
    "name": "Identity and trust",
    "audience": "IAM and security architects",
    "shows": "Principals, roles, permission sets, outside accounts and OIDC issuers; who is or can become admin, split into human, machine and external, including escalation paths. Each edge names the policy statement that decides it.",
    "interactions": [
     "Filter human, machine or external",
     "Trace what a role can reach",
     "Show the SCP and RCP layers behind a decision"
    ]
   },
   {
    "name": "Attack paths",
    "audience": "Architects; the CISO for the top five",
    "shows": "Ranked paths with likelihood × impact, hop count, certainty and the factors behind each score. Each hop names the exact rule, route, policy statement or trust, and a search cut short by a limit reads 'inconclusive'.",
    "interactions": [
     "Step through a path",
     "Highlight choke points",
     "Remove an edge to see which paths disappear"
    ]
   },
   {
    "name": "Blast radius",
    "audience": "Incident responders, CISO, red and blue teams",
    "shows": "Everything reachable from a chosen resource, principal, account, permission set or outside party, or from preset breach sets such as all internet-exposed workloads. At organization level it shows 1-hop and 2-hop rings of accounts with an ORG_ADMIN_EQUIVALENT badge, and an UPPER_BOUND banner when SCPs or RCPs were unreadable.",
    "interactions": [
     "Pick the seed",
     "Switch direction: inbound (who controls me) or outbound (what I affect)",
     "Slide the hop limit"
    ]
   },
   {
    "name": "Data stores",
    "audience": "CISO, data owners",
    "shows": "Every bucket, database, snapshot, secret and key with exposure, encryption, backups, sharing across accounts and environments, and how many principals can read or write it.",
    "interactions": [
     "Sort by exposure",
     "Jump to the principals with access",
     "Mark a store as a crown jewel"
    ]
   },
   {
    "name": "Findings and compliance",
    "audience": "Security engineers, GRC",
    "shows": "Sortable findings with severity, certainty, status (FAIL, PASS or UNKNOWN), resource, account and Region, mapped to FSBP, CIS v5.0.0 and SRA references. UNKNOWN rows link to the coverage gap behind them.",
    "interactions": [
     "Filter by framework, severity, account or check",
     "Copy the evidence",
     "Export CSV or JSON from the page"
    ]
   },
   {
    "name": "Landing-zone scorecard",
    "audience": "CISO, GRC, platform team",
    "shows": "KPI tiles: accounts scanned of total, PASS, FAIL and UNKNOWN, detected landing-zone variant with confidence, Control Tower version and drift, external admin paths, flat-network findings, detection coverage, and a 0-5 preventive-posture level per OU. A checks × OUs matrix drills down to accounts and evidence, and coverage rows are never PASS.",
    "interactions": [
     "Choose the reference profile: SRA, Control Tower 3.3, Control Tower 4.0, whitepaper OUs or a hand-built baseline",
     "Drill from OU to account to evidence",
     "Download CSV generated in the page"
    ]
   },
   {
    "name": "Coverage matrix",
    "audience": "Everyone; read it before any KPI",
    "shows": "Account × Region × collector status (ok, empty, denied with policy type and ARN, disabled, throttled, error) and a reconciliation table that counts each resource type per source (collectors, Tagging API, Resource Explorer, Cloud Control, Config, CloudTrail, Cost Explorer) with that source's quality. Coverage % and IaC-reproducible % are shown separately.",
    "interactions": [
     "Drill down to the failing API calls",
     "Filter by account, Region, service or status",
     "Export the matrix"
    ]
   },
   {
    "name": "What we can't see",
    "audience": "Everyone",
    "shows": "Every blind spot in one list: unscanned accounts and Regions, types found but not modelled, discovered-only resources, unresolved references, denied fields, paths through constructs the engine cannot evaluate, and checks left UNKNOWN. Every 'not evaluated' badge elsewhere links here.",
    "interactions": [
     "Click a gap for the IAM action, flag or deployment step that would close it",
     "Group by cause or by affected check"
    ]
   },
   {
    "name": "Changes since last scan",
    "audience": "CISO, change review",
    "shows": "New, removed and replaced resources; new exposures, admins, external trusts, pipes and paths; resolved findings. A resource missing because its scope could not be read shows as 'not observed (coverage gap)'.",
    "interactions": [
     "Overlay changes on the map",
     "Filter by change type",
     "Open the attribute-level diff"
    ]
   }
  ],
  "checks": [
   {
    "id": "CM-EXP-001",
    "title": "Admin port reachable from the internet",
    "severity": "critical",
    "category": "Exposure",
    "logic": "The instance has a public IPv4 or IPv6 address (explicit, subnet default or EIP), its subnet's effective route table sends `0.0.0.0/0` or `::/0` to an internet gateway, NACLs allow the port both ways, a security group admits 22 or 3389 from anywhere, and VPC Block Public Access does not block it. Each hop is stored as evidence, and a hop that could not be read makes the result conditional.",
    "needs_sidecar": True
   },
   {
    "id": "CM-EXP-002",
    "title": "Database or high-risk port reachable from the internet",
    "severity": "critical",
    "category": "Exposure",
    "logic": "The same chain as CM-EXP-001 for the FSBP EC2.19 high-risk ports (for example 1433, 3306, 5432 and 9200), reached directly or through an internet-facing load balancer listener that forwards to the target. Any other non-web port reached this way is high.",
    "needs_sidecar": True
   },
   {
    "id": "CM-EXP-003",
    "title": "Unauthenticated API Gateway route",
    "severity": "high",
    "category": "Exposure",
    "logic": "An HTTP API route with `AuthorizationType = NONE` on a deployed stage (FSBP APIGateway.8), or a REST API method with `authorizationType = NONE` and `apiKeyRequired = false` on a deployed EDGE or REGIONAL stage, OPTIONS excluded. Its integration targets (a Lambda function, or a VPC link to an NLB and its targets) are marked 'exposed via API', and the finding is critical when a target's role reaches admin or a crown jewel.",
    "needs_sidecar": False
   },
   {
    "id": "CM-EXP-004",
    "title": "Public Lambda function URL",
    "severity": "high",
    "category": "Exposure",
    "logic": "The function URL has `AuthType = NONE` and the function policy lets `*` call `lambda:InvokeFunctionUrl` and, for URLs created since October 2025, `lambda:InvokeFunction` with `lambda:InvokedViaFunctionUrl` (FSBP Lambda.1); critical when the function's role reaches admin or a crown jewel. A new URL with only one of the two grants, or `NONE` without a public grant, is reported as latent, because the URL then answers 403.",
    "needs_sidecar": False
   },
   {
    "id": "CM-EXP-005",
    "title": "Database reachable from the internet",
    "severity": "critical",
    "category": "Exposure",
    "logic": "`PubliclyAccessible = true` (FSBP RDS.2), a subnet in its DB subnet group routes to an internet gateway, a security group admits the engine port from anywhere, and VPC Block Public Access does not block it. `PubliclyAccessible` alone is a critical control finding with certainty conditional.",
    "needs_sidecar": False
   },
   {
    "id": "CM-EXP-006",
    "title": "Public S3 bucket",
    "severity": "critical",
    "category": "Exposure",
    "logic": "Effective Block Public Access (organization S3 policy, account and bucket; the most restrictive wins) does not block, and the bucket policy allows `*` without a fixed-value condition such as `aws:SourceVpce`, `aws:PrincipalOrgID` or an `aws:SourceIp` no wider than /8 for IPv4 or /32 for IPv6, or the ACL grants AllUsers or AuthenticatedUsers while ACLs are enabled. Each result is cross-checked against `GetBucketPolicyStatus`.",
    "needs_sidecar": True
   },
   {
    "id": "CM-NET-001",
    "title": "Security group allows SSH or RDP from anywhere",
    "severity": "high",
    "category": "Network",
    "logic": "An ingress rule from `0.0.0.0/0` or `::/0` (protocol tcp, udp or `-1`) whose port range covers 22 or 3389 (FSBP EC2.53, EC2.54; CIS v5.0.0 5.3, 5.4). Console `launch-wizard-N` groups get a ClickOps label with a count of the instances that reuse them; proven reachability is CM-EXP-001.",
    "needs_sidecar": False
   },
   {
    "id": "CM-NET-002",
    "title": "Unrestricted access to high-risk ports",
    "severity": "critical",
    "category": "Network",
    "logic": "Ingress from anywhere covering an FSBP EC2.19 high-risk port, or all traffic (protocol `-1`). Any other TCP port except 80 and 443 open to anywhere is high (FSBP EC2.18).",
    "needs_sidecar": False
   },
   {
    "id": "CM-NET-003",
    "title": "Default security group has rules",
    "severity": "high",
    "category": "Network",
    "logic": "A default security group allows any inbound or outbound traffic (FSBP EC2.2, CIS v5.0.0 5.5). The untouched AWS-created rules in an unused default VPC roll into CM-NET-009 at low; any rule on a default group that workload ENIs use stays high.",
    "needs_sidecar": False
   },
   {
    "id": "CM-NET-005",
    "title": "VPC without flow logs",
    "severity": "medium",
    "category": "Network",
    "logic": "`DescribeFlowLogs` returns no flow log whose `ResourceId` is the VPC (FSBP EC2.6, CIS v5.0.0 3.7). Unused default VPCs roll into CM-NET-009.",
    "needs_sidecar": False
   },
   {
    "id": "CM-NET-006",
    "title": "Subnet auto-assigns public IPv4",
    "severity": "medium",
    "category": "Network",
    "logic": "`MapPublicIpOnLaunch = true`; default subnets do this out of the box (FSBP EC2.15).",
    "needs_sidecar": False
   },
   {
    "id": "CM-NET-008",
    "title": "HTTP listener does not redirect to HTTPS",
    "severity": "medium",
    "category": "Network",
    "logic": "An internet-facing Application Load Balancer listener on port 80 forwards traffic in its default action or a rule instead of redirecting to HTTPS (FSBP ELB.1).",
    "needs_sidecar": False
   },
   {
    "id": "CM-NET-009",
    "title": "Default VPC left in place",
    "severity": "low",
    "category": "Network",
    "logic": "A VPC with `IsDefault = true` exists in an enabled Region. An unused one (no ENIs except AWS-managed ones) becomes a single 'delete unused default VPC' item per account that absorbs its EC2.2, EC2.6 and EC2.15 findings; one that holds workloads is medium, because its subnets are public by default.",
    "needs_sidecar": True
   },
   {
    "id": "CM-CMP-001",
    "title": "Instance allows IMDSv1",
    "severity": "high",
    "category": "Compute",
    "logic": "`MetadataOptions.HttpTokens` is not `required` on an instance or launch template after applying the Region's `GetInstanceMetadataDefaults` (FSBP EC2.8, EC2.170; CIS v5.0.0 5.7). Medium when the instance has no role and no internet reach; otherwise IMDSv1 lowers the attack-path cost to the role's credentials.",
    "needs_sidecar": False
   },
   {
    "id": "CM-CMP-002",
    "title": "Instance has a public IPv4 address",
    "severity": "high",
    "category": "Compute",
    "logic": "The instance has a public address from its own setting, the subnet default or an EIP (FSBP EC2.9). Whether anything can reach it is decided by CM-EXP-001 and CM-EXP-002.",
    "needs_sidecar": True
   },
   {
    "id": "CM-DATA-001",
    "title": "Account-level S3 Block Public Access not fully on",
    "severity": "medium",
    "category": "Data",
    "logic": "The account's public access block is missing or one of its four settings is false (FSBP S3.1, CIS v5.0.0 2.1.4). 'Missing' counts only when `GetPublicAccessBlock` returned `NoSuchPublicAccessBlockConfiguration`; a denied call leaves the check UNKNOWN.",
    "needs_sidecar": False
   },
   {
    "id": "CM-DATA-003",
    "title": "Public snapshot or machine image",
    "severity": "critical",
    "category": "Data",
    "logic": "A manual RDS or cluster snapshot whose `restore` attribute includes `all` (FSBP RDS.1), an EBS snapshot whose `createVolumePermission` includes group `all` (FSBP EC2.1), or an AMI whose launch permission includes group `all`. Sharing with named outside accounts is CM-XACCT-007.",
    "needs_sidecar": True
   },
   {
    "id": "CM-DATA-004",
    "title": "Database or file storage not encrypted",
    "severity": "medium",
    "category": "Data",
    "logic": "`StorageEncrypted = false` on an RDS instance or cluster (FSBP RDS.3, RDS.27; CIS v5.0.0 2.2.1), or `Encrypted = false` on an EFS file system (FSBP EFS.1). S3 and DynamoDB are never flagged, because both always encrypt at rest.",
    "needs_sidecar": False
   },
   {
    "id": "CM-DATA-005",
    "title": "EBS encryption by default off",
    "severity": "medium",
    "category": "Data",
    "logic": "`GetEbsEncryptionByDefault` returns false in an enabled Region of the account (FSBP EC2.7, CIS v5.0.0 5.1.1). Low in Regions with no instances or volumes.",
    "needs_sidecar": False
   },
   {
    "id": "CM-DATA-006",
    "title": "KMS key rotation disabled",
    "severity": "medium",
    "category": "Data",
    "logic": "An enabled symmetric customer-managed key (`KeyManager = CUSTOMER`, `KeySpec = SYMMETRIC_DEFAULT`) has `GetKeyRotationStatus` false (FSBP KMS.4).",
    "needs_sidecar": False
   },
   {
    "id": "CM-DATA-007",
    "title": "Possible secret embedded in configuration",
    "severity": "high",
    "category": "Data",
    "logic": "A redaction detector (access key ID, PEM block, JWT or high-entropy string) fires on a captured value such as Lambda or ECS environment variables, CodeBuild or Batch environment values, API Gateway stage variables or CloudFormation parameters; user data and Lambda code are checked only with `cloudmap scan --secret-scan`. Only the JSON path, the detector name and a keyed HMAC fingerprint are stored, which still shows when one secret is reused in several places.",
    "needs_sidecar": True
   },
   {
    "id": "CM-IAM-001",
    "title": "Admin-equivalent principal",
    "severity": "high",
    "category": "Identity",
    "logic": "An effective Allow of `*` on `*` (including `iam:*` and `NotAction` tricks) from inline, managed or group policies that survives explicit Denies and the permissions boundary (FSBP IAM.1, CIS v5.0.0 1.15). Critical for IAM users and for roles trusted by outside accounts or OIDC issuers; `AWSReservedSSO_*` roles count as human admins and service-linked roles are excluded.",
    "needs_sidecar": True
   },
   {
    "id": "CM-IAM-002",
    "title": "Role assumable by anyone",
    "severity": "critical",
    "category": "Identity",
    "logic": "The trust policy allows `sts:AssumeRole*` to Principal `*` or `{\"AWS\": \"*\"}` without a fixed-value `aws:PrincipalOrgID`, `aws:PrincipalArn` or `aws:SourceAccount` condition. The role gets an any-principal can-assume edge on the map.",
    "needs_sidecar": False
   },
   {
    "id": "CM-IAM-003",
    "title": "External account trust without ExternalId",
    "severity": "medium",
    "category": "Identity",
    "logic": "The trusted account is outside every scanned organization and the trust has no `sts:ExternalId` condition; high when the role is admin-equivalent or reaches data. A trust in the account's own `:root` is delegation and is not flagged, and Snowflake storage-integration users report under CM-CONN-007 instead.",
    "needs_sidecar": False
   },
   {
    "id": "CM-IAM-004",
    "title": "OIDC trust without a subject claim",
    "severity": "critical",
    "category": "Identity",
    "logic": "The federated principal is a shared issuer such as `token.actions.githubusercontent.com`, `gitlab.com` or `app.terraform.io`, and the trust has no `:sub` condition or only a tenant-spanning one (`repo:*`, or a prefix such as `repo:acme*` with no `/`), so other tenants can assume the role. Both the classic and the immutable `repo:OWNER@ID/REPO@ID` subject forms are understood.",
    "needs_sidecar": False
   },
   {
    "id": "CM-IAM-007",
    "title": "Root keys, users without MFA, stale access keys",
    "severity": "critical",
    "category": "Identity",
    "logic": "From the credential report and `GetAccountSummary`, an active root access key is critical (FSBP IAM.4, CIS v5.0.0 1.3). Console users without MFA (IAM.5, CIS 1.9) and keys older than 90 days or unused for 45 days (IAM.3, IAM.22; CIS 1.13, 1.11) are medium, and high on admin-equivalent users.",
    "needs_sidecar": True
   },
   {
    "id": "CM-IAM-008",
    "title": "Privilege escalation path",
    "severity": "high",
    "category": "Identity",
    "logic": "Effective permissions, after SCPs, RCPs and boundaries, satisfy a pathfinding.cloud escalation path, for example `iam:PassRole` plus `lambda:CreateFunction`. The finding names each required action and the statement that grants it.",
    "needs_sidecar": True
   },
   {
    "id": "CM-IAM-009",
    "title": "Wildcard service permissions on every resource",
    "severity": "medium",
    "category": "Identity",
    "logic": "A customer-managed or inline policy allows `service:*` (for example `s3:*` or `kms:*`) on Resource `*` (FSBP IAM.21 covers the customer-managed case). Raised once per policy, listing the principals it is attached to.",
    "needs_sidecar": False
   },
   {
    "id": "CM-LOG-001",
    "title": "No active multi-Region CloudTrail",
    "severity": "high",
    "category": "Logging",
    "logic": "No trail is multi-Region, includes global service events, records management events and has `GetTrailStatus.IsLogging = true`; organization trails seen through `DescribeTrails` with `includeShadowTrails` count (FSBP CloudTrail.1, CIS v5.0.0 3.1).",
    "needs_sidecar": True
   },
   {
    "id": "CM-LOG-002",
    "title": "CloudTrail without log validation or KMS",
    "severity": "medium",
    "category": "Logging",
    "logic": "The trail that satisfies CM-LOG-001 has `LogFileValidationEnabled = false` or no `KmsKeyId` (FSBP CloudTrail.4, CloudTrail.2).",
    "needs_sidecar": False
   },
   {
    "id": "CM-LOG-003",
    "title": "GuardDuty not enabled",
    "severity": "high",
    "category": "Logging",
    "logic": "An enabled Region has no detector with `Status = ENABLED` (FSBP GuardDuty.1). Regions that were not scanned are UNKNOWN.",
    "needs_sidecar": True
   },
   {
    "id": "CM-LOG-004",
    "title": "AWS Config not recording",
    "severity": "medium",
    "category": "Logging",
    "logic": "There is no customer-managed recorder, `DescribeConfigurationRecorderStatus` shows `recording = false`, or the recorder skips supported resource types (FSBP Config.1, CIS v5.0.0 3.3).",
    "needs_sidecar": True
   },
   {
    "id": "CM-LOG-005",
    "title": "No alarms on security-relevant activity",
    "severity": "medium",
    "category": "Logging",
    "logic": "For each pattern behind Security Hub CloudWatch.1 to CloudWatch.14 (root use, unauthorized calls, console sign-in without MFA or failing, and changes to IAM, CloudTrail, KMS keys, bucket policies, Config, security groups, NACLs, gateways, route tables and VPCs), FAIL when the multi-Region trail's log group has no matching metric filter with an alarm whose SNS topic has a confirmed subscriber. Security Hub leaves these as manual checks in CIS v5.0.0, so cloudmap reads `DescribeMetricFilters`, `DescribeAlarms` and `ListSubscriptionsByTopic` itself.",
    "needs_sidecar": True
   },
   {
    "id": "CM-PATH-001",
    "title": "Attack path to a crown jewel or admin",
    "severity": "critical",
    "category": "Attack paths",
    "logic": "Weighted k-shortest paths (Yen, k = 3, at most 8 hops) over network reach, has-role, can-assume, escalation and data edges, from the internet, outside accounts and OIDC issuers to crown jewels, admin and the management account, ranked by likelihood × impact with the contributing factors shown. A search cut short by a depth or size limit reads 'inconclusive'.",
    "needs_sidecar": True
   },
   {
    "id": "CM-COV-001",
    "title": "Seen but not assessed",
    "severity": "medium",
    "category": "Coverage",
    "logic": "Raised for each collection cell in a scanned account and enabled Region whose status is `access_denied`, `error`, `throttled`, `partial`, `summarized` or `not_implemented`, each reconciliation verdict other than `match` (such as `unmodeled_type`, `collector_missing_items` or `blind_access_denied`), each discovered-only resource and each unresolved reference. `not_enabled` is a real answer that checks such as CM-LOG-003 report, and unassumable accounts and disabled, SCP-skipped or throttled-out Regions belong to CM-ORG-009, so neither raises CM-COV-001. Medium for an error or denial without an accepted exception, which also makes the scan exit non-zero, and info otherwise; it never passes, dependent checks report UNKNOWN, and every row names the IAM action, flag or deployment step that would close it.",
    "needs_sidecar": True
   },
   {
    "id": "CM-ARCH-014",
    "title": "Path crosses a construct the engine cannot evaluate",
    "severity": "info",
    "category": "Coverage",
    "logic": "A path through a TGW network-function attachment, a VPN Concentrator, a Client VPN attachment, a TGW policy table, a Cloud WAN routing policy, a third-party GWLB appliance (`G-OPAQUE`), on-premises routing between two tiers (`G-ONPREM`) or an unknown attachment type (`G-UNSUPPORTED`) makes its matrix cell unknown. The cell names the construct and blocks any 'no path' claim; an on-premises zone declared `transit = false` in cloudmap.toml is the one exception.",
    "needs_sidecar": True
   },
   {
    "id": "CM-ORG-001",
    "title": "Workloads or standing principals in the management account",
    "severity": "high",
    "category": "Organization",
    "logic": "The account equals `DescribeOrganization.MasterAccountId` and holds EC2, ECS, EKS, Lambda or RDS workloads, ENIs outside default VPCs, IAM users with a console password or active keys, or roles outside an allowlist (service-linked, `AWSReservedSSO_*`, Control Tower and AFT roles, `cloudmap-mgmt-readonly`, documented break-glass roles). Critical when such a principal can assume member admin roles, because SCPs never apply here (SRA: access to the management account must be limited); UNKNOWN without the management-account role.",
    "needs_sidecar": False
   },
   {
    "id": "CM-ORG-002",
    "title": "Accounts outside governed OUs or directly under Root",
    "severity": "medium",
    "category": "Organization",
    "logic": "FAIL when a member's parent is the root, when Control Tower is present and the account's OU has no enabled control or baseline (the 4.0 meaning of governed), or when an INVITED account lacks the cloudmap and Control Tower roles. Without the management-account role, governance evidence falls back to `AWSControlTowerExecution` and `StackSet-AWSControlTowerBP-*` stacks, recorded as name-pattern evidence.",
    "needs_sidecar": False
   },
   {
    "id": "CM-ORG-003",
    "title": "Baseline SCP guardrails missing from a member's effective chain",
    "severity": "high",
    "category": "Organization",
    "logic": "Per member account, FAIL when no unconditional Deny in its SCP chain covers leaving or closing (`organizations:LeaveOrganization`, `account:CloseAccount`; organizations created in the console after 2026-07-10 get this at root) or tampering with CloudTrail, Config, GuardDuty, Security Hub or Access Analyzer (`cloudtrail:StopLogging`, `config:StopConfigurationRecorder`, `guardduty:DeleteDetector` and similar). Only statement content counts; exempt principals are listed and FAIL when anything other than the management account or StackSets can assume them, and `FeatureSet = CONSOLIDATED_BILLING` fails every family.",
    "needs_sidecar": False
   },
   {
    "id": "CM-ORG-004",
    "title": "Region restriction absent, inconsistent or bypassed by resources",
    "severity": "medium",
    "category": "Organization",
    "logic": "From the SCP Region matrix (a Deny with `NotAction` and `aws:RequestedRegion`, or the Control Tower Region deny): FAIL when no account has a Region restriction, WARN when accounts of one environment allow different Regions or differ from Control Tower `governedRegions`, and high when resources sit in a Region denied to that account. Scan coverage in denied Regions is listed as a gap.",
    "needs_sidecar": True
   },
   {
    "id": "CM-ORG-005",
    "title": "Tier-0 control delegated outside the security and infrastructure accounts",
    "severity": "high",
    "category": "Organization",
    "logic": "FAIL when the delegated admin or delegation-policy grantee for StackSets, Identity Center, IAM, account management, CloudTrail or SCP and RCP writes sits in an account whose role differs from the SRA placement (security tooling for IAM, CloudTrail, Config and security services; shared services for Identity Center; network for Network Manager); critical in a workload or sandbox account. Also FAIL when the delegation policy uses `NotAction` or `NotResource`, or when the management account is the GuardDuty or Security Hub CSPM admin.",
    "needs_sidecar": False
   },
   {
    "id": "CM-ORG-006",
    "title": "Centralized root access off, or member root credentials present",
    "severity": "high",
    "category": "Organization",
    "logic": "FAIL when `iam:ListOrganizationsFeatures` lacks `RootCredentialsManagement` or `RootSessions`, or a member's `GetAccountSummary` shows `AccountPasswordPresent`, `AccountAccessKeysPresent` or `AccountSigningCertificatesPresent` = 1, or a password with `AccountMFAEnabled = 0` (FSBP IAM.4, IAM.9; CIS v5.0.0 1.3, 1.4). Hardware MFA (IAM.6, CIS 1.5) cannot be decided from these APIs and stays UNKNOWN, and accounts whose root credentials were removed centrally get no MFA finding. It rolls up the active-root-key part of CM-IAM-007, the same way CM-ORG-008 rolls up CM-LOG-001, CM-LOG-003 and CM-LOG-004.",
    "needs_sidecar": True
   },
   {
    "id": "CM-ORG-007",
    "title": "Control Tower landing zone drifted, failed or out of date",
    "severity": "medium",
    "category": "Organization",
    "logic": "FAIL when `GetLandingZone` reports status FAILED, `driftStatus` DRIFTED or a version below `latestAvailableVersion`, when `ListEnabledBaselines` or `ListEnabledControls` report drift, or when a workload OU on landing zone 4.0 has no Config baseline. These APIs answer only in the management account, and cloudmap calls `GetLandingZone` only with an ARN from cloudmap.toml, because `ListLandingZones` can create one and the management role denies it; otherwise the check is UNKNOWN.",
    "needs_sidecar": True
   },
   {
    "id": "CM-ORG-008",
    "title": "Organization-wide detection and logging coverage gaps",
    "severity": "high",
    "category": "Organization",
    "logic": "Lists every ACTIVE account and scanned Region missing from GuardDuty, Security Hub CSPM, Inspector or Config, read from the delegated admin, and FAILs when GuardDuty `autoEnableOrganizationMembers` is NONE, no organization trail logs cleanly (`IsLogging`, empty `LatestDeliveryError`), the trail bucket is owned outside the log-archive account (unless a Control Tower 4.0 manifest declares it), or no ACCOUNT or ORGANIZATION Access Analyzer exists (FSBP IAM.28, CIS v5.0.0 1.19). It rolls up CM-LOG-001, CM-LOG-003 and CM-LOG-004 (SRA: security services must run in every account).",
    "needs_sidecar": True
   },
   {
    "id": "CM-ORG-009",
    "title": "Accounts or account-Regions outside scan coverage",
    "severity": "medium",
    "category": "Organization",
    "logic": "Never PASS; the status is UNKNOWN with counts: medium for each ACTIVE or PENDING_CLOSURE account that could not be assumed (role missing, trust mismatch, management account skipped by the StackSet, invited account without a role) and info for SUSPENDED or CLOSED accounts. Regions that are disabled, predicted denied by an SCP or throttled to exhaustion are listed too, each linked to the step that would close the gap.",
    "needs_sidecar": True
   },
   {
    "id": "CM-TGW-001",
    "title": "Flat hub routing across environments",
    "severity": "critical",
    "category": "Network hub",
    "logic": "In the TGW owner's view, FAIL when a route table has an attachment of one environment (or account) associated and one of another environment propagated or statically routed into it with no more-specific blackhole or inspection route; critical for prod and non-prod, and worse when default association and propagation share one table, as the console sets them. Also FAIL when VPN, Direct Connect or Connect routes from on-premises reach sandbox or dev tables or `0.0.0.0/0` is learned from on-premises; UNKNOWN when the TGW owner was not scanned.",
    "needs_sidecar": False
   },
   {
    "id": "CM-TGW-002",
    "title": "Hub auto-accepts attachments from a broad share",
    "severity": "high",
    "category": "Network hub",
    "logic": "FAIL when `AutoAcceptSharedAttachments = enable` (FSBP EC2.23). Critical when the TGW is RAM-shared to the whole organization, an OU or outside accounts (or with `allowExternalPrincipals = true`) and default association and propagation are on, because any account in the share can then attach and reach every spoke at once.",
    "needs_sidecar": False
   },
   {
    "id": "CM-TGW-003",
    "title": "Inspection, central-egress or central-ingress bypass",
    "severity": "high",
    "category": "Network hub",
    "logic": "FAIL when a TGW table sends `0.0.0.0/0` or an RFC 1918 supernet to inspection but a more-specific route skips it, only some tables target a network-function attachment, an inspection VPC lacks a same-AZ route to its firewall endpoint, or a spoke keeps its own IGW or NAT default route or a peering around the hub (SRA: all inter-VPC traffic must traverse the inspection VPC). Also FAIL when central ingress exists but a spoke has its own internet-facing load balancer, public instance or API stage; spoke cases drop one level under an enforced VPC Block Public Access policy.",
    "needs_sidecar": False
   },
   {
    "id": "CM-TGW-004",
    "title": "Inspection point is asymmetric or only nominal",
    "severity": "high",
    "category": "Network hub",
    "logic": "FAIL when an inspection attachment has `ApplianceModeSupport = disable`, a firewall endpoint is missing in an AZ ID the attachment uses, the Network Firewall policy passes by default (`aws:pass` in `StatelessDefaultActions` with no stateful or drop rules), a GWLB has no healthy targets or targets in one AZ only, a Cloud WAN send-via points at an empty network function group, or the inspection VPC hosts workload ENIs (SRA: it must not). WARN when an appliance-mode attachment's route table has no propagation.",
    "needs_sidecar": True
   },
   {
    "id": "CM-TGW-005",
    "title": "Hub resources shared or connected outside the organization",
    "severity": "high",
    "category": "Network hub",
    "logic": "FAIL when a network or shared-services account shares through RAM with a principal outside every scanned organization, when a TGW peering, Direct Connect gateway association, hosted VIF, Cloud WAN attachment or Resolver rule or Profile involves an outside account, or when an inbound RAM invitation from outside is pending. cloudmap decides 'outside' from the scanned account lists and ignores RAM's own external flag (SRA: RAM shares should be scoped to the minimum set of OUs or accounts).",
    "needs_sidecar": True
   },
   {
    "id": "CM-TGW-006",
    "title": "Shared VPC mixes environments or is shared too widely",
    "severity": "high",
    "category": "Network hub",
    "logic": "Per VPC with RAM-shared subnets, FAIL when participant ENIs (owner view, `OwnerId` other than the VPC owner) come from accounts of more than one environment, because only security groups and NACLs then separate them, or when the subnet share reaches the whole organization or an OU. WARN when participant ENIs sit in subnets routed to an internet gateway the owner controls; UNKNOWN when the owner was not scanned.",
    "needs_sidecar": True
   },
   {
    "id": "CM-TGW-007",
    "title": "Overlapping CIDRs on one hub",
    "severity": "medium",
    "category": "Network hub",
    "logic": "FAIL when two VPCs propagated or statically routed into the same TGW route table have overlapping CIDRs (often `172.31.0.0/16` default VPCs), confirmed with `SearchTransitGatewayRoutes`, and report which destination wins. Overlaps mapped through TGW or Cloud WAN 1:1 NAT count as intended joins.",
    "needs_sidecar": True
   },
   {
    "id": "CM-TGW-008",
    "title": "DNS leaks, hijackable resolution or DNS bridges between tiers",
    "severity": "medium",
    "category": "Network hub",
    "logic": "FAIL when an organization-owned private hosted zone is associated with a VPC outside the inventory, a FORWARD rule targets a public or unknown IP, a rule covers `.`, `com` or `amazonaws.com`, or an inbound Resolver endpoint is reachable from sandbox, peered or outside networks. A private hosted zone, Resolver rule or Route 53 Profile shared across two tiers is medium when a lower-tier principal can change records that prod resolves, and low otherwise.",
    "needs_sidecar": False
   },
   {
    "id": "CM-XACCT-001",
    "title": "Landing-zone admin paths with deviating trust",
    "severity": "high",
    "category": "Cross-account",
    "logic": "FAIL when `OrganizationAccountAccessRole`, `AWSControlTowerExecution` or `AWSAFTExecution` trusts anything other than the management (or AFT management) account or carries extra statements, exists hand-made in an INVITED account, or when a role matching an SCP exemption pattern admits other principals. Critical when an audit-account principal holds `iam:PassRole` on `aws-controltower-Audit*Role` plus `lambda:CreateFunction`, which gives admin in every enrolled account.",
    "needs_sidecar": False
   },
   {
    "id": "CM-XACCT-002",
    "title": "Organization-wide role trust",
    "severity": "high",
    "category": "Cross-account",
    "logic": "FAIL when a trust allows Principal `*` constrained only by `aws:PrincipalOrgID` (or a root-level `aws:PrincipalOrgPaths`), or uses an `aws:PrincipalArn` pattern with a wildcard account, and the role can write or administer; critical when it is admin-equivalent in a Tier-0 or prod account. Access Analyzer with the organization as zone of trust stays silent on this.",
    "needs_sidecar": False
   },
   {
    "id": "CM-XACCT-003",
    "title": "External principal reaches admin-capable access",
    "severity": "critical",
    "category": "Cross-account",
    "logic": "The organization-aware form of CM-IAM-003: FAIL when an account outside every scanned organization (known vendor or unidentified) has a direct or chained can-assume path to a role with admin or escalation capability, or to any role in a Tier-0 account. Critical without `sts:ExternalId` or with Principal `*` and `IfExists` source conditions; high for a known vendor that uses an ExternalId.",
    "needs_sidecar": False
   },
   {
    "id": "CM-XACCT-004",
    "title": "Broad federated subject trusted across accounts",
    "severity": "high",
    "category": "Cross-account",
    "logic": "Extends CM-IAM-004: FAIL when roles in two or more accounts trust the same shared OIDC issuer (GitHub, GitLab, HCP Terraform and others) with a missing, wildcard or organization-wide `sub` such as `repo:org/*`, and at least one of them is in prod or Tier-0. HCP Terraform trusts without `app.terraform.io:sub` are reported as broken, because STS rejects them.",
    "needs_sidecar": False
   },
   {
    "id": "CM-XACCT-005",
    "title": "Lower-tier account reaches higher-tier admin",
    "severity": "critical",
    "category": "Cross-account",
    "logic": "On the account graph, FAIL when admin of a sandbox or non-prod account can reach admin of a prod or Tier-0 account or the management account, along can-assume, admin-bootstrap, can-deploy-to, can-assign-access, admin or write access, shared outside identity, or network reach to a host whose role escalates. ALLOW paths are definite, and CONDITIONAL paths list what they require (MFA, network, ExternalId, IdP claim).",
    "needs_sidecar": False
   },
   {
    "id": "CM-XACCT-006",
    "title": "Workforce access sprawl",
    "severity": "high",
    "category": "Cross-account",
    "logic": "FAIL when an `AdministratorAccess` or inline `*:*` permission set is assigned to a group on the management account, to more than 10 accounts or to a group of more than 20 members (defaults you can change in `cloudmap.toml`), or when one Identity Center group or user holds admin-equivalent sets in prod and in a lower tier. Also FAIL when member accounts hold Identity Center account instances and no SCP denies `sso:CreateInstance`, when the Identity Center delegated admin is a workload account, when account access manager entitles a user to an admin role or a role trusts `account-access.amazonaws.com` without `aws:SourceArn` and `aws:SourceAccount`, or when a temporary-delegation request or the persistent role it created is still active.",
    "needs_sidecar": True
   },
   {
    "id": "CM-XACCT-007",
    "title": "Resource grants outside the organization without a perimeter",
    "severity": "high",
    "category": "Cross-account",
    "logic": "FAIL when a resource policy (S3, KMS, SQS, SNS, Lambda, Secrets Manager, ECR, EventBridge, Logs, EFS, DynamoDB, Backup), a KMS grant (critical with `CreateGrant`), a snapshot or AMI permission or a RAM share reaches a principal outside every scanned organization, excluding service principals with `aws:Source*` conditions (FSBP S3.6, KMS.5, SQS.3, SNS.4, Lambda.1). Severity rises when no RCP beyond `RCPFullAWSAccess` enforces `aws:PrincipalOrgID`; management-account resources are flagged apart because RCPs never apply there, and Access Analyzer external findings serve as a cross-check.",
    "needs_sidecar": True
   },
   {
    "id": "CM-EXT-001",
    "title": "Unidentified outside party with access",
    "severity": "high",
    "category": "External parties",
    "logic": "One finding per outside party (an account ID in a trust, resource policy, grant, share or peering; a public CIDR in a security group, NACL, WAF IP set or `aws:SourceIp`; an OIDC or SAML issuer; a VPN or Direct Connect peer network) that matches nothing in cloudmap.toml `[parties]`, the scanned organizations or the built-in catalog. High when its pipe can assume a role, write or administer, medium when read-only or reaching admin or database ports, low otherwise; no public registry names AWS account owners, so the fix is to name the party in cloudmap.toml.",
    "needs_sidecar": False
   },
   {
    "id": "CM-CONN-001",
    "title": "Trust condition on a key IAM never sees",
    "severity": "high",
    "category": "External parties",
    "logic": "AWS-side. A federated trust that tests a key IAM never puts in the request context (for example GitHub `runner_environment`, `repository_visibility`, `job_workflow_sha` or a typo) makes `StringEquals` and `StringLike` always false, so the statement is dead (info), while `StringNotLike`, `StringNotEquals` and any `...IfExists` operator become always true. In that case cloudmap re-scores the trust without the condition, and the result is high when what remains is tenant- or platform-wide.",
    "needs_sidecar": False
   },
   {
    "id": "CM-CONN-002",
    "title": "Trust pattern accepts other tenants",
    "severity": "critical",
    "category": "External parties",
    "logic": "AWS-side; extends CM-IAM-004, which covers a missing `sub`, `repo:*` and prefix wildcards. FAIL when a federated trust still matches other owners' tokens through HCP Terraform `organization:*` or a `job_workflow_ref` alone that names a reusable workflow in a public repository, with no `repository_owner_id`, `enterprise_id` or organization-pinned `sub`; critical when the role can write or reaches admin, high otherwise.",
    "needs_sidecar": False
   },
   {
    "id": "CM-CONN-003",
    "title": "Trust admits a whole tenant on a write or admin role",
    "severity": "high",
    "category": "External parties",
    "logic": "AWS-side. FAIL when one role with write or admin capability, or in a prod or Tier-0 account, trusts a whole tenant: `repo:ORG/*` or `repo:ORG/REPO:*`, HCP Terraform `organization:ORG:project:*:workspace:*`, a CircleCI organization issuer checked on `aud` only, Bitbucket `{repo}:*` without an environment UUID, or a gitlab.com trust without `project_id`, `ref_protected` or `environment_protected`. When the same breadth spans two or more accounts, CM-XACCT-004 reports it instead.",
    "needs_sidecar": False
   },
   {
    "id": "CM-CONN-004",
    "title": "Untrusted triggers can mint the credential",
    "severity": "high",
    "category": "External parties",
    "logic": "AWS-side. FAIL when a role with write or admin capability accepts tokens that outsiders or unreviewed code can mint: GitHub `pull_request` subjects or branch wildcards such as `ref:refs/heads/*`, CircleCI v3 subjects without config-source and config-ref pins, HCP Terraform `run_phase:*` or one role trusted for both plan and apply, and HCP module test-run subjects. A prod deploy role reports this under CM-ENV-005 instead.",
    "needs_sidecar": False
   },
   {
    "id": "CM-CONN-005",
    "title": "Pipe dormant, or used by unexpected subjects",
    "severity": "medium",
    "category": "External parties",
    "logic": "AWS-side. Dormant when `RoleLastUsed` is empty for its whole tracking window (400 days), which raises fix priority; unexpected when the filtered `LookupEvents` pass shows `AssumeRoleWithWebIdentity`, `AssumeRoleWithSAML` or cross-account `AssumeRole` calls from subjects or accounts outside those the trust or `[intent]` names. High when the role reaches admin.",
    "needs_sidecar": True
   },
   {
    "id": "CM-CONN-006",
    "title": "Vendor ExternalId gives no real separation",
    "severity": "medium",
    "category": "External parties",
    "logic": "AWS-side; a missing ExternalId stays CM-IAM-003. FAIL when a vendor-trusted role's `sts:ExternalId` equals your own account ID, is reused across different vendors' roles, or is shared by several Snowflake integrations on one role. Tenant IDs that vendors use as ExternalIds, such as New Relic and Databricks account IDs, are shown as context.",
    "needs_sidecar": False
   },
   {
    "id": "CM-CONN-007",
    "title": "Snowflake account principal trusted without a separator",
    "severity": "high",
    "category": "External parties",
    "logic": "AWS-side; it replaces CM-IAM-003 for Snowflake principals. FAIL when a role trusts a Snowflake storage-integration IAM user without an `sts:ExternalId` condition, because Snowflake uses one such user for every integration in a Snowflake account. A Databricks Unity Catalog storage role that does not trust itself is a dead pipe (info), because Databricks has blocked such credentials since 20 January 2025.",
    "needs_sidecar": False
   },
   {
    "id": "CM-CONN-008",
    "title": "Long-lived AWS keys held outside AWS",
    "severity": "high",
    "category": "External parties",
    "logic": "AWS-side, sharpened by connectors after v1. FAIL for IAM users whose access keys serve an outside party, such as the Entra 'AWS Single-Account Access' role-import user (`iam:ListRoles`, also checked for a console password) or a user whose name, tags or policy match a vendor in the party catalog, with key age and `GetAccessKeyLastUsed` joined. Party-side evidence (Datadog `auth_config`, GitHub Actions secret names, CI variables) stays a hint until a key ID matches `iam:ListAccessKeys`.",
    "needs_sidecar": True
   },
   {
    "id": "CM-CONN-009",
    "title": "Vendor role reads data or exceeds its declared needs",
    "severity": "medium",
    "category": "External parties",
    "logic": "AWS-side; the Datadog connector later adds the vendor's declared needs. FAIL when a vendor-trusted role carries AWS-managed ReadOnlyAccess, which includes `s3:Get*`, `ssm:Get*`, DynamoDB `GetItem`, `Query` and `Scan`, `rds:Download*` and `sqs:Receive*` (which consumes messages); high when the reachable data includes a crown jewel.",
    "needs_sidecar": False
   },
   {
    "id": "CM-CONN-010",
    "title": "Pipes out of AWS",
    "severity": "medium",
    "category": "External parties",
    "logic": "AWS-side; the Snowflake connector later adds the SaaS end. Flags accounts where `iam:GetOutboundWebIdentityFederationInfo` reports `JwtVendingEnabled` and principals may call `sts:GetWebIdentityToken` without `sts:IdentityTokenAudience` or `sts:DurationSeconds` limits, and IAM OIDC providers at `*.tokens.sts.global.api.aws`, which is another AWS account's outbound issuer.",
    "needs_sidecar": True
   },
   {
    "id": "CM-CONN-011",
    "title": "High-impact pipe with an unverified outside gate",
    "severity": "info",
    "category": "External parties",
    "logic": "AWS-side; never PASS. For each pipe with impact 3 or 4 whose party side is neither scanned nor attested, it lists the future connector, its exact scopes, the admin who must consent and the top three questions, and keeps 'not scannable' (MSP and vendor accounts, on-premises networks) apart from 'not scanned'.",
    "needs_sidecar": True
   },
   {
    "id": "CM-CONN-012",
    "title": "Party evidence is stale",
    "severity": "low",
    "category": "External parties",
    "logic": "Marks a party stale when an attestation in `cloudmap.toml` has expired or, once connectors exist, when its scan is older than the AWS scan by more than `[parties] max_age` (default 30 days). Its controls revert to unknown and its pipe to the best-to-worst range.",
    "needs_sidecar": True
   },
   {
    "id": "CM-RECON-201",
    "title": "DNS points at a missing S3 bucket or Beanstalk name anyone can claim",
    "severity": "high",
    "category": "Dangling DNS",
    "logic": "Only if recon tier 0a ships in v1 (offline). An alias or CNAME to an S3 website endpoint, a CloudFront S3 origin, or a CNAME to an Elastic Beanstalk environment name points at a bucket or environment that no scanned account holds, and anyone can re-create that name. Account-regional and invalid bucket names are excluded, and confidence is 'likely' only when the whole organization was scanned, otherwise 'possible: other account'.",
    "needs_sidecar": False
   },
   {
    "id": "CM-RECON-202",
    "title": "DNS record points at an AWS address no scanned account holds",
    "severity": "high",
    "category": "Dangling DNS",
    "logic": "Only if recon tier 0a ships in v1 (offline). An A or AAAA value in a public hosted zone lies in AWS EC2 space (from a user-imported `ip-ranges.json`) and is no EIP, ENI public IP, NAT gateway or load balancer address in any scanned account, so whoever allocates that address next receives the traffic. Without the imported file it reads 'address not held by any scanned account' at 'possible'.",
    "needs_sidecar": True
   },
   {
    "id": "CM-RECON-203",
    "title": "Delegation does not match the hosted zone",
    "severity": "high",
    "category": "Dangling DNS",
    "logic": "Only if recon tier 0a ships in v1 (offline). NS records in a parent zone differ from the child zone's delegation set, an NS delegation points at Route 53 name servers with no matching zone, a reusable delegation set has no zone, or Route 53 Domains name servers differ from the zone's NS records. AWS protects only a deleted zone, so the other cases stay exploitable; private hosted zones are joined first to avoid split-horizon false positives.",
    "needs_sidecar": False
   },
   {
    "id": "CM-ARCH-002",
    "title": "VPC peering across environments",
    "severity": "high",
    "category": "Architecture",
    "logic": "An active peering joins VPCs of different environments: high when both sides route to each other's CIDRs and NACLs and security groups admit traffic, medium (latent) when only one side or only some subnets route; cross-account and inter-Region peerings are marked. A route that sends a third VPC's CIDR to a peering is reported as a dead route (info) and never drawn as a bridge, because peering is not transitive.",
    "needs_sidecar": False
   },
   {
    "id": "CM-ARCH-003",
    "title": "Cloud WAN or hub segments join or misplace environments",
    "severity": "high",
    "category": "Architecture",
    "logic": "Against the LIVE core network policy and the routes `GetNetworkRoutes` observes, FAIL when a share, create-route or routing policy joins segments of different tiers without send-via a network function group, or a TGW route-table attachment injects routes into an `isolate-attachments` segment. Medium when an attachment's `SegmentName` or TGW association disagrees with its VPC's environment, matches no attachment-policy rule, has a pending `ProposedSegmentChange`, or sits in a prod segment with `require-attachment-acceptance = false`.",
    "needs_sidecar": True
   },
   {
    "id": "CM-ARCH-008",
    "title": "IAM users alongside an Identity Center organization instance",
    "severity": "medium",
    "category": "Architecture",
    "logic": "An Identity Center organization instance exists, yet a member account has IAM users with a console password or active access keys; high when that account is prod, Tier-0 or invited. An Identity Center account instance in a member is info and never counts as the organization's identity model.",
    "needs_sidecar": False
   },
   {
    "id": "CM-ARCH-012",
    "title": "DR copies blocked by a guardrail or not isolated",
    "severity": "high",
    "category": "Architecture",
    "logic": "High when an SCP or RCP Region deny blocks a Region that holds a workload's DR replicas, standby capacity or failover targets, or the DR Region is missing from Control Tower `governedRegions`, because failover would fail when it is needed. Low when the only DR copy (backups, snapshots or replicas) sits in the source account, and info when automatic failover targets a Region with no running capacity.",
    "needs_sidecar": False
   },
   {
    "id": "CM-ENV-001",
    "title": "Environment label conflicting or missing",
    "severity": "medium",
    "category": "Environments",
    "logic": "Medium when two evidence families each score 0.6 or more for different environments (for example the OU path says prod and the account tags say dev), or a resource's tags disagree with its account; both labels stay visible until cloudmap.toml decides. Low when a workload account has no environment scoring 0.6, and medium when it behaves like prod (Multi-AZ, deletion protection, backups, WAF) while labelled non-prod or not at all.",
    "needs_sidecar": False
   },
   {
    "id": "CM-ENV-003",
    "title": "Environments co-located in one account or VPC",
    "severity": "high",
    "category": "Environments",
    "logic": "High when two tiers, one of them prod, share a VPC or subnet, because the local route makes every subnet mutually routable and isolation rests on security groups and NACLs. Medium when prod and non-prod sit in separate VPCs of one account behind a single IAM boundary, and info for non-prod tiers sharing an account.",
    "needs_sidecar": False
   },
   {
    "id": "CM-ENV-004",
    "title": "Network path between tiers outside the hub's controls",
    "severity": "high",
    "category": "Environments",
    "logic": "FAIL when the isolation matrix shows an open or conditional path between tiers that crosses no inspection point and runs through PrivateLink or VPC Lattice exposure, two VGWs advertising a supernet on one Direct Connect gateway, TGW or Cloud WAN 1:1 NAT, or a higher tier's allow-list of a lower tier's NAT or Elastic IP, VPC endpoint (`aws:SourceVpce`) or endpoint account (`aws:VpceAccount`). Critical when a lower tier reaches prod admin ports or databases; latent paths (routable but filtered) are medium.",
    "needs_sidecar": False
   },
   {
    "id": "CM-ENV-005",
    "title": "CI/CD bridge into production",
    "severity": "critical",
    "category": "Environments",
    "logic": "FAIL when a principal that deploys to prod can be obtained from a lower tier or an unprotected trigger: a deploy role trusted by a non-prod account, an OIDC trust that admits pull requests, any branch or no environment claim, one OIDC role shared by several tiers, a prod CDK bootstrap whose roles trust a non-prod account, or a deployments account in a non-prod OU. A prod-tier deployments account trusted by every tier is expected, and its own controls are still checked.",
    "needs_sidecar": False
   },
   {
    "id": "CM-ENV-006",
    "title": "Lower tier can write what production runs",
    "severity": "critical",
    "category": "Environments",
    "logic": "FAIL when a non-prod principal can write an artifact that prod executes: an S3 artifact bucket or prefix prod deploys from, an ECR repository prod pulls from, a CodeArtifact repository, a Lambda layer, an AMI owned by a non-prod account and launched by prod, an SSM document or a Service Catalog product.",
    "needs_sidecar": False
   },
   {
    "id": "CM-ENV-007",
    "title": "Production data, keys or secrets exposed to a lower tier",
    "severity": "high",
    "category": "Environments",
    "logic": "FAIL when prod data becomes readable by a lower tier through RDS or cluster snapshot restore attributes, EBS `createVolumePermission`, S3 replication, AWS Backup copies, Lake Formation grants, Redshift datashares, DMS tasks, EventBridge or SNS forwarding, or a CloudWatch OAM link into a non-prod sink. Medium when a KMS key, Secrets Manager secret or RAM-shared SecureString grants two tiers or a non-prod workload references a prod secret ARN, and high when prod data is encrypted under a key a non-prod account owns.",
    "needs_sidecar": True
   },
   {
    "id": "CM-ARCH-009",
    "title": "Architecture drift from declared intent",
    "severity": "medium",
    "category": "Declared intent",
    "logic": "FAIL when a scope's observed facet differs from `[intent.architecture]` or a zone override (for example egress = centralized while a workload VPC has its own IGW and NAT); high when AWS-side intent (the Cloud WAN LIVE policy, TGW route-table design, SCP Region denies, declarative policies) contradicts cloudmap.toml, shown side by side. Without a declaration, FAIL when an account differs from its OU's dominant value or a workload's lower tier uses a weaker pattern than prod, and high when that tier connects to prod.",
    "needs_sidecar": False
   },
   {
    "id": "CM-ENV-013",
    "title": "Declared isolation violated",
    "severity": "critical",
    "category": "Declared intent",
    "logic": "Per directed zone pair and layer, FAIL when a deny flow or the default deny matches an observed path, members of an `isolate = true` zone reach each other, or an outside party exceeds its declared access. Critical for an open network path or an admin or write identity bridge from a lower to a higher zone, high for other open paths and medium for latent ones; without an intent file the built-in baseline applies and other cross-zone paths read 'unreviewed'.",
    "needs_sidecar": False
   },
   {
    "id": "CM-ENV-014",
    "title": "Allowed flow broader than declared",
    "severity": "high",
    "category": "Declared intent",
    "logic": "An allow flow matches, but the observed path exceeds its constraints: more ports or protocols, access above `max_access`, principals or OIDC subjects beyond those listed, or no inspection point although the flow says `via = [\"inspection\"]`. High for identity and inspection overruns, medium for ports.",
    "needs_sidecar": False
   },
   {
    "id": "CM-ENV-016",
    "title": "Intent unverifiable, stale or unmet",
    "severity": "info",
    "category": "Declared intent",
    "logic": "Lists cells that stay unknown with their gap codes (`G-ACCT`, `G-REGION`, `G-DENIED`, `G-TRUNC`, `G-OPAQUE`, `G-ONPREM`, `G-COND`, `G-REDACT`, `G-UNSUPPORTED`), expired exceptions, and intent entries that name unknown OUs, accounts, parties or zones (low). A flow with `expect = true` and no observed path is low, because it is an availability gap.",
    "needs_sidecar": True
   }
  ],
  "graph_analyses": [
   {
    "name": "Internet exposure",
    "how": "A full chain per entry point: public address, an internet route in the subnet's effective route table (longest-prefix match for IPv4 and IPv6), NACLs both ways, a security group that admits the port, and Block Public Access not blocking. Exposure then flows through front doors (load balancer listeners to targets, API Gateway integrations and VPC links, CloudFront origins, Lambda function URLs); trusted CIDRs from cloudmap.toml lower the severity, and imported Security Hub, Inspector or Access Analyzer findings serve only as cross-checks."
   },
   {
    "name": "Effective permissions with SCP and RCP",
    "how": "decide(principal, action, resource, ctx) returns ALLOW, DENY or CONDITIONAL(residual) with a trace per layer in AWS evaluation order: the resource owner's RCP chain, the principal's SCP chain (skipped for the management account and service-linked roles), the resource policy, the identity policy, the boundary and the session. An explicit Deny anywhere wins, each role-chain hop switches to the new account's SCP chain, and actions are expanded from a vendored AWS service reference."
   },
   {
    "name": "Admin closure and privilege escalation",
    "how": "Who is or can become admin, split into humans, machines and external principals, including shadow admins reached through pathfinding.cloud escalation paths. Each account's closure is computed once and reused by the attack-path and blast-radius analyses."
   },
   {
    "name": "Guardrail proof and landing-zone conformance",
    "how": "For each guardrail family (leave or close, logging tamper, Region deny, Identity Center instance creation, data perimeter), count only unconditional Deny statements, compute the exempt principals from `ArnNotLike` and `StringNotEquals` conditions, and list who can assume them. The CM-ORG, CM-TGW and CM-XACCT checks are then scored per OU and account against a reference profile picked from the detected landing-zone variant."
   },
   {
    "name": "Attack paths and choke points",
    "how": "Weighted Dijkstra and Yen k-shortest paths (k = 3, at most 8 hops) from the internet, outside accounts and OIDC issuers to crown jewels, admin and the management account, with evidence on every hop and contributing and contextual factors in the style of Security Hub exposure findings. Choke points are the smallest set of edges whose removal cuts the most paths, so the fix list starts with the change that removes the most risk."
   },
   {
    "name": "Blast radius",
    "how": "Everything reachable within N hops of a resource or breach set, walking network reach, roles, trust, escalation and data edges. At organization level, accounts condense to AccountAdmin nodes and a BFS over at most about 1,000 of them scores BR(A) = Σ tier weight × access weight × ease, where each requirement (MFA, network, ExternalId, IdP claim) lowers ease."
   },
   {
    "name": "Segmentation and isolation matrix",
    "how": "A quick attachment × attachment matrix from TGW associations, propagations, static routes, blackholes and the Cloud WAN policy, refined by longest-prefix match through VPC route tables per AZ ID, NACLs both ways and security groups, shared-VPC participants included. Each directed cell is open, conditional, latent, none (proven) or unknown with its gap code, rolled up by environment and OU."
   },
   {
    "name": "Inspection bypass and effectiveness",
    "how": "For every path between environments, and from a spoke to the internet or on-premises, check whether it crosses an inspection point and grade that point effective or nominal (default pass, no stateful or drop rules, a missing AZ endpoint, no healthy GWLB targets, an empty network function group). Asymmetry is found by recomputing the return path after NAT."
   },
   {
    "name": "Effective DNS per VPC",
    "how": "Merge private hosted zone associations, Route 53 Profile associations by priority, local and shared Resolver rules and system rules in AWS's documented order, then run each FORWARD target through the reachability engine from the outbound endpoint's subnets. The result shows who can resolve, and who can change, each private zone."
   },
   {
    "name": "Environment inference and architecture facets",
    "how": "Each account, VPC and resource gets an environment with a 0-1 score, a level and its top evidence: cloudmap.toml zones are final, then configuration facts (0.95), AWS-declared intent such as OU paths and tag policies (0.85), naming (0.6), tags and behaviour, combined by noisy-OR. Ten facets (organization model, account role, environment, separation, topology, ingress and egress, identity, logging, DR, delivery) are scored per scope, a coverage gap caps a facet at 'possible', and a fixed rule table picks the view that opens first."
   },
   {
    "name": "Environment bridges",
    "how": "Finds links between tiers that are not routes: CI/CD trusts (OIDC subjects, CDK bootstrap), role trusts, shared admin groups, artifact supply, data exposure, keys, secrets, service exposure, DNS, internet-mediated allow-lists and on-premises transit. Each bridge records its direction by tier rank, its capability (control, write, read, execute, decrypt, resolve), whether it is expected, and its evidence."
   },
   {
    "name": "Intent evaluation",
    "how": "Evaluates cloudmap.toml `[intent]` per directed zone pair and layer the way IAM evaluates policy: an explicit deny wins unless an unexpired exception waives it, an allow within its constraints is compliant, an exceeded allow is 'broader than declared', and otherwise `default_cross_zone` decides. Unknown cells are 'unverifiable', and without an intent file a built-in baseline from AWS guidance applies."
   },
   {
    "name": "External parties and pipes",
    "how": "Finds every edge whose far end is outside every scanned organization (trusts, resource policies, KMS grants, RAM shares, VPC and TGW peering, Cloud WAN, Direct Connect, PrivateLink, Resolver rules, allow-listed CIDRs, OIDC and SAML issuers) and names the party from cloudmap.toml, the scanned organizations, then the built-in catalog; anything unmatched is unidentified (CM-EXT-001). Each pipe is rated impact (1 to 4) times exposure (0 to 4), and unknown gates are scored both open and closed to give a best and a worst case."
   },
   {
    "name": "Coverage reconciliation and confidence",
    "how": "Joins collection attempts, enabled Regions, breadth sources and the inventory to classify every gap (not scanned, denied, seen but not modelled, discovered only, unresolved reference) and pushes UNKNOWN into every dependent check, KPI and matrix cell. The same rules make the scan diff coverage-aware: a resource counts as removed only when its scope was readable in both scans."
   }
  ],
  "libraries": [
   {
    "name": "Python stdlib",
    "role": "sqlite3 (read-only, hardened open), ipaddress and bisect for the interval engine, json, zlib and gzip, hmac and hashlib, tomllib for cloudmap.toml (TOML 1.0).",
    "version": "3.12 to 3.15; SQLite 3.37+"
   },
   {
    "name": "boto3 / botocore",
    "role": "Scanner only; `cloudmap map` and the other generators never import it.",
    "version": "a release at least 14 days old (1.43.x today); 1.44.6 was used to verify which fields botocore drops"
   },
   {
    "name": "pyrage",
    "role": "Decrypts an age-encrypted inventory in memory before the map is built (MIT)."
   },
   {
    "name": "Cytoscape.js",
    "role": "Map renderer, vendored and inlined after a hash check (MIT).",
    "version": "3.34.4"
   },
   {
    "name": "cytoscape-dagre",
    "role": "Left-to-right chains for exposure and attack paths.",
    "version": "4.0.1"
   },
   {
    "name": "cytoscape-fcose",
    "role": "In-browser force layout only for filtered IAM subgraphs of at most 1,000 elements; saved views use coordinates computed in Python.",
    "version": "2.2.0 (cose-base 2.2.0, layout-base 2.0.1)"
   },
   {
    "name": "cytoscape-expand-collapse",
    "role": "Collapses OUs, VPCs and subnets into aggregate nodes.",
    "version": "4.1.1"
   },
   {
    "name": "Rule data snapshots",
    "role": "pathfinding.cloud paths.json (Apache-2.0), an AWS service reference snapshot for wildcard expansion, and FSBP, CIS v5.0.0 and SRA mappings, each dated."
   },
   {
    "name": "Built-in party catalog",
    "role": "AWS-documented service accounts, fwd:cloudsec known_aws_accounts (Apache-2.0), aws-public-account-ids (MIT) and AWS's shared OIDC issuer list as dated snapshots; community entries are labelled 'community-claimed'."
   },
   {
    "name": "moto[server]",
    "role": "Fake AWS for `cloudmap demo` and every test.",
    "version": "5.2.5"
   },
   {
    "name": "pytest",
    "role": "Tests, golden layout and findings snapshots, permission-manifest checks.",
    "version": "8.x"
   },
   {
    "name": "Hypothesis",
    "role": "Property tests: shuffled inventory rows must give byte-identical HTML, and the OIDC subject matcher must handle escapes and wildcards."
   },
   {
    "name": "Playwright",
    "role": "Offline and XSS-canary tests of `cloudmap.html` (dev only)."
   }
  ],
  "output": "cloudmap.html",
  "cli": "cd ~/.local/share/cloudmap/scans/acme-0193a2f4   # one folder per scan; never under /mnt/c on WSL\ncloudmap map acme-0193a2f4.cmap.sqlite --config ../cloudmap.toml -o cloudmap.html\ncloudmap map acme-0193a2f4.cmap.sqlite --baseline ../acme-0187c9e1/acme-0187c9e1.cmap.sqlite --pseudonymize -o board.html\ncloudmap diff ../acme-0187c9e1/acme-0187c9e1.cmap.sqlite acme-0193a2f4.cmap.sqlite --ndjson > changes.ndjson\ncloudmap demo                                    # moto-backed insecure organization, no AWS needed"
 },
 "interchange": {
  "summary": "The scanner writes one lossless inventory file per scan and seals it. It is the single source of truth: the security map and the Terraform are both generated from it without calling AWS, the opt-in `cloudmap terraform --readback` check is the only later step that does, and a gap ledger lists every captured setting the Terraform cannot reproduce.",
  "canonical_store": "cloudmap's own SQLite file, written with Python's built-in `sqlite3`. There is one immutable file per scan, `<org>-<scan_id>.cmap.sqlite`, in the scan's own folder. `<org>` is a short name from `cloudmap.toml` that defaults to the organization ID (`o-…`) or, for a standalone account, the account ID; `<scan_id>` is the first 8 hex digits of a UUIDv7 whose full value is stored in `meta`. At the end the scan copies every row in primary-key order into a fresh file and stores a content hash of the canonical export in `meta`, so two seals of the same data are byte-identical.\n\nTwo tiers live in one file. `api_call` is the evidence tier: every page or error with its parameters, request ID and the redacted body as received. For JSON services cloudmap parses the wire body itself, so explicit nulls and fields newer than the installed SDK survive. `resource` is shaped like an AWS Config configuration item: the primary item verbatim, plus supplementary calls such as `s3:GetBucketPolicy`, each with an ok, absent, denied or error status. Around them sit coverage (`account`, `region_status`, `collection_attempt`, `source_capability`, `source_observation`, `reconciliation`, `gap`), facts (`edge` with evidence pointers, `field_status`, `label`, `provenance`, `activity`), the organization tables (tree, policies and targets, delegated administrators, landing-zone evidence, `access_path`, `observation`), `redaction`, `type_map` and `meta`.\n\nEvery row is keyed by partition, organization (or `standalone`), account and Region. A resource has one canonical row owned by its account; other accounts' views are observation rows, shares are edges, and anything referenced but not observed is a placeholder with a reason. The uid joins the CloudFormation type, partition, account, Region and identifier (`AWS::EC2::SecurityGroup|aws|111122223333|us-east-1|sg-0a1b2c3d4e5f60718`), with cloudmap recipes for DNS records, NACL entries and inline policies, and `unique_id` tells a replaced resource from a changed one.\n\nJSON is stored as canonical text (RFC 8785), and only SQLite 3.37 features are used, with no stored views or triggers; per-type views such as `aws_ec2_instance` are created at open time. The file opens with Ubuntu 22.04's system SQLite and newer, and older distributions use a uv-managed Python. Architects query it with plain SQL, and DuckDB can attach it read-only for heavier analysis.",
  "sidecar": "Findings, the gap ledger, the rebuild ID map, the uid-to-Terraform-address map, architecture facets and outside-party pipes go into a separate `derived.db`. It attaches the sealed inventory read-only (tested: it cannot write to it) and records the inventory hash and the rule, generator and provider versions it was built from. Re-running checks or moving to a newer Terraform provider rebuilds `derived.db` and never changes the inventory or its hash.",
  "why_terraform": [
   "It is the format infrastructure teams already read and review, with references in place of literal IDs and a comment pointing back to each inventory record.",
   "Import blocks with resource identities make it the starting point for bringing a hand-built estate under code, one account at a time, if the team wants that later. cloudmap itself only ever plans it.",
   "The opt-in `cloudmap terraform --readback` plans the code against live AWS under the read-only role, with user data and secret reads denied, and anything Terraform cannot find becomes a gap-ledger candidate.",
   "It drives the opt-in rebuild in a sandbox account, which is how fidelity gets measured. It is never an input: the map does not read Terraform."
  ],
  "limitations": [
   "The AWS provider cannot express every setting. Those settings go in the gap ledger, and awscc, a CloudFormation stack or a scripted SDK step fills what it can, in that order.",
   "Some things can never be copied: data in buckets, databases and volumes; secret values; KMS key material, which cannot leave its account; Elastic IPs and certificates, which are re-created and re-validated instead.",
   "Secrets come back as sensitive variables or write-only `*_wo` arguments. Where no write-only argument exists, as for Lambda environment variables, the value you supply lands in Terraform state, and the ledger says so.",
   "Globally unique names are renamed (S3 buckets move to the sandbox account's regional namespace), and AZ names are mapped through AZ IDs, because each account maps names to physical zones differently.",
   "AWS-managed keys, managed policies and service-linked roles are referenced, never created, and default VPC objects are adopted. Objects another engine manages, including Control Tower, LZA and AFT resources, are left out and recorded in the ledger.",
   "Write-only settings are never returned by any read API, and CloudTrail keeps only 90 days of history, so create-time choices made long ago may be unrecoverable.",
   "Physical and contractual items (Direct Connect, the on-premises side of a VPN, SES production access, quota increases) go on a manual checklist. In a rebuild into one sandbox account, SCPs and RCPs go on that checklist too; `cloudmap terraform` still writes them in the management account's module.",
   "cloudmap never bundles Terraform, whose licence has been BSL 1.1 since 1.6.0. It writes HCL and calls a Terraform 1.12+ or OpenTofu 1.12+ that you installed.",
   "The CloudFormation IaC generator is ruled out on the source side, because its resource scans create objects in the scanned account."
  ],
  "sample_hcl": "# Generated by `cloudmap terraform` from acme-0193a2f4.cmap.sqlite · DO NOT APPLY\n# Root module for 111122223333. Its provider assumes cloudmap-readonly, so apply is denied.\n\n# uid AWS::EC2::SecurityGroup|aws|111122223333|us-east-1|sg-0a1b2c3d4e5f60718\n# from ec2:DescribeSecurityGroups call 4812 /SecurityGroups/3 · clickops:launch-wizard (hint)\nimport {\n  to       = aws_security_group.launch_wizard_1_9f3a2c\n  identity = { account_id = \"111122223333\", region = \"us-east-1\", id = \"sg-0a1b2c3d4e5f60718\" }\n}\nresource \"aws_security_group\" \"launch_wizard_1_9f3a2c\" {\n  region      = \"us-east-1\"\n  name        = \"launch-wizard-1\"\n  description = \"launch-wizard-1 created 2025-03-02T10:41:07.000Z\"\n  vpc_id      = aws_vpc.prod_3f9a1c.id\n  lifecycle { prevent_destroy = true }\n}\n\nimport {\n  to       = aws_vpc_security_group_ingress_rule.launch_wizard_1_ssh_7c21d0\n  identity = { account_id = \"111122223333\", region = \"us-east-1\", id = \"sgr-04a5b6c7d8e9f0a1b\" }\n}\nresource \"aws_vpc_security_group_ingress_rule\" \"launch_wizard_1_ssh_7c21d0\" {\n  region            = \"us-east-1\"\n  security_group_id = aws_security_group.launch_wizard_1_9f3a2c.id\n  ip_protocol       = \"tcp\"\n  from_port         = 22\n  to_port           = 22\n  cidr_ipv4         = \"0.0.0.0/0\" # finding CM-NET-001\n  lifecycle { prevent_destroy = true }\n}\n\nvariable \"report_gen_api_token\" {\n  type      = string\n  sensitive = true # redacted at scan time (hmac-sha256:k1:5e0c19aa...); supply it to plan\n}\n\nimport {\n  to       = aws_lambda_function.report_gen_51be07\n  identity = { account_id = \"111122223333\", region = \"us-east-1\", function_name = \"report-gen\" }\n}\nresource \"aws_lambda_function\" \"report_gen_51be07\" {\n  region        = \"us-east-1\"\n  function_name = \"report-gen\"\n  role          = aws_iam_role.report_gen_role_x7k2qp.arn # console-made role, in global.tf\n  runtime       = \"python3.12\"\n  handler       = \"app.handler\"\n  filename      = \"cloudmap-placeholder.zip\" # code is never downloaded\n  environment { variables = { API_TOKEN = var.report_gen_api_token } }\n  # gap ledger: /configuration/Environment/Variables/API_TOKEN, class secret. No write-only\n  # argument exists here, so the value you supply lands in Terraform state.\n  lifecycle {\n    prevent_destroy = true\n    ignore_changes  = [filename, source_code_hash]\n  }\n}",
  "reproduction": {
   "summary": "Rebuilding is a separate `cloudmap repro` command in its own package and process. It is the only part of cloudmap that writes to AWS, and only into a sandbox account that carries a marker and passes a two-key check. It reads the sealed inventory file and never source credentials, and a CI test proves the scanner package cannot import it. Every difference between the source and the rebuilt sandbox must be explained by a ledger entry, or the run fails.",
   "steps": [
    "**Freeze:** take a sealed inventory by its content hash, plus the pinned SDK models, provider schemas, each target Region's CloudFormation schemas and the mapping tables.",
    "**Compute gaps (offline):** classify every captured setting as Terraform, awscc, CloudFormation, SDK-only, not settable or unmapped, with each entry marked predicted.",
    "**Plan (offline):** `cloudmap repro plan --target-account 888800000001 --region-map eu-west-1=eu-central-1` applies one rewrite map for accounts, Regions, AZ IDs, organization IDs, KMS ARNs, domains, names and AMIs. Safety transforms drop outside trusts, public rules and access keys, and the plan fails if any source account ID or ARN survives.",
    "**Preflight (writes nothing):** `cloudmap repro preflight` checks the caller, the sandbox marker parameter `/cloudmap/sandbox=true`, the account allowlist, quotas, opt-in Regions, policies through Access Analyzer `ValidatePolicy`, a saved plan and its cost. It ends with `--target-account` and a typed confirmation.",
    "**Apply:** `cloudmap repro apply` runs the saved plan, then CloudFormation stacks for types awscc cannot create, then idempotent SDK steps that each re-assert the account and tag their result with the run ID. A manual checklist comes last.",
    "**Rescan** the sandbox with `cloudmap scan`, its own read-only role and the same collector versions.",
    "**Verify:** `cloudmap repro verify` maps identifiers, normalises both inventories and diffs them, requires a second plan with zero changes, and marks each ledger entry confirmed, refuted or unverifiable.",
    "**Destroy:** `cloudmap repro destroy` tears down in reverse order under the same account checks and sweeps anything tagged with the run ID. A final rescan must find none."
   ],
   "gap_ledger": "Built automatically in three tiers: static and offline per resource, the opt-in plan-only read-back against the source (`cloudmap terraform --readback`), and confirmation after a sandbox rebuild. Each tier is pinned to the botocore, provider, CloudFormation schema and mapping versions and recomputed on upgrades, so a diff of two ledgers shows which gaps closed. Every entry is one setting of one resource with a gap class (such as provider lag, write-only, create-only, secret, data, KMS key material, global name, managed by another engine, capture gap or intentional deviation), a fill strategy (Terraform, awscc, CloudFormation stack, SDK step, rewrite, manual or not reproduced), a severity (security, functional or cosmetic) and a status (predicted, confirmed, refuted, unverifiable, resolved, or accepted with a named approver and reason). It ships as `terraform/ledger.jsonl` and in `derived.db`, and each node on the map carries a badge: full, procedural, manual, partial or irreproducible.",
   "fidelity_check": "Build an identifier map from the rebuild's Terraform state, stack outputs and SDK steps. Normalise both inventories: apply the rewrite map to the source, drop volatile fields, canonicalise policies and sets, and always compare against the source value, because omitted settings silently fall back to AWS defaults (a role's 7,200-second session limit came back as 3,600 in testing). Report fidelity per resource, per type and per setting, plus a security-weighted score over policies, rules, encryption, public access and logging, and edge fidelity. Redacted, write-only and emulator-blind fields count as unverifiable. Any difference no ledger entry explains fails the run and becomes a new entry. CI runs the same loop offline, from one moto account to another."
  }
 },
 "sample_sql_file": "acme-0193a2f4.cmap.sqlite",
 "sample_sql": "-- Security groups that let SSH (or all traffic) in from 0.0.0.0/0 or ::/0, in every scanned account.\n-- json_extract and json_each only, so it runs on SQLite 3.37 and newer.\nSELECT a.name AS account, r.region, r.name AS security_group,\n       json_extract(p.value,'$.IpProtocol') AS proto\nFROM resource r\nJOIN account a ON a.account_id = r.account_id,\n     json_each(r.configuration,'$.IpPermissions') p\nWHERE r.resource_type = 'AWS::EC2::SecurityGroup'\n  AND (json_extract(p.value,'$.IpProtocol') = '-1'\n       OR (json_extract(p.value,'$.IpProtocol') IN ('tcp','6')\n           AND json_extract(p.value,'$.FromPort') <= 22\n           AND json_extract(p.value,'$.ToPort')   >= 22))\n  AND (EXISTS (SELECT 1 FROM json_each(p.value,'$.IpRanges') x\n               WHERE json_extract(x.value,'$.CidrIp') = '0.0.0.0/0')\n    OR EXISTS (SELECT 1 FROM json_each(p.value,'$.Ipv6Ranges') y\n               WHERE json_extract(y.value,'$.CidrIpv6') = '::/0'));\n\n-- Errors and access denials in enabled Regions (or global services) that nobody accepted.\n-- Any row here makes `cloudmap scan` exit non-zero: unscanned is never clean.\nSELECT c.account_id, c.region, c.collector, c.resource_type, c.status, c.deny_policy_type\nFROM collection_attempt c\nLEFT JOIN region_status rs ON rs.account_id = c.account_id AND rs.region = c.region\nWHERE c.status IN ('error','access_denied')\n  AND c.accepted_exception IS NULL\n  AND (c.region = 'global' OR rs.opt_status IN ('ENABLED_BY_DEFAULT','ENABLED'))\nORDER BY c.account_id, c.region, c.collector;",
 "sample_file": "terraform/111122223333/us-east-1.tf",
 "tools_note": "Hands-on tests ran against a local mock AWS (moto) with fake credentials, never real accounts. Fact-checks confirmed 111 of 131 claims and corrected 10; no correction changed a verdict. Weighted decision (out of 10): cloudmap's own collectors 7.74, Steampipe SQLite extension 7.24, Cloud Control 6.76, AWS Config 6.30.",
 "tools": [
  {
   "tool": "cloudmap's own read-only collectors (boto3)",
   "tested": "Baseline design",
   "role": "Primary engine · 7.74",
   "tone": "ok",
   "why": "Captures every raw response, including console defaults, the credential report, access keys and S3 policy status that other sources miss. Runs offline against moto. No vendor account."
  },
  {
   "tool": "CloudQuery, current AWS plugin (v35)",
   "tested": "Install and sync against mock AWS",
   "role": "Not the engine",
   "tone": "bad",
   "why": "Every plugin download failed with \"unauthorized\" until `cloudquery login` or an API key, including the free SQLite output, which is an official integration (only community integrations skip login). Closed source and billed by rows synced; the free plan is capped at 1M rows a year. Usage telemetry can't be turned off. Fact-check: 31 claims confirmed, 6 corrected, verdict unchanged."
  },
  {
   "tool": "CloudQuery, last open-source AWS plugin (v22)",
   "tested": "Offline sync against mock AWS",
   "role": "Reference only",
   "tone": "muted",
   "why": "Works offline, but unmaintained since November 2023 and missing 668 newer tables. Stores secrets in plain text by default, and access-denied errors become empty values."
  },
  {
   "tool": "Steampipe SQLite extension (AWS plugin v1.36)",
   "tested": "Offline query against mock AWS",
   "role": "Optional cross-check · 7.24",
   "tone": "accent",
   "why": "Apache-2.0 and fully offline, so it can cross-check long-tail coverage after the MVP if you download it. Not lossless: it keeps a curated projection of each response, one failed call drops a whole table, and secrets persist unless columns are allow-listed."
  },
  {
   "tool": "Steampipe CLI and standalone exporter",
   "tested": "Binary licence inspection",
   "role": "Don't bundle",
   "tone": "bad",
   "why": "The CLI is AGPL-3.0, and the exporter binary links AGPL code even though its repository is Apache-2.0."
  },
  {
   "tool": "Terraform Search (`terraform query`)",
   "tested": "Mock AWS, compared with direct API calls",
   "role": "Reference only",
   "tone": "muted",
   "why": "Hides console defaults with no opt-in: it found 1 of 2 VPCs, 1 of 7 subnets, 0 of 2 network ACLs and 1 of 2 IAM roles. Stops silently at 100 results per list."
  },
  {
   "tool": "`terraform plan -generate-config-out` and OpenTofu",
   "tested": "8 imports against mock AWS",
   "role": "Reference only",
   "tone": "muted",
   "why": "4 validation errors on 8 resources (OpenTofu: 21), and user data written in plain text. Useful later as a fidelity cross-check, not for discovery."
  },
  {
   "tool": "AWS Config",
   "tested": "Hand-built state (no recorder) in mock AWS",
   "role": "Long-tail source if already on",
   "tone": "accent",
   "why": "Free to read, but usually off in hand-built accounts, and the scanner must never turn it on because recording is billed."
  },
  {
   "tool": "AWS Resource Explorer",
   "tested": "Docs; not available in moto",
   "role": "Coverage cross-check, with care",
   "tone": "accent",
   "why": "Free metadata search, but a search can trigger setup when its service-linked role exists, and results are partial without that role."
  },
  {
   "tool": "Cloud Control API",
   "tested": "Schema analysis; not available in moto",
   "role": "Long-tail collector · 6.76",
   "tone": "accent",
   "why": "Read inside cloudmap's own collectors for types without a hand-written collector: no extra charge and about 1,300 resource types. Some read handlers call secret APIs, so those types are skipped; it can't replace the core collectors."
  },
  {
   "tool": "Resource Groups Tagging API",
   "tested": "Mock AWS",
   "role": "Cross-check only",
   "tone": "accent",
   "why": "Never-tagged resources are invisible, so it can never prove completeness."
  },
  {
   "tool": "Security graph tools (Cartography, Prowler, ScoutSuite, Fix Inventory, PMapper)",
   "tested": "Hands-on against mock AWS (Cartography with Neo4j, Prowler and others)",
   "role": "Findings import · references",
   "tone": "muted",
   "why": "Prowler only as an opt-in findings import (OCSF), in its own environment; Cartography and PMapper as design references. Every tool stores a transformed model rather than raw API responses, so none can feed the inventory losslessly."
  }
 ],
 "decisions": [
  {
   "topic": "Map views (your decision, 20 Nov 2026)",
   "choice": "3D stack as the default map, with Explorer and the reachability matrix as additional views. All three come from one intermediate file (view.json, schema cmap-view/1) rendered by one generator into one offline HTML, with selection linked between views.",
   "alternatives": "Chart, trust-zone swimlanes, metro, radial and the original prototype. These are kept as archived options and can come back as extra renderers of the same view.json.",
   "rationale": "You found the stack easiest to use and to organise. After using the designs, five judges gave it the best usability (7.8 of 10), and four of them recommend it as the main surface. Explorer covers the flat print and PDF sheet and detailed reading. The matrix covers 300-account scale, screen readers and CSV/diff, the stack's weak spots."
  },
  {
   "topic": "Your answers to the open questions (20 Nov 2026)",
   "choice": "Recon 0a in v1. Hub in the audit account plus a management-account role. Fallback to any reachable role, downscoped and recorded. Report-generator calls only as an edge case with --allow-reports. About 200 accounts within a working day. People stored pseudonymously. Security Hub, Inspector and Access Analyzer findings as read-only cross-checks. All network constructs in Phase 4. No real sandbox accounts for now. Connector order driven by scan results or customer requests.",
   "alternatives": "The other options listed under Your call.",
   "rationale": "Your choices. Two widen scope (all network constructs in Phase 4; recon 0a in v1). One lowers confidence (no real-AWS validation before 1.0). See the notes under each question."
  },
  {
   "topic": "Error handling and partial access (your rule, 20 Nov 2026)",
   "choice": "Every API call is isolated. Denials, missing services, disabled regions, throttling, timeouts and partial pages are recorded in the coverage ledger with a reason, and the scan continues. A storm breaker per account, region and service limits wasted calls, but nothing stops other collectors. The scan always completes and seals, and the exit code reports partial coverage.",
   "alternatives": "Failing fast on the first AccessDenied, or skipping a whole account after one error.",
   "rationale": "Customers will not open everything, on purpose or by mistake. Maximum coverage means taking everything that is readable and stating exactly what was not, instead of stopping."
  },
  {
   "topic": "Scope of version 1",
   "choice": "AWS only, including recon tier 0a (offline, zero network requests). SaaS connectors and online recon come later as opt-in extensions, ordered by what your first real scans rank highest or what customers ask for.",
   "alternatives": "Multi-cloud or SaaS connectors from the start",
   "rationale": "Ship the read-only AWS map first. The schema reserves provider and tenant columns now, so extensions plug into the same inventory without a migration."
  },
  {
   "topic": "Market position",
   "choice": "cloudmap complements CNAPP/CSPM tools and Security Hub as a point-in-time assessment, and hands data on in open formats (SQLite, JSON lines, ASFF/OCSF, .drawio).",
   "alternatives": "Continuous monitoring, runtime sensors, workload scanning or remediation features",
   "rationale": "The comparison of 48 products found none that documents cloudmap's combination: an owned lossless inventory, coverage gaps, offline whole-organization reachability and Terraform with a gap ledger. The CNAPP features need a hosted backend, sensors or write access."
  },
  {
   "topic": "Source of truth",
   "choice": "One sealed, immutable SQLite file per scan (`<org>-<scan_id>.cmap.sqlite`) holds redacted raw responses, resources, edges with evidence and coverage. Findings, the gap ledger and the rebuild ID map go in `derived.db`, and the map and the Terraform are generated from these two files only.",
   "alternatives": "Terraform as the interchange; plain JSON files; a CloudQuery or Steampipe database; DuckDB as the store",
   "rationale": "Terraform can't hold every setting or computed facts like public IPs, and there is no IaC to read. A content hash makes each scan reproducible evidence that re-running checks never changes, at about 14 MB for 6,800 resources in a local test."
  },
  {
   "topic": "Resource identity and ownership",
   "choice": "Each resource gets a stable ID from its CloudFormation type, partition, account, region and Cloud Control identifier, and exactly one canonical row in its owner account. Shares are edges, each account's view is an observation row, and referenced but unseen resources become placeholders.",
   "alternatives": "ARNs as IDs; one row per account that can see a resource",
   "rationale": "The scheme covers things with no ARN (DNS records, NACL entries, inline policies) and tells a replaced role from a modified one. One owner row avoids double counting shared subnets and Transit Gateways, which would break counts and reachability."
  },
  {
   "topic": "Platform floor",
   "choice": "Python 3.12 to 3.15 and SQLite 3.37 or newer, checked at startup before any file is opened.",
   "alternatives": "A newer SQLite floor (for the `->>` operator); Python 3.14-only APIs without fallbacks",
   "rationale": "Ubuntu 22.04 ships SQLite 3.37.2, where `->>` fails. RHEL 9 and Debian 11 users can run a uv-managed Python that bundles a newer SQLite."
  },
  {
   "topic": "Discovery engine",
   "choice": "cloudmap's own read-only boto3 collectors (7.74/10), with a Cloud Control sweep for long-tail types inside the same code. The Steampipe SQLite extension (7.24) and AWS Config serve only as optional cross-checks, and CloudQuery is not used in the MVP.",
   "alternatives": "CloudQuery, Steampipe, `terraform query` or AWS Config as the engine",
   "rationale": "Weighted decision after hands-on tests against moto and fact-checks: only calls cloudmap makes itself keep raw responses and per-call outcomes. CloudQuery's current plugin also needs a vendor login, is billed past 1M rows a year and has telemetry that can't be turned off."
  },
  {
   "topic": "Multi-account",
   "choice": "Organization discovery is step zero of every scan, and a single account is an organization of one. Account fan-out ships in the MVP, and hub-and-spoke stitching follows in Phase 4.",
   "alternatives": "A single-account tool with organizations added in a late phase",
   "rationale": "A spoke scanned alone is full of foreign references, such as the hub's Transit Gateway and shared subnets. SCP context decides how every denial is classified, and adding organization keys later would mean re-modelling every table."
  },
  {
   "topic": "Scanner access path",
   "choice": "Member roles trust only the exact hub role ARN inside your organization (`aws:PrincipalOrgID`) and require a `cloudmap-*` SourceIdentity. Each account gets one refreshable session, renewed at about 45 minutes through a regional STS endpoint. Decided 20 Nov 2026: where cloudmap-readonly is missing, cloudmap also uses any reachable role (OrganizationAccountAccessRole, AWSControlTowerExecution, Identity Center permission sets) for maximum coverage, always downscoped with a read-only session policy, guarded, recorded per account and named in a banner.",
   "alternatives": "Trusting the account root; ExternalId on every internal role; long session durations",
   "rationale": "SourceIdentity appears in every account's CloudTrail, so scans are auditable and easy to filter. AWS advises against ExternalId for internal roles, role chaining caps sessions at one hour, and global-endpoint tokens fail in opt-in regions."
  },
  {
   "topic": "Breadth sources",
   "choice": "In the MVP, unmodelled resources come from the Tagging API, Resource Explorer where a user-owned index is active, a Cloud Control identifier sweep and existing Config data, each with reconciliation verdicts and gap rows. Deeper Cloud Control reads are opt-in (`--deep cloudcontrol`), Cost Explorer runs once per scan within a request budget, and reading trail logs from S3 is not in v1.",
   "alternatives": "Ignoring unmodelled types until later phases; calling Resource Explorer Search",
   "rationale": "In a hand-built estate, what the scanner can't model is what nobody knows about, and these sources are free. Search and a first ListResources can create an index and view, so cloudmap checks for an active index first and never calls Search, and absence from Resource Explorer proves nothing."
  },
  {
   "topic": "Read-only enforcement",
   "choice": "Read-only by default, with edge-case exceptions only (your rule, 20 Nov 2026). A botocore allowlist is generated from the collector manifests and the AWS service reference, and any operation not classified Read or List is refused unless it is on the closed edge-case list and its flag is set. A generated IAM policy based on SecurityAudit carries explicit denies, and reads with side effects are hard-blocked. AssumeRole is allowed only into role ARNs in the access plan. Edge-case calls (report or job starters such as iam:GenerateCredentialReport) never change resources, policies, roles or tags. They need --allow-reports, and they are recorded on the scan and in the output banner. cloudmap never deploys its own roles.",
   "alternatives": "AWS ReadOnlyAccess as-is; SecurityAudit alone; allowing calls by access level or verb prefix",
   "rationale": "ReadOnlyAccess includes `s3:GetObject`, `dynamodb:Scan` and `ssm:GetParameter`, and SecurityAudit alone misses newer reads such as Resource Explorer. AssumeRole is classed as a write, and several read-level calls start jobs or are billed."
  },
  {
   "topic": "Secrets",
   "choice": "Secret values, S3 objects, instance user data and Lambda code are never fetched by default, and secret scanning is an opt-in that stamps a banner on every output. Values the APIs return anyway become markers with the key, a length bucket and a keyed HMAC fingerprint before the first write.",
   "alternatives": "Always scanning user data and environment variables",
   "rationale": "Both judges preferred it, and it matches your decision. The inventory stays free of credentials even when an API returns them in ordinary metadata."
  },
  {
   "topic": "Inventory protection",
   "choice": "Sealed inventories and any JSON lines export can be age-encrypted (pyrage) to your team's recipients from the MVP on, while derived.db, the map and the Terraform stay in clear. Files are 0600 in a 0700 directory on the Linux filesystem, working files are refused on `/mnt/c` under WSL, and received inventories open in a hardened read-only mode.",
   "alternatives": "Strict permissions only, with encryption later; an always-encrypted SQLCipher working database by default",
   "rationale": "The inventory is an attack-surface blueprint from the first scan, and pyrage is a 0.92 MB MIT-licensed wheel. On WSL, `/mnt/c` ignores chmod, and SQLCipher would cost plain-SQLite and DuckDB access."
  },
  {
   "topic": "Offline map",
   "choice": "One HTML file with Cytoscape.js inlined, a preset layout computed in Python, precomputed aggregation tiers (organization, OU, account, VPC) and a strict CSP with `connect-src 'none'`.",
   "alternatives": "D3, React Flow or Sigma.js; force layout; a local web server or a hosted dashboard",
   "rationale": "Compound nodes fit account › region › VPC › subnet, while force layout took 48 s for 8,000 elements in a local test and moves between runs. The map is an attack-surface blueprint, so it must not be able to send data anywhere."
  },
  {
   "topic": "Checks",
   "choice": "Rules as data, mapped to Security Hub FSBP and CIS AWS Foundations v5.0.0 IDs, including read-only versions of the CloudWatch.1–14 checks that Security Hub leaves manual.",
   "alternatives": "Hard-coded checks; Prowler as a dependency; CIS v7.0.0 as the headline framework",
   "rationale": "Findings reconcile with Security Hub, which uses CIS v5.0.0. Prowler needs live credentials and does not support Python 3.14 yet, so its output becomes an optional import."
  },
  {
   "topic": "Policy and reachability engines",
   "choice": "Three-valued, organization-aware engines written in-house: attack paths over-approximate, guardrail proofs under-approximate, and both return 'inconclusive' at their limits. Transit Gateway forwarding is derived from associations, propagations and routes, with SearchTransitGatewayRoutes as a cross-check. Phase 4 evaluates everything, including Cloud WAN segment routing, Direct Connect, Site-to-Site VPN and VPC Lattice (decided 20 Nov 2026).",
   "alternatives": "An Allow-only policy matcher; trusting route-search output alone; networkx or Neo4j",
   "rationale": "An Allow-only matcher could put a phantom path on the CISO page, and the Transit Gateway shows only preferred routes and drops overlapping propagations silently. In-house algorithms keep the runtime dependencies to boto3 and pyrage, and every result stays traceable."
  },
  {
   "topic": "Outside parties",
   "choice": "Outside parties are drawn as pipes into what they can reach, named from a built-in catalog and your `cloudmap.toml` registry, and anything unmatched is flagged CM-EXT-001. The AWS-side party view (pipe grammar, owner checklists, dated attestations) ships in v1 with no outbound calls.",
   "alternatives": "Naming from the catalog or the registry alone; looking up account owners online",
   "rationale": "No registry names the owner of an AWS account ID, so the catalog and your registry are the only names cloudmap uses, and community entries are labelled community-claimed. An unidentified party is often the most useful finding."
  },
  {
   "topic": "Architecture detection",
   "choice": "Each scope (VPC, account, OU, organization, region, workload) is described by ten facets with a confidence level and evidence, and a fixed rule table picks the opening view. Declared intent in `cloudmap.toml` turns heuristics into verdicts.",
   "alternatives": "One architecture label per estate",
   "rationale": "Mixed estates differ by OU, and a fixed rule table makes the same inventory always open the same view. When a needed call was denied or skipped, absence-based rules switch off for that scope and the gap shows."
  },
  {
   "topic": "Terraform generation",
   "choice": "A custom generator writes references, import blocks with identities, explicit security arguments, `jsonencode()` policies and sensitive variables, with one owner per object (hashicorp/aws, then awscc, then a CloudFormation stack, then an SDK step). `cloudmap terraform` output is for adoption: plan-only, and cloudmap never applies it.",
   "alternatives": "`terraform plan -generate-config-out`; Terraformer; two providers managing one object",
   "rationale": "Config generation is still experimental, and it writes user data in plain text. Terraformer was archived on 2026-03-16."
  },
  {
   "topic": "Gap ledger",
   "choice": "Every captured setting the Terraform does not reproduce gets a ledger entry with a reason, in `derived.db` and as JSON lines. It is computed statically from Phase 1, can be checked by the opt-in `cloudmap terraform --readback` and is confirmed after a rebuild, with reason codes that reuse the CloudFormation IaC generator's warning names.",
   "alternatives": "Best-effort Terraform with no record of what it drops",
   "rationale": "Your decision requires that nothing is dropped silently. Versions are pinned and the ledger is recomputed on upgrades, and a rebuild fails if any difference has no ledger entry."
  },
  {
   "topic": "Reproduction",
   "choice": "`cloudmap repro` is a separate package with its own entry point, IAM role and process. It writes only into an allowlisted sandbox account that passes a two-key check, measures fidelity by rescan and diff, and drives a user-installed Terraform or OpenTofu.",
   "alternatives": "Applying generated Terraform in place; a rebuild mode inside the scanner; bundling Terraform",
   "rationale": "The scanner stays strictly read-only, and a CI test fails if it imports the writer. Terraform has been BSL 1.1 since 1.6.0, which restricts embedded competitive use."
  }
 ],
 "phases": [
  {
   "name": "Phase 0: Contract and skeleton (1–3 days)",
   "goal": "Freeze the inventory contract, the multi-account schema and the safety rails, so the scanner and both generators can be built separately.",
   "deliverables": [
    "Commands wired up: `cloudmap scan`, `cloudmap map`, `cloudmap terraform`, `cloudmap diff` and `cloudmap demo`. `cloudmap repro` starts as an empty stub in its own package, so the separation test runs from day one.",
    "Inventory schema v1 with the seal, a canonical JSON function, hardened open and TEMP views, plus the `derived.db` schema for findings, the gap ledger and the rebuild ID map.",
    "Multi-account tables from the start: organization, accounts, account roles, access paths, observations and which account's view each record comes from. Every row carries partition, organization (or `standalone`), account and region, and coverage statuses include the denied and skipped variants.",
    "Fields frozen for later phases: typed edge kinds with an API-sourced or inferred flag, an IaC-status column, provider and tenant columns, and reserved party, connector and recon evidence tables.",
    "Read-only guard with the collector-manifest allowlist, a hard denylist and AssumeRole limited to planned role ARNs, plus capture hooks and the redaction registry with a keyed HMAC.",
    "A collector interface (manifest, operation, recorder) that future connectors reuse, so they inherit the guard, capture, redaction and coverage rows.",
    "`cloudmap.toml` v1 with a validator: the outside-party registry, crown jewels, trusted CIDRs, declared intent and attestations.",
    "Hermetic test harness, the console_defaults patcher, the moto multi-account world builder with its overlay and fix-up layer, a SQLite 3.37.2 CI job and vendored Cytoscape.js."
   ],
   "exit_criteria": "`make test` passes with the network blocked, the sample inventory opens on SQLite 3.37.2, two seals of the same data are byte-identical, a planted view or trigger is blocked, and the guard rejects an undeclared call before it is signed."
  },
  {
   "name": "Phase 1: First end-to-end demo (3–5 days)",
   "goal": "`make demo` turns a seeded 3-account moto world into a sealed inventory file, an offline map and Terraform with a gap ledger, with no AWS account.",
   "deliverables": [
    "The demo world: hub, spoke and external accounts with console defaults, the ClickOps baseline (F0) and the insecure startup (F1), including planted safe controls that must pass.",
    "Organization discovery runs first, and collectors run through the access-plan executor even for one account.",
    "Collectors for organizations, regions, VPC networking with every default, security groups, NACLs, instances, IAM and S3 posture. Each call writes its outcome, region status and gap rows from the first collector on.",
    "Inventory writer with redaction before the first write, the seal and the canonical JSON lines export.",
    "Map v0: architecture map with account boundaries, internet exposure with proof chains that include VPC Block Public Access, and a coverage view with real data.",
    "A scan of the spoke alone shows the hub's Transit Gateway and a shared subnet as foreign placeholders with gap rows.",
    "The first eight checks, including CM-EXP-001, CM-EXP-006, CM-NET-001, CM-IAM-001 and CM-COV-001, which turns coverage gaps into findings.",
    "Terraform generator v0 with the static gap ledger for the demo types, using the CloudFormation IaC generator's warning names as reason codes, `prevent_destroy` on imported resources, and each resource's Terraform address kept in `derived.db`.",
    "Fault fixtures (F5) and the redaction and injection canaries (F10)."
   ],
   "exit_criteria": "The demo runs offline in under a minute, the exposed bastion shows as critical with its proof, every injected fault becomes a coverage row without crashing the scan, no planted secret appears in any output, and two runs are byte-identical."
  },
  {
   "name": "Phase 2: MVP breadth and the CISO page (2–3 weeks)",
   "goal": "Cover the curated resource set in every account and enabled region with nothing silently missing, and give the CISO an executive summary and the coverage views.",
   "deliverables": [
    "Organization discovery and fan-out: the OU tree, offline SCP and RCP chains, the SCP region matrix, refreshable per-account sessions, throttling budgets and checkpoints. Checks CM-ORG-002 to CM-ORG-005 and CM-ORG-009.",
    "Collectors for networking, front doors (load balancers and Lambda function URLs), data, identity and logging, up to about 56 types, plus region-level settings such as EBS default encryption, IMDS defaults, block-public-access states and IPAM pools. API Gateway and CloudFront appear as discovered-only rows until Phase 3.",
    "Breadth sources and reconciliation: the Tagging API, Resource Explorer only where a user-owned index is active, a Cloud Control identifier sweep, existing Config data, CloudTrail event history, and Cost Explorer once per scan from the management-account role, behind a paid-API guard with a request budget. Unmodelled resources become discovered-only rows.",
    "Console fingerprints, managed-by detection (CloudFormation, Elastic Beanstalk, Auto Scaling, EKS, landing-zone fingerprints) and CloudTrail attribution.",
    "Inventory encryption with age (`--encrypt-to`), addressed to your team's recipients and covering any JSON lines export.",
    "About 30 checks mapped to FSBP and CIS AWS Foundations v5.0.0, read-only CloudWatch.1–14 checks, and trusted CIDRs from `cloudmap.toml` that lower exposure. Findings based on configuration alone carry the label 'runtime context unknown'.",
    "Facet engine v1: organization model, account roles, environment class with score and evidence, ingress and egress per VPC, identity model and logging centralisation. Checks CM-ARCH-008, CM-ENV-001 and CM-ENV-003; the architecture profile is the fingerprint card, and the trail-bucket owner test arrives with CM-ORG-008 in Phase 4.",
    "Views: executive summary with a headline from proven exposure chains only, an estate-size panel and the scan hash; findings; coverage by account and region; reconciliation; 'What we can't see'; organization tree; basic scan diff. The CISO page also gets an architecture fingerprint card and an 'External pipes' tile that counts the outside principals found in trusts and policies; it becomes named pipes in Phase 3.",
    "Gap ledger v1 for the 15–20 core types with curated mappings, and a per-type coverage table generated from the collector manifests.",
    "Optional, read-only import of existing Security Hub, Inspector and Access Analyzer findings as cross-checks.",
    "Demo and fixtures: the 8-account synthetic landing zone with a closed and an invited account, and fixtures F0–F9."
   ],
   "exit_criteria": "The demo shows every planted issue and none of the planted safe controls, every check has passing, failing and negative tests, coverage % and IaC-reproducible % show separately, a killed organization scan resumes from its checkpoints, and the scan exits non-zero on unaccepted gaps. A single account still works as an organization of one."
  },
  {
   "name": "Phase 3: Identity, attack paths and blast radius (2–3 weeks)",
   "goal": "Answer how an attacker gets from outside, or from another account, to the crown jewels or to admin, with proof for every hop.",
   "deliverables": [
    "A three-valued, organization-aware IAM policy engine from day one: NotAction and NotResource, explicit denies, permission boundaries, SCP and RCP layers, chain memoisation and a trust inverted index.",
    "Identity Center collection and IAM-gated access edges (Session Manager, EC2 Instance Connect Endpoint, EKS access entries). `AWSReservedSSO_*` roles count as human admins.",
    "Collectors for API Gateway v1 and v2, CloudFront, Route 53 public and private hosted zones, Route 53 Domains, ACM and Elastic Beanstalk. They feed CM-EXP-003 and, if tier 0a is approved, CM-RECON-201 to CM-RECON-203.",
    "Trust and escalation edges from pathfinding.cloud, attack paths with Yen's k-shortest paths, choke points and blast radius. Paths return 'inconclusive' when depth or size limits are hit.",
    "Exposure scoring with contributing and contextual traits and visible score factors, following Security Hub's exposure-finding model. Crown jewels come from `cloudmap.toml` and tags, with name hints as a fallback.",
    "Blast radius at account level, with account condensation. Checks CM-XACCT-001 to CM-XACCT-007, CM-ORG-006, CM-IAM-004, CM-IAM-008, CM-IAM-009 and CM-PATH-001.",
    "Outside parties as pipes: the pipe grammar classifies how broad each OIDC, SAML and cross-account trust is, names each party from the built-in catalog and your registry, and flags anything unmatched as CM-EXT-001.",
    "Party view on AWS-side evidence: party cards, rating ranges, owner checklists, dated attestations from `cloudmap.toml`, and observed use from RoleLastUsed and a `LookupEvents` pass filtered by EventName for `AssumeRole`, `AssumeRoleWithWebIdentity` and `AssumeRoleWithSAML`. Checks CM-CONN-001 to CM-CONN-012; party-side controls show as unknown or attested until connectors exist.",
    "A bridge engine for non-network paths between environments: CI/CD roles including CDK bootstrap trust, artifact stores, shared admin groups, keys and secrets. Checks CM-ENV-005 to CM-ENV-007; shared admin groups are reported by CM-XACCT-006.",
    "If you approve recon tier 0a: indicator extraction, an interval engine over your own address space, bundled cloud and CDN range lists with snapshot dates, a downloaded `ip-ranges.json` read from a path in `cloudmap.toml`, and checks CM-RECON-201 to CM-RECON-203. Community account lists are part of the base party catalog either way.",
    "Views: identity and trust, attack paths, blast radius at resource and account level, and data stores with who can reach them. The executive headline now comes from engine-found paths."
   ],
   "exit_criteria": "On the recorded IAM Vulnerable replay, the privesc scenarios and fn1–fn4 are flagged and fp1–fp5 are not. Precision and recall per path family are reported against pathfinding-labs with CI failing on any regression, no path crosses an explicit deny, and every pipe in the demo is named or flagged CM-EXT-001."
  },
  {
   "name": "Phase 4: Landing zones, hub-and-spoke and architecture (about 3–4 weeks)",
   "goal": "Stitch the network across accounts, read landing zones in depth, recognise the architecture of each part of the estate, and compare what the scan finds with your declared intent.",
   "deliverables": [
    "Cross-account stitching for Transit Gateway, RAM shares, VPC sharing, peering, DNS and PrivateLink, with owner precedence and an evidence strength on every cross-account edge.",
    "A three-valued reachability engine: Transit Gateway forwarding derived from associations, propagations, static routes and VPC route tables, with SearchTransitGatewayRoutes as a cross-check, plus inspection grading and effective DNS per VPC.",
    "A published reachability-limits page modelled on Reachability Analyzer and Network Access Analyzer. Firewalls behind a Gateway Load Balancer show as opaque hops, and constructs the engine can't evaluate become path-level gaps (CM-ARCH-014).",
    "Deep landing-zone reads through the management-account role: Control Tower baselines, controls and drift, LZA and AFT, and security-service enrollment. Landing-zone APIs run only with an ARN from `cloudmap.toml`, because `ListLandingZones` can create a landing-zone ARN on older landing zones and the management role denies it.",
    "Architecture detection: separation and topology facets for every VPC and OU (islands, peering meshes, flat, segmented or inspected hubs, shared VPCs, Cloud WAN segments, hybrid links) and the three-valued isolation matrix.",
    "Declared intent: the `[intent]` block in `cloudmap.toml` is evaluated offline across every account and region. AWS-side intent (Cloud WAN live policy, declarative policies, existing Network Access Analyzer and Reachability Analyzer results) is imported read-only.",
    "Organization scan scoping (OU include and skip lists, skipped regions, an account skip tag) and a Terraform module for the member role next to the StackSet.",
    "Views: network hub with a scenario badge, the architecture map at organization level (starting from exceptions and the hub backbone), landing-zone scorecard with a per-OU preventive-posture score, environment lanes, isolation and peering matrices. The changes view gains edges, a changed-fields panel and JSON lines change events.",
    "Checks CM-TGW-001 to CM-TGW-008, CM-ORG-001, CM-ORG-007, CM-ORG-008, CM-ARCH-002, CM-ARCH-003, CM-ARCH-009, CM-ARCH-014, CM-ENV-004, CM-ENV-013, CM-ENV-014 and CM-ENV-016.",
    "Nine architecture fixture estates (islands, centralized router, segmented hub with inspection, peering mesh, shared VPC, Cloud WAN, two regions, two tiers on one VPN, mixed estate), each with golden facets and findings."
   ],
   "exit_criteria": "The demo landing zone renders with its flat Transit Gateway, inspection bypass and external share flagged with evidence, every planted safe control passing and every unreadable account or region shown as UNKNOWN. The islands fixture reads 'account per environment, independent networks, bridged by 2 non-network paths', verdicts agree with Reachability Analyzer's documented semantics on fixture topologies, and shuffled inventory rows give byte-identical HTML."
  },
  {
   "name": "Phase 5: Gap ledger, Terraform and scale hardening",
   "goal": "Make `cloudmap terraform` cover every modelled type across the organization with a complete gap ledger, and keep very large estates usable.",
   "deliverables": [
    "One owner per object, computed against the pinned releases: hashicorp/aws, then awscc, then a CloudFormation stack, then a procedural SDK step.",
    "Multi-account Terraform: one root module per account using the hashicorp/aws 6.x per-resource `region` argument, both halves of each cross-account pair, stacks split by lifecycle, and data blocks for networking that another account owns.",
    "Landing-zone handling: `aws_controltower_*` blocks for Control Tower organizations and the organization layer with account blocks commented out for hand-built ones. Resources that Control Tower, LZA or AFT own are excluded and recorded in the ledger.",
    "`cloudmap terraform --readback`, the one opt-in step that calls AWS: a plan of the generated code against the source under the read-only role, with a session policy that also denies `ec2:DescribeInstanceAttribute` and secret reads and a SourceIdentity set in the provider's `assume_role`. It never uses `-generate-config-out`, keeps the workspace, plan file and plan JSON on tmpfs, redacts them before any write, and passes only with zero changes.",
    "Offline acceptance checks: `terraform validate` against a local provider mirror and `terraform fmt` idempotence.",
    "Pinned schema bundles (botocore models, provider schemas, CloudFormation schemas) with a ledger recompute on every upgrade.",
    "Exports: .drawio and Mermaid for the map, JSON for the graph, ASFF/OCSF for findings, and a redacted share bundle that hashes names, IDs and ARNs consistently.",
    "Scale: precomputed aggregation tiers, canvas rendering for large matrices, organization-level completeness oracles (Config aggregator counts, Resource Explorer member indexes, IPAM), and tests on synthesized 200- and 500-account inventories.",
    "Multi-region and DR classification shown 'as observed at scan time' (CM-ARCH-012), plus any network constructs deferred from Phase 4.",
    "Optional imports you install yourself, each run as a separate process: Prowler OCSF findings and the Steampipe SQLite cross-check, read with `cloudmap map --import <file>` into derived.db."
   ],
   "exit_criteria": "Every captured setting of every modelled type is used by the Terraform or has a ledger entry with a reason, a second plan against moto shows zero changes, and a synthetic 200-account organization and a 10,000-resource estate stay interactive within the visible-element budget."
  },
  {
   "name": "Phase 6: Reproduction pipeline",
   "goal": "Rebuild a scanned estate in a sandbox account with measured fidelity through `cloudmap repro`, the only part of cloudmap that writes to AWS.",
   "deliverables": [
    "`cloudmap repro plan`, `preflight`, `apply`, `verify` and `destroy` in their own package and process. A CI test fails if the scanner's code imports the writer or names a write operation.",
    "One deterministic rewrite map for account IDs, partitions, regions, AZ IDs, organization and OU IDs, KMS ARNs, domains and names. Outside trusts, public rules and access keys are neutralised by default, and each change becomes a ledger entry.",
    "A preflight that writes nothing: regional STS identity, the sandbox marker `/cloudmap/sandbox=true`, the account allowlist, a target outside the source inventory, quotas, region availability, Access Analyzer policy validation, a cost estimate and a typed confirmation.",
    "Apply in order (the saved Terraform plan, CloudFormation stacks, idempotent SDK steps that re-assert the account), then a manual checklist for Direct Connect, certificates, quota increases and similar items.",
    "Rebuild inputs grouped as secrets, scoped artifacts and external references. The organization layer (OUs, SCPs, RCPs) is always a ledger gap and goes on the manual checklist.",
    "Verify by rescanning the sandbox with the same collectors and diffing the normalised inventories. Ledger entries move from predicted to confirmed, refuted or unverifiable.",
    "Destroy in reverse order with a Tagging API sweep for the run ID. A final rescan must find zero run-ID resources.",
    "Sandbox guardrails in the docs: Region-fence SCPs, denies on IAM users and access keys, an RCP with an `aws:PrincipalOrgID` condition, Budgets actions and a reusable pool of sandbox accounts.",
    "A fidelity report: resource coverage, field and security-weighted fidelity, edge fidelity, idempotency, and ledger precision and recall."
   ],
   "exit_criteria": "In CI, the demo estate is rebuilt from one moto account into another, rescanned and diffed, and every normalised difference is explained by a ledger entry or the run fails."
  },
  {
   "name": "Phase 7: Real-AWS validation (opt-in, before 1.0)",
   "goal": "Measure how far moto diverges from real AWS, and replace estimates with real numbers.",
   "deliverables": [
    "A dedicated sandbox account with a budget alarm and a Region-lock SCP. Reproduction tests use a second, separate sandbox account.",
    "Deploy pathfinding-labs, 3–5 CloudGoat scenarios and IAM Vulnerable, plus two architecture archetypes: dev, stage and prod accounts with a GitHub OIDC deploy role, and a segmented Transit Gateway hub with inspection.",
    "Scan read-only and compare with the known answers and with moto runs of the same estates, including environment-class precision and recall and facet accuracy.",
    "Measure real payload size per resource, Cloud Control and LookupEvents throttling, whether Cloud Control lists default resources, and whether Cost Explorer accepts GroupBy REGION.",
    "Confirm the console name patterns that are still unverified, record sanitised responses as new test fixtures, then destroy everything."
   ],
   "exit_criteria": "Precision and recall are known per path family, real payload sizes replace the 2–4 KB estimate, and the scanner role produced zero `readOnly=false` CloudTrail events."
  },
  {
   "name": "Beyond v1: connectors and recon (not scheduled)",
   "goal": "Look past the AWS boundary, opt-in only, while `cloudmap scan` and `cloudmap map` keep calling nothing except read-only AWS APIs.",
   "deliverables": [
    "Recon tier 0a if it did not ship in v1, then tier 0b: `cloudmap intel update` refreshes public datasets, and `cloudmap intel fetch` and `cloudmap intel import` serve air-gapped machines.",
    "Recon tiers 1 and 2 behind explicit flags and per-provider opt-in, through one egress chokepoint with a dry-run plan, a confirmation step and an append-only egress journal. Active probing (tier 3) is never built.",
    "A connector SDK (protocol, connector runtime, loopback fixture server, consent records), then GitHub; Okta and Entra ID; HCP Terraform, GitLab, CircleCI and Bitbucket; Snowflake and Databricks; Google Workspace and JumpCloud; light vendor and import-only file connectors.",
    "Each connector writes a sibling sealed inventory under the same contract and turns party controls from unknown to pass or fail, with checks CM-CONN-013 to CM-CONN-024. The SDK, GitHub and Okta together take about 2–3 weeks (research estimate).",
    "Party view with both sides: their gate, the pipe and the reach in AWS.",
    "A local read-only MCP server over the inventory file, and a codify-first ranking built from the CloudTrail attribution."
   ],
   "exit_criteria": "Each extension runs only when switched on, every connector call has a coverage row, CI connections never leave loopback, and the default scan still makes no outbound calls beyond AWS."
  }
 ],
 "risks": [
  {
   "risk": "Blind spots look like safety or deletion",
   "impact": "A denied region or an unmodelled type reads as 'no findings', or as resources removed since the last scan.",
   "mitigation": "Every call outcome is a coverage row, unmodelled types and Cloud Control permission gaps show up as discovered-only or gap rows, and the coverage views sit next to every number. The diff reports deletions only inside scopes collected fully in both scans."
  },
  {
   "risk": "Secrets or personal data reach the outputs",
   "impact": "Credentials, VPN keys or account emails end up in the inventory, the map or the Terraform.",
   "mitigation": "Redaction before the first write with a keyed HMAC, a hard denylist for network secrets, `secure_delete`, personal fields replaced by keyed fingerprints or dropped, and canary tests over every output."
  },
  {
   "risk": "The inventory file or the map leaks",
   "impact": "An attack-surface blueprint of the whole organization in the wrong hands.",
   "mitigation": "Age encryption of the inventory and exports from the MVP, mode 0600 in a 0700 folder on the Linux filesystem, full-disk encryption for the outputs that stay in clear, working files refused on `/mnt/c` under WSL, CONFIDENTIAL banners, retention and purge, and a redacted share bundle."
  },
  {
   "risk": "The hub role is abused",
   "impact": "Whoever holds it can read the configuration of the whole organization.",
   "mitigation": "No data-plane reads, no onward chaining, short sessions, SourceIdentity on every hop, alerts on use outside scan windows, and the hub drawn in its own blast-radius view."
  },
  {
   "risk": "'Read-only' calls with side effects or cost",
   "impact": "A first Resource Explorer `Search` or `ListResources` can create an index and view, report generators start jobs, and Cost Explorer charges per request.",
   "mitigation": "The guard and the IAM policy block them by default, opt-in flags record any exception on the scan, and each scan reports its spend."
  },
  {
   "risk": "Throttling in large organizations",
   "impact": "Slow scans, noisy production APIs and slower automation, because Organizations limits are shared across the organization.",
   "mitigation": "Per-service caps, token buckets at half the published rates, policies collected once per policy, standard retries and resumable checkpoints."
  },
  {
   "risk": "Parts of the organization stay dark",
   "impact": "The management account, accounts under Root, invited accounts, and SCP-denied or opt-in regions go unscanned.",
   "mitigation": "A StackSet on Root plus a separate management stack, a probe of every account, one confirming probe per denied region, and hatched tiles with their reasons plus CM-ORG-009."
  },
  {
   "risk": "Role-chained sessions expire mid-scan",
   "impact": "Chained sessions are capped at one hour, and an expired token can look like a denial.",
   "mitigation": "One refreshable session per account, renewed at about 45 minutes. ExpiredToken is retried and never classified as denied, and tests use a fake clock."
  },
  {
   "risk": "Network facts sit in accounts the scan can't fully see",
   "impact": "Spoke paths look safe when the Transit Gateway owner is unreadable, and shared-VPC participants miss NAT gateways and flow logs.",
   "mitigation": "Three-valued reachability, the network account first in the plan, rules per owner type for which account's view each record comes from, field-level merge with provenance, and UNKNOWN on the scorecard."
  },
  {
   "risk": "The scan looks like reconnaissance to GuardDuty or the SOC",
   "impact": "Alerts or a blocked hub role partway through a scan, plus AccessDenied storms in CloudTrail.",
   "mitigation": "Announced scan windows, a fixed role name, an identifiable user agent and SourceIdentity, suppression guidance keyed on the hub role ARN, and predicted denials skipped after one probe."
  },
  {
   "risk": "moto differs from real AWS",
   "impact": "Tests pass on behaviour AWS does not have, such as an empty account list for members or Transit Gateway routes that never propagate.",
   "mitigation": "The console_defaults patcher, model-validated shims, overlays tagged `source=overlay`, an egress guard, a weekly drift canary and the real-AWS validation phase."
  },
  {
   "risk": "False positives or negatives in findings",
   "impact": "The security team stops trusting the map.",
   "mitigation": "Proven chains only, certainty labels, negative fixtures for every known false positive, 'inconclusive' at engine limits, suppressions with expiry, and Security Hub IDs for reconciliation."
  },
  {
   "risk": "AWS, SDK and provider changes drift under the tool",
   "impact": "New fields silently disappear, the ledger goes stale and diffs across versions get noisy.",
   "mitigation": "Raw wire responses, a drift detector for XML services, a field-classification test, versions recorded per scan, a ledger recompute on upgrades, and a versioned schema with migrations."
  },
  {
   "risk": "The generated Terraform misleads or conflicts",
   "impact": "Architects over-trust the rebuild, or the code forks resources that Control Tower, LZA or AFT own.",
   "mitigation": "Ledger reasons, fidelity per type and no claim of losslessness. Managed-by detection excludes landing-zone resources with ledger entries, and organization account blocks are commented out with a warning."
  },
  {
   "risk": "An accidental write to AWS",
   "impact": "Changes to a production account.",
   "mitigation": "The read-only guard, the generated policy and its manifest test, adoption Terraform that assumes the read-only role behind an apply guard, and rebuilds only through the separate `cloudmap repro` package."
  },
  {
   "risk": "A rebuild creates real exposure or cost",
   "impact": "Copied trusts give third parties access to the sandbox, or rebuilt resources run up a bill.",
   "mitigation": "Neutralised outside trusts and public rules, an RCP with `aws:PrincipalOrgID`, provider account allowlists, Region-fence SCPs, a preflight cost estimate, Budgets actions and run-ID teardown."
  },
  {
   "risk": "Organization-scale volume",
   "impact": "About a million coverage units and several GB of inventory at 200 accounts, and millions of identity edges in the largest organizations.",
   "mitigation": "A single writer with compressed, deduplicated raw bodies, count-only modes for high-cardinality types, traversable edges only with account condensation, and aggregation tiers in the map."
  },
  {
   "risk": "The market moves into cloudmap's lane, or readers mistake it for monitoring",
   "impact": "Security Hub exposure findings and Pulumi Neo Security erode the differentiators, and teams rely on a snapshot between scans.",
   "mitigation": "Lead with offline whole-organization reachability, the owned inventory and the gap ledger, stamp every output as point-in-time, recommend a continuous baseline, and re-check the market quarterly."
  },
  {
   "risk": "Scope creep for a solo developer",
   "impact": "Nothing reaches a working demo.",
   "mitigation": "Phase gates with exit criteria, a fixed MVP type list, checks as data, and a demo before breadth."
  },
  {
   "risk": "Supply chain and licensing",
   "impact": "Tampered dependencies, or licence conflicts from Terraform (BSL), Steampipe (AGPL) or CloudQuery's terms.",
   "mitigation": "Pins at least 14 days old, vendored files with recorded hashes, no GPL or AGPL code, and optional tools that you install and run as separate processes."
  }
 ],
 "testing": [
  "Unit tests run on moto 5.2.x with a fixed seed. The console_defaults patcher makes each account look hand-built: default VPC with internet gateway and route, the default group's self-rule, service-linked roles, 2023 S3 defaults and console artefacts.",
  "Operations moto lacks (Resource Explorer, Cloud Control, Access Analyzer, DescribeEffectivePolicy, VPC Block Public Access) come from test-only canned responses validated against botocore's output shapes. AWS Emulator is an optional second backend for a few services, and LocalStack is not used.",
  "Fault fixtures inject AccessDenied variants with policy type and ARN, throttling, opt-in regions, every NotImplemented shape and a server-mode 500; each must produce a coverage row, and none may crash the scan. Pagination is tested with botocore Stubber, because moto never truncates IAM pages.",
  "Redaction and injection canaries: planted secrets must appear nowhere in the SQLite (including WAL and free pages), JSON lines, HTML or Terraform, and XSS payloads in tags and names must stay inert.",
  "Golden snapshots of the JSON lines export, the graph and the HTML data island are byte-identical across runs and with shuffled input rows. Playwright opens the map from a file URL and asserts zero network requests and node counts that match the inventory.",
  "Every check has passing, failing and negative fixtures, including known false positives such as an OAC bucket policy, a `PrincipalOrgID` condition and an untouched default security group in an unused default VPC.",
  "Attack-path accuracy is scored on recorded replays of IAM Vulnerable (about 4 s) and pathfinding-labs, reporting precision and recall per path family and failing on any regression.",
  "Permission manifest: every operation seen in a full fixture scan is in the generated policy, and none maps to IsWrite, IsPermissionManagement or IsDataPlane in the AWS service reference. A missing flag fails closed, and a test fails if any data-plane or secret action enters the policy.",
  "Terraform is the oracle for generated code: offline plan and show, `terraform fmt` idempotence and attribute checks against the pinned provider schema. A moto round trip rebuilds account A into account B and must satisfy the ledger-completeness invariant.",
  "Organization tests use the 3-account world, the synthetic landing zone and fixture F9 on moto with overlays, a fake clock for the one-hour session cap, and synthesized 200- and 500-account inventories for map and performance tests.",
  "CI runs hermetically (network namespace, pytest-socket, a before-send host guard) on Python 3.12–3.15 and SQLite 3.37.2, with a weekly moto-drift canary. A botocore-model test fails on any output field not classified as mapped, ledgered or computed.",
  "Before 1.0, the opt-in validation run scans deliberately vulnerable estates in a dedicated sandbox account and compares the results with the moto runs."
 ],
 "repo_layout": "cloudmap/\n├── pyproject.toml               # python>=3.12; runtime: boto3, pyrage\n├── Makefile                     # make demo | test | e2e | policy | vendor\n├── deploy/                      # templates you deploy; cloudmap never deploys them\n│   ├── cloudmap-hub.yaml                 # hub role, security-tooling account\n│   ├── cloudmap-readonly-stackset.yaml   # member role, StackSet targeting Root\n│   ├── cloudmap-mgmt-readonly.yaml       # own stack: StackSets skip management\n│   ├── terraform/member-role/            # the member role as a Terraform module\n│   └── iam/cloudmap-readonly.json        # generated: SecurityAudit-based + denies\n├── src/cloudmap/\n│   ├── cli.py                   # scan | map | terraform | diff | demo\n│   ├── scan/\n│   │   ├── session.py           # read-only guard, access plan, refreshable sessions\n│   │   ├── org.py               # step zero: organization, accounts, policies, regions\n│   │   ├── capture.py           # botocore hooks → api_call and coverage rows\n│   │   ├── redact.py            # markers with keyed HMAC, before the first write\n│   │   ├── collectors/          # one module + manifest per service\n│   │   ├── breadth/             # tagging, resource_explorer, config, cloudcontrol, cloudtrail, cost\n│   │   ├── reconcile.py         # counts per source → verdicts and gap rows\n│   │   ├── link.py              # cross-account stitching, placeholders, evidence\n│   │   └── fingerprints.py      # console fingerprints, managed-by, attribution\n│   ├── inventory/\n│   │   ├── schema.sql           # inventory v1: multi-account, reserved connector tables\n│   │   ├── derived.sql          # findings, gap ledger, rebuild ID map\n│   │   ├── seal.py              # canonical export, content hash, age encryption\n│   │   ├── open.py              # hardened open, TEMP views\n│   │   └── diff.py              # coverage-aware scan diff\n│   ├── map/\n│   │   ├── facts.py  graph.py\n│   │   ├── policy.py            # three-valued IAM, SCP and RCP engine\n│   │   ├── reach.py             # cross-account reachability, inspection, DNS\n│   │   ├── paths.py             # attack paths, blast radius, choke points\n│   │   ├── parties.py           # pipes, catalog and registry names, CM-EXT-001\n│   │   ├── facets/              # architecture facets, environments, bridges, intent\n│   │   ├── rules/               # checks as data + small functions\n│   │   └── render/              # template.html, app.js, vendored Cytoscape.js\n│   ├── terraform/\n│   │   ├── generate.py  hcl.py\n│   │   ├── owners.py            # hashicorp/aws → awscc → CloudFormation → SDK step\n│   │   └── ledger/              # static.py, readback.py\n│   ├── data/                    # type catalogs, provider schema subsets, party catalog,\n│   │                            # pathfinding.cloud, FSBP and CIS v5.0.0 maps (+NOTICE)\n│   └── demo/                    # moto worlds: 3-account hub/spoke/external, landing zone\n├── repro/                       # separate package: `cloudmap repro`, own role and process\n│   ├── pyproject.toml\n│   └── src/cloudmap_repro/      # rewrite.py preflight.py steps.py verify.py destroy.py\n├── tools/                       # gen_policy.py, build_type_catalog.py, vendor.py\n└── tests/\n    ├── conftest.py              # hermetic fences, moto fixtures, egress guard\n    ├── console_defaults.py      # makes moto look hand-built\n    ├── shims/                   # test-only canned responses, model-validated\n    ├── recordings/              # IAM Vulnerable and pathfinding-labs replays (+LICENSE)\n    ├── fixtures/                # F0–F12\n    └── scan/ inventory/ map/ terraform/ repro/ golden/",
 "open_questions": [
  {
   "question": "Ship recon tier 0a (no network at all) in version 1?",
   "options": [
    "Yes: evidence tables, indicator extraction, an interval engine over your own address space, bundled cloud and CDN range lists, a downloaded `ip-ranges.json` read from a path in `cloudmap.toml`, and the dangling-DNS checks CM-RECON-201 to CM-RECON-203",
    "No: version 1 uses AWS data, the base party catalog and your `cloudmap.toml` only"
   ],
   "rec_index": 0,
   "recommendation": "Tier 0a sends nothing off the machine. It makes a rule that allows a whole cloud provider's range stand out and finds DNS records that point at names or addresses anyone could claim. Community account lists ship in the base party catalog either way, labelled 'community-claimed'.",
   "decision": "Yes. Recon tier 0a ships in version 1: evidence tables, indicator extraction, own-address-space matching, bundled and imported range lists, offline only, with zero network requests.",
   "decided_index": 0
  },
  {
   "question": "Where should organization scans run from?",
   "options": [
    "A hub role in the security-tooling (audit) account, plus a small management-account role",
    "Directly from the management account",
    "Per-account profiles only, with no hub",
    "A hub outside your organization (consultant mode, with `sts:ExternalId`)"
   ],
   "rec_index": 0,
   "recommendation": "The audit account is usually already a delegated administrator, so it can read the organization tree and the SCPs; the management-account role is needed only for Control Tower and a few management-only listings, and without it those checks show UNKNOWN. Consultant mode can wait, because in-organization trust can use `aws:PrincipalOrgID` and AWS advises against ExternalId for internal roles.",
   "decision": "A hub role in the security-tooling (audit) account, plus a small management-account role.",
   "decided_index": 0
  },
  {
   "question": "If `cloudmap-readonly` is missing in an account, may cloudmap fall back to OrganizationAccountAccessRole or AWSControlTowerExecution?",
   "options": [
    "Never: report the account as unscanned",
    "Only behind an explicit flag, with a read-only session policy (SecurityAudit and ViewOnlyAccess) and a banner on every output",
    "Allow it silently"
   ],
   "rec_index": 1,
   "recommendation": "Hand-built estates often lack the scan role on day one. The session policy narrows the admin session to read-only on the AWS side as well as in cloudmap's guard, and the access-path record shows that the fallback was used.",
   "decision": "cloudmap-readonly first. Where it is missing, cloudmap may use any role it can reach, including OrganizationAccountAccessRole, AWSControlTowerExecution and the operator's Identity Center permission sets, so that it reads as much as possible. Safeguards: every fallback session is downscoped with a read-only session policy (SecurityAudit plus ViewOnlyAccess passed as PolicyArns on AssumeRole; for SSO roles, the least-privileged set that covers the collector). The read-only guard still blocks every write, and each account records which role and session policy were used. A banner on every output names the accounts read through fallback roles. Data from several roles in one account is merged by evidence, not duplicated."
  },
  {
   "question": "May cloudmap call read-level APIs that create something on the AWS side, such as `iam:GenerateCredentialReport`, `iam:GenerateServiceLastAccessedDetails`, `servicequotas:StartQuotaUtilizationReport` or Control Tower's `ListLandingZones`?",
   "options": [
    "Off by default: one `--allow-reports` flag for report generators, recorded on the scan; Control Tower landing-zone calls run only with an ARN in `cloudmap.toml`",
    "Always on",
    "Never; the checks that need them show UNKNOWN"
   ],
   "rec_index": 0,
   "recommendation": "This keeps the strict read-only promise by default. Without the reports, credential and last-used checks show UNKNOWN when no recent report exists, and Control Tower is still recognised from fingerprints, with drift checks running when you put the landing-zone ARN in `cloudmap.toml`.",
   "decision": "Off by default; edge cases only (updated 20 Nov 2026). One --allow-reports flag allows a closed list of report or job starters (iam:GenerateCredentialReport, iam:GenerateServiceLastAccessedDetails) that never change resources, policies, roles or tags. It is recorded on the scan and named in the banner. Without the flag, the evidence is read directly, and only service last-accessed details stay UNKNOWN. Control Tower landing-zone calls run when an ARN is in cloudmap.toml.",
   "decided_index": 0
  },
  {
   "question": "What scale must version 1 handle in one scan?",
   "options": [
    "About 200 accounts across the enabled regions, resumable, finishing within a working day",
    "1,000 or more accounts",
    "Up to 50 accounts"
   ],
   "rec_index": 0,
   "recommendation": "This matches the target estate. Scale tests use synthesized 500-account inventories, so the design leaves room to grow.",
   "decision": "About 200 accounts across the enabled regions, resumable, finishing within a working day.",
   "decided_index": 0
  },
  {
   "question": "How should people be stored: account emails, Identity Center users and, later, identity-provider users?",
   "options": [
    "Pseudonymous by default: store a keyed fingerprint of the email's local part and keep the domain, keep counts and only the attributes checks need, and show names only behind an opt-in flag with a banner",
    "Named by default",
    "Counts only, with no per-person rows"
   ],
   "rec_index": 0,
   "recommendation": "Domains still reveal outside or personal addresses, and nothing personal reaches the map. A keyed fingerprint resists dictionary guessing because its key stays outside the inventory, and environment tokens such as `prod` are extracted before fingerprinting. Counts only would block checks such as workforce access sprawl (CM-XACCT-006), and pseudonymised data still falls under your retention settings.",
   "decision": "Pseudonymous by default: a keyed fingerprint of the email's local part with the domain kept, counts and only the attributes the checks need. Names appear only behind an opt-in flag, with a banner.",
   "decided_index": 0
  },
  {
   "question": "Which findings from other tools should cloudmap read?",
   "options": [
    "Existing Security Hub, Inspector and Access Analyzer findings in the MVP, optional and read-only, as cross-checks; Prowler OCSF later through `cloudmap map --import`",
    "None in version 1",
    "All of the above plus the Steampipe SQLite cross-check in the MVP"
   ],
   "rec_index": 0,
   "recommendation": "They are free, read-only cross-checks, and disagreements show what cloudmap adds: Inspector, for example, does not evaluate Transit Gateways. Add the Steampipe cross-check only if long-tail gaps remain after the Cloud Control sweep.",
   "decision": "Existing Security Hub, Inspector and Access Analyzer findings in the MVP, optional and read-only, as cross-checks. Prowler OCSF comes later through cloudmap map --import.",
   "decided_index": 0
  },
  {
   "question": "Which network constructs should the hub-and-spoke release (Phase 4) evaluate for reachability?",
   "options": [
    "Transit Gateway, VPC sharing, peering, DNS and PrivateLink reachability, plus the Cloud WAN policy and segment checks (CM-ARCH-003 and the Cloud WAN part of CM-TGW-004); reachability through Cloud WAN, Direct Connect, VPN and Lattice shows as path gaps (CM-ARCH-014)",
    "Also evaluate reachability through Cloud WAN segment routing in Phase 4",
    "Everything at once, including Direct Connect, VPN and Lattice routing"
   ],
   "rec_index": 0,
   "recommendation": "Most hand-built hubs are a Transit Gateway with RAM shares, and CM-ARCH-014 marks every path through a construct the engine can't evaluate. Tell us if you run Cloud WAN and its reachability moves forward.",
   "decision": "Everything in Phase 4: Transit Gateway, VPC sharing, peering, DNS and PrivateLink, Cloud WAN segment routing, Direct Connect, Site-to-Site VPN and VPC Lattice reachability. This makes Phase 4 larger. The build plan's Phase 4 estimate (86 person-days) did not include Cloud WAN segment routing, Direct Connect or Lattice.",
   "decided_index": 2
  },
  {
   "question": "Will you provide real AWS sandbox accounts before 1.0?",
   "options": [
    "Two dedicated accounts: one for read-only validation and one for reproduction tests, each with a budget alarm and a Region-lock SCP",
    "One sandbox account for both",
    "None: moto only, with no real-AWS numbers before 1.0"
   ],
   "rec_index": 0,
   "recommendation": "Only real accounts show how far moto diverges and give true payload sizes and fidelity numbers. A separate reproduction account keeps rebuilds away from the validation estate, and nothing is ever rebuilt into a scanned account.",
   "decision": "None for now; this may change. Until then, validation uses moto and recorded fixtures only. Phase 7 (real-AWS validation) and the reproduction fidelity score cannot be measured before 1.0, so any accuracy numbers are labelled as unvalidated against real AWS.",
   "decided_index": 2
  },
  {
   "question": "Which connector should come first after version 1?",
   "options": [
    "GitHub first, then Okta and Entra ID",
    "Identity providers first (Okta, Entra ID, Google Workspace), then GitHub",
    "No fixed order: whichever party ranks highest in your first real scans"
   ],
   "rec_index": 0,
   "recommendation": "GitHub is the most common keyless pipe into AWS, its API is free, and a read-only GitHub App gives one-hour tokens narrowed to the matched repositories. Okta needs a Super Admin and Entra ID needs tenant admin consent, which slows a first trial, so they come straight after.",
   "decision": "No fixed order: whichever party ranks highest in your first real scans, or what real customers ask for.",
   "decided_index": 2
  }
 ],
 "verified_facts": [
  {
   "fact": "IAM `GetAccountAuthorizationDetails` returns the account's users, groups, roles and policies, with inline policies, attachments, trust policies and `RoleLastUsed`, in one paginated call. Policy documents come back URL-encoded.",
   "source": "https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetAccountAuthorizationDetails.html"
  },
  {
   "fact": "A default VPC comes with an attached internet gateway, a `0.0.0.0/0` route to it in the main route table, a default security group, a default network ACL and a DHCP options set, all created by AWS.",
   "source": "https://docs.aws.amazon.com/vpc/latest/userguide/default-vpc-components.html"
  },
  {
   "fact": "The Lambda console names a new execution role `<function>-role-<random>`. Deleting the function leaves that role and its `/aws/lambda/<function>` log group behind.",
   "source": "https://docs.aws.amazon.com/lambda/latest/dg/getting-started.html"
  },
  {
   "fact": "CloudTrail `LookupEvents` covers the last 90 days of management events and allows 2 requests per second per account and Region.",
   "source": "https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html"
  },
  {
   "fact": "The Resource Groups Tagging API's `GetResources` never returns resources that were never tagged. Resources that once had tags come back with an empty tag list.",
   "source": "https://docs.aws.amazon.com/resourcegroupstagging/latest/APIReference/API_GetResources.html"
  },
  {
   "fact": "Resource Explorer has been on by default since 2025-10-06. Without its service-linked role a read-only caller gets partial results, and with the role the first `Search` or `ListResources` in a Region creates a user-owned index and view there.",
   "source": "https://docs.aws.amazon.com/resource-explorer/latest/userguide/manage-immediate-resource-discovery-experience.html"
  },
  {
   "fact": "In the us-east-1 CloudFormation registry, about 1,720 of 1,898 AWS types have a list handler, and about 400 of those need a parent resource to list. `AWS::IAM::AccessKey` has no handlers, `AWS::EC2::NetworkAclEntry` has no read or list handler, and the `AWS::SecretsManager::Secret` read handler needs `secretsmanager:GetSecretValue`.",
   "source": "https://schema.cloudformation.us-east-1.amazonaws.com/CloudformationSchema.zip"
  },
  {
   "fact": "Every plugin download from CloudQuery Hub needs `cloudquery login` or a `CLOUDQUERY_API_KEY`, including the free SQLite destination.",
   "source": "https://www.cloudquery.io/docs/cli-reference/cloudquery_login"
  },
  {
   "fact": "Steampipe's AWS tables keep a curated set of columns from each API response. In plugin v1.36.0, `aws_vpc` has no `BlockPublicAccessStates` or `EncryptionControl` column.",
   "source": "https://raw.githubusercontent.com/turbot/steampipe-plugin-aws/v1.36.0/aws/table_aws_vpc.go"
  },
  {
   "fact": "botocore 1.44.6 drops response fields that its service model does not define, and fields whose value arrives as null.",
   "source": "https://raw.githubusercontent.com/boto/botocore/1.44.6/botocore/parsers.py"
  },
  {
   "fact": "An AWS Config `ConfigurationItem` keeps `configuration` apart from `supplementaryConfiguration`. Its status `ResourceNotRecorded` means the recorder is not set to record that type, which differs from an access failure.",
   "source": "https://docs.aws.amazon.com/config/latest/APIReference/API_ConfigurationItem.html"
  },
  {
   "fact": "Cloud Control primary identifiers join their parts with `|` in schema order, and they are unique only within one account and Region.",
   "source": "https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-identifier.html"
  },
  {
   "fact": "A recreated IAM user or role keeps its ARN but gets a new unique ID. Trust policies store principals as unique IDs, so a deleted principal later appears as a bare ID.",
   "source": "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html"
  },
  {
   "fact": "SQLite's `->` and `->>` JSON operators need version 3.38.0, and JSONB needs 3.45.0.",
   "source": "https://sqlite.org/json1.html"
  },
  {
   "fact": "Ubuntu 22.04 ships SQLite 3.37.2 as its system library, Ubuntu 24.04 ships 3.45.1 and Ubuntu 20.04 ships 3.31.1.",
   "source": "https://api.launchpad.net/1.0/ubuntu/+archive/primary?ws.op=getPublishedSources&source_name=sqlite3"
  },
  {
   "fact": "The hashicorp/aws 6.73.0 resource schemas have no attribute for VPC `IsDefault`, IAM `RoleLastUsed`, access-key last use or instance `LaunchTime`, so Terraform cannot carry these observed facts.",
   "source": "https://releases.hashicorp.com/terraform-provider-aws/6.73.0/"
  },
  {
   "fact": "`terraform plan -generate-config-out` is still labelled experimental in the Terraform 1.17 documentation.",
   "source": "https://developer.hashicorp.com/terraform/language/import/generating-configuration"
  },
  {
   "fact": "Terraformer (GoogleCloudPlatform/terraformer) was archived on 2026-03-16 and is marked deprecated.",
   "source": "https://github.com/GoogleCloudPlatform/terraformer"
  },
  {
   "fact": "The awscc provider maps one-to-one onto CloudFormation types. Of the 1,797 create-capable `AWS::` types, 1,711 have an awscc resource, and the 86 missing include CloudFront Distribution, WAFv2 WebACL, EC2 NetworkAclEntry and SQS QueuePolicy.",
   "source": "https://raw.githubusercontent.com/hashicorp/terraform-provider-awscc/main/internal/provider/all_schemas.hcl"
  },
  {
   "fact": "Write-only arguments need Terraform 1.11 or later and are never stored in plan or state. Changing the matching `*_wo_version` argument pushes a new value.",
   "source": "https://developer.hashicorp.com/terraform/language/manage-sensitive-data/write-only"
  },
  {
   "fact": "In the Service Authorization Reference, the CloudFormation IaC generator's `cloudformation:StartResourceScan` and `cloudformation:CreateGeneratedTemplate` are Write-level actions.",
   "source": "https://docs.aws.amazon.com/service-authorization/latest/reference/list_awscloudformation.html"
  },
  {
   "fact": "The SecurityAudit managed policy (v95) grants no S3 object reads (`s3:GetObject`), no Cloud Control reads (`cloudformation:ListResources`, `cloudformation:GetResource`) and no `controltower`, `ce` or `resource-explorer-2` actions. It does grant `config:Deliver*` and the per-call-billed Access Analyzer `Check*` APIs.",
   "source": "https://docs.aws.amazon.com/aws-managed-policy/latest/reference/SecurityAudit.html"
  },
  {
   "fact": "The ReadOnlyAccess managed policy (v192) includes data reads such as `s3:Get*`, which covers `GetObject`, plus DynamoDB `Query` and `Scan` and `sqs:Receive*`.",
   "source": "https://docs.aws.amazon.com/aws-managed-policy/latest/reference/ReadOnlyAccess.html"
  },
  {
   "fact": "Under WSL, files on a drvfs mount without the `metadata` option cannot get Linux permissions; `chmod` only toggles the Windows read-only attribute.",
   "source": "https://learn.microsoft.com/en-us/windows/wsl/file-permissions"
  },
  {
   "fact": "In the age file format, a passphrase (scrypt) stanza must be the only recipient stanza in a file, and post-quantum hybrid recipients should not be mixed with classic recipients.",
   "source": "https://github.com/C2SP/C2SP/blob/main/age.md"
  },
  {
   "fact": "S3 treats a bucket policy as public unless every Allow to `*` is limited by fixed values of specific condition keys. An `aws:SourceIp` range wider than /8 for IPv4 or /32 for IPv6 still counts as public.",
   "source": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html"
  },
  {
   "fact": "Since October 2025, new Lambda function URLs need both `lambda:InvokeFunctionUrl` and `lambda:InvokeFunction` permissions. A URL with auth type `NONE` and no public grant returns 403.",
   "source": "https://docs.aws.amazon.com/lambda/latest/dg/urls-auth.html"
  },
  {
   "fact": "IAM rejects a new or updated trust policy for a shared OIDC issuer with `MalformedPolicyDocument` when it lacks the issuer's tenancy claim, such as `sub` or `job_workflow_ref` for GitHub Actions. IAM does not re-check existing trust policies.",
   "source": "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_oidc_secure-by-default.html"
  },
  {
   "fact": "A member account that is a delegated administrator for any service gets read-only Organizations access, including `DescribePolicy`, `ListTargetsForPolicy` and `DescribeResourcePolicy`.",
   "source": "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_integrate_delegated_admin.html"
  },
  {
   "fact": "Service-managed StackSets never deploy stacks to the organization's management account.",
   "source": "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-orgs-associate-stackset-with-org.html"
  },
  {
   "fact": "Only accounts created through Organizations get `OrganizationAccountAccessRole`; invited accounts do not. The role has full administrator permissions and trusts the management account.",
   "source": "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_accounts_access-cross-account-role.html"
  },
  {
   "fact": "Role chaining limits a role session to one hour, and a chained `AssumeRole` call that asks for a `DurationSeconds` above one hour fails.",
   "source": "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles.html"
  },
  {
   "fact": "SCPs do not restrict principals in the management account or service-linked roles. They do apply to delegated administrator member accounts and to the root user of member accounts.",
   "source": "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html"
  },
  {
   "fact": "Organizations created in the console after 2026-07-10 get a root SCP that denies `LeaveOrganization` and `CloseAccount`; older organizations and those created through the API do not.",
   "source": "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_security_default_controls.html"
  },
  {
   "fact": "Transit Gateway default route table association and propagation are on by default, and auto-accept of shared attachments is off. Each attachment is associated with at most one route table.",
   "source": "https://docs.aws.amazon.com/vpc/latest/tgw/how-transit-gateways-work.html"
  },
  {
   "fact": "The AWS Security Reference Architecture requires all inter-VPC traffic to pass through the inspection VPC and says that VPC must not host other workloads.",
   "source": "https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/network.html"
  },
  {
   "fact": "Security Hub exposure findings judge reachability from security group and network ACL configuration, and they keep the resource's configuration at finding time next to its current configuration.",
   "source": "https://docs.aws.amazon.com/securityhub/latest/userguide/exposure-findings.html"
  },
  {
   "fact": "Cortex Cloud's Network Analyzer supports only an isolated architecture with a Gateway Load Balancer inside a single VPC, and it does not support centralised security-VPC topologies.",
   "source": "https://cortex-docs.paloaltonetworks.com/cortex-cloud-posture-management/network-exposure-detection/internet-exposure-detection"
  },
  {
   "fact": "Microsoft Defender for Cloud's internet exposure analysis covers AWS EC2, RDS, S3 and EKS, and the Elastic Load Balancer is the only AWS network component it evaluates.",
   "source": "https://learn.microsoft.com/en-us/azure/defender-for-cloud/internet-exposure-analysis"
  },
  {
   "fact": "Pulumi Neo Security, announced on 2026-08-28, is an invite-only research preview. It claims attack paths, cross-account lateral movement and SCP-aware permission resolution, however the infrastructure was provisioned.",
   "source": "https://www.pulumi.com/blog/pulumi-neo-security/"
  },
  {
   "fact": "AWS discontinued Workload Discovery on AWS. Its repository was archived on 2026-08-14, and v2.3.26 was the last release.",
   "source": "https://github.com/aws-solutions/workload-discovery-on-aws/releases"
  },
  {
   "fact": "The fwd:cloudsec `known_aws_accounts` list (Apache-2.0) has 249 entries covering 538 account IDs. It warns that listed accounts may be compromised or change hands through mergers and acquisitions.",
   "source": "https://github.com/fwdcloudsec/known_aws_accounts"
  },
  {
   "fact": "AWS's `ip-ranges.json` carries a `syncToken` and a `createDate`, and each prefix names its Region, network border group and service. The `AMAZON` service code contains every range.",
   "source": "https://docs.aws.amazon.com/vpc/latest/userguide/aws-ip-syntax.html"
  },
  {
   "fact": "The IAM Identity Center admin API has no operation that returns the external identity provider's SAML metadata. Trusted token issuers are the only external identity provider objects it exposes.",
   "source": "https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_Operations.html"
  },
  {
   "fact": "AWS's penetration-testing policy prohibits Route 53 zone walking, DNS hijacking and pharming, denial of service and request flooding (including API request flooding), S3 bucket takeover and subdomain takeover.",
   "source": "https://aws.amazon.com/security/penetration-testing/"
  }
 ],
 "principles": [
  {
   "title": "Take everything readable, never stop",
   "detail": "Customers grant partial access, on purpose or by mistake. Every call is wrapped: a denial or error becomes a recorded gap with its reason, the scan carries on through every other account, region and service, and it always finishes. Unknown is never shown as clean."
  },
  {
   "title": "The inventory file is the truth",
   "detail": "Every response the scanner used is kept, redacted, with its call metadata in one sealed file per scan. The map, the checks, the diff and the Terraform are generated from it and never write back to it."
  },
  {
   "title": "Organization first",
   "detail": "Every scan starts with organization discovery, and a single account is an organization of one. Every row carries its partition, organization, account and region."
  },
  {
   "title": "Unscanned is never clean",
   "detail": "Every account, region, service and operation gets exactly one coverage status. Denied, skipped and unmodelled items show as gaps, and a check without its data reports 'not evaluated'."
  },
  {
   "title": "Read-only by construction",
   "detail": "A runtime allowlist, a generated IAM policy with explicit denies and a block on reads with side effects keep the scanner from changing anything. The only write path is `cloudmap repro`, a separate package that targets a sandbox account."
  },
  {
   "title": "ClickOps first",
   "detail": "Console defaults are collected in every enabled region and rolled up when untouched. Console fingerprints and resources that another engine manages carry labels with their evidence."
  },
  {
   "title": "Evidence for every claim",
   "detail": "Every edge and finding points at the API call and JSON pointer that proves it, with a certainty of definite, conditional or unknown. Resources that are referenced but unseen become placeholders with a gap reason."
  },
  {
   "title": "Proof before alarm",
   "detail": "Internet exposure is definite only when the whole chain is proven: address, route, NACL, security group and VPC Block Public Access. An unreadable hop makes it conditional, a lone 0.0.0.0/0 rule is a compliance finding, and engine limits give 'inconclusive'."
  },
  {
   "title": "Nothing dropped silently",
   "detail": "Terraform is derived from the inventory, and every captured setting it can't reproduce gets a gap-ledger entry with a reason. A rebuild fails if any difference lacks a ledger entry."
  },
  {
   "title": "Secrets never at rest",
   "detail": "Secret values are replaced in memory before the first write, and secret stores are never read. The inventory can be age-encrypted to your team's recipients from the MVP on, files are kept at mode 0600, and working files never sit on `/mnt/c` under WSL."
  },
  {
   "title": "Offline and deterministic",
   "detail": "Scans and the opt-in readback contact only AWS; the map, the diff and the Terraform generator contact nothing, and the HTML can send nothing. The same input gives byte-identical plain seals, exports and HTML, and the whole MVP is tested on moto without an AWS account."
  }
 ]
}

METHOD = {
 "summary": "Three researchers covered discovery, visualisation and the security model (120 findings, checked against sources). Three architects designed competing versions, and two judges scored them, one as a former CISO and one as a staff engineer. The plan merges the engineering winner's scanner with the security winner's analysis and map, then adds a weighted tool assessment with hands-on tests, a second research round and four verified follow-up studies.",
 "angles": [
  {
   "name": "Control-first",
   "security": 6,
   "engineering": 7
  },
  {
   "name": "Insight-first",
   "security": 6.5,
   "engineering": 5
  },
  {
   "name": "Fidelity-first",
   "security": 5,
   "engineering": 5.5
  }
 ],
 "notes": "Judge scores (security / engineering, out of 10): Control-first 6 / 7, Insight-first 6.5 / 5, Fidelity-first 5 / 5.5. Both judges flagged the same gap in all three designs: no lossless store, because that requirement arrived after the designs. The inventory file is the fix. The tool assessment ran hands-on tests against moto with fake credentials, never real accounts, and scored 33 options on 11 weighted criteria: cloudmap's own collectors 7.74, the Steampipe SQLite extension 7.24, Cloud Control 6.76 and AWS Config 6.30. Its fact-checks confirmed 111 of 131 claims and corrected 10, and no correction changed a verdict. Research round 2 (inventory, rebuild, completeness, test fixtures) added 80 verified facts, and an offline moto rebuild reproduced 3 of 3 resources with field fidelity 0.929. Follow-up studies added verified facts on multi-account design (39), 48 commercial products with a 16-tool matrix (45), SaaS connectors and architecture patterns (70) and the recon extension (81). Some vendor documentation sits behind logins (Wiz, Orca, Tenable, Sysdig, Aqua), and the comparison's search budget ran out partway through. Where sources disagreed, your decisions came first, then the newer verified studies, then the first synthesis."
}

s = open(PAGE).read()
import os
EPR_FILE = os.environ.get('EPR_FILE') or os.path.join(os.path.dirname(os.path.abspath(__file__)), 'epr.json')
EPR = json.load(open(EPR_FILE)) if os.path.exists(EPR_FILE) else None
def inject(name, obj, nxt):
    global s
    payload = json.dumps(obj, ensure_ascii=False, indent=1).replace("</", "<\\/")
    a = s.index(f"const {name} = ")
    b = s.index(nxt, a)
    s = s[:a] + f"const {name} = {payload};\n" + s[b:]
if "const EPR = " not in s:
    i = s.index("\nconst esc=")
    s = s[:i] + "\nconst EPR = null;" + s[i:]
inject("PLAN", PLAN, "const METHOD = ")
inject("METHOD", METHOD, "\nconst EPR = ")
inject("EPR", EPR, "\nconst esc=")
open(PAGE, "w").write(s)
print("injected", len(s), "bytes")
