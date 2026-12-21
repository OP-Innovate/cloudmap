# What moto 5.2.5 cannot build or return (fixture estate vs `POC/inventory/build_sample.py`)

The e2e test compares a scan of `fixtures/estate.py`'s moto estate with the sample inventory. It should
exclude exactly the items below and nothing else. Every other sample resource is built, with the sample's
names, tags, CIDRs, AZs, policies and relations.

Scope of the comparison: compare **names, structure, relations and policy documents**, never values that
moto generates. Ids are moto's, except the org, root, OU, policy and account ids, which are the sample's.
Timestamps are build time. Request ids, ENI/volume/AMI ids, private IPs of NAT/ENIs, EIP public IPs,
DNS names and hosted-zone ids also come from moto. `EstateInfo.ids` maps every sample key to its moto id.

Ids in **backticks** are runtime gap ids. `build()` reports them in `EstateInfo.gaps`, and
`estate.KNOWN_RUNTIME_GAPS` must equal that set (a test checks this).

## A. Resources not built (sample-only)

| Sample resource | Why |
|---|---|
| `AWS::NetworkFirewall::FirewallPolicy` inspection-policy (`nfw-firewall-policy`) | moto has no firewall-policy API (Create/Describe/List/UpdateFirewallPolicy are unimplemented). The firewall still references the sample's policy ARN `arn:aws:network-firewall:us-east-1:222200000003:firewall-policy/inspection-policy`. A scanner sees an unresolvable reference, and `DescribeFirewallPolicy` fails with NotImplemented (HTTP 500). Exclude the policy resource and the firewall→policy `uses_policy` edge (it becomes an unresolved reference). |
| inspection-tgw-rt route `0.0.0.0/0 → vpce-… (firewall endpoint)` (`nfw-endpoint-route`) | moto's firewall has no endpoint: `FirewallStatus` holds only Status/ConfigurationSyncStateSummary, with no `SyncStates`/`EndpointId`. There is no endpoint id to route to, so `inspection-tgw-rt` exists, associated with `inspection-tgw-a`, with only its local route. Exclude that one route and its routes_to target. |
| `AWS::EC2::VPCEndpoint` id `vpce-0a1b2c3d4e5f60718` | The endpoint is built, but with a moto id. The artifacts bucket policy's `aws:SourceVpce` uses the moto id, so the perimeter_allows edge still resolves. |

## B. Fields moto does not return, or returns differently

| Resource / field | moto behaviour |
|---|---|
| VPNConnection `Options` (incl. `TunnelOptions[].PreSharedKey`, inside CIDRs), `VgwTelemetry`, `Routes`, `Category` | Not returned. The tunnel options passed at create are ignored. |
| VPNConnection `CustomerGatewayConfiguration` | Returned, but as moto's fixed XML template, which carries the hard-coded PSK `Iw2IAN9XUsQeYUrkMGP3kP59ugFDkfHg` (twice). The requested PSKs (`EstateInfo.write_only_secrets`) never come back. The planted secret for the redaction test is therefore moto's PSK: `EstateInfo.secrets["ec2.vpn.pre_shared_key:moto"]`. |
| TGW route table routes `Type` | The sample has 6 propagated routes plus 1 static route. moto never derives propagated routes, so the fixture writes all 7 (including `10.0.4.0/22 → att-inspection` and `10.50.0.0/16 → att-vpn`) as **static** routes with the same destinations and attachments. Compare destination→attachment, not `Type`. |
| TGW route `TransitGatewayAttachments` | moto stores the attachment as a dict, which its serializer drops. `_moto_fixups` rewrites it as a list, so the field is returned as in AWS (ResourceId, ResourceType, attachment id). |
| `DescribeTransitGatewayVpcAttachments` | Also lists the **VPN** attachment, with no VpcId/SubnetIds/Options. Collectors must skip entries without `VpcId`. |
| TGW attachments for other accounts' VPCs (shared, prod, dev) | Created by network: moto does not check that the VPC is in the caller's account, and has no RAM sharing of TGWs. `ResourceOwnerId`/`VpcOwnerId` are fixed up to the VPC owner. The attachments do not appear in the VPC owner's account (in AWS they do, as the TGW attachment requester). |
| VPC routes in shared/prod/dev to the network-owned TGW | moto drops a route target that is a TGW from another account. `_moto_fixups` restores `TransitGatewayId`. |
| Default VPCs | moto creates a default VPC (6 subnets, no IGW) in every account-region it touches. The fixture deletes them everywhere except management us-east-1, where it keeps the VPC with only the us-east-1a subnet (172.31.0.0/20), adds an unnamed IGW and a `0.0.0.0/0` route in the main table (as in the sample), and removes the default NACLs that moto leaves behind (`_moto_fixups`). A scanner reading a region outside `EstateInfo.regions` creates a new default VPC there (moto creates it lazily). Scan only `EstateInfo.regions`. |
| Main route tables | Every VPC's main route table is moto's (unnamed, local route only). The sample names them `main (<vpc>)` via the builder; there are no Name tags either way. Same structure. |
| EC2 instance AMIs, `PlatformDetails`, `UsageOperation`, `CpuOptions`, ENI MACs | AMIs are moto's catalogue images (the first Amazon Linux image, and a Windows one for legacy-ad), not the sample's AMI ids. Other fields are moto defaults. |
| EBS root volumes | prod volumes are encrypted (moto's default EBS key, not `alias/aws/ebs`). dev/mgmt volumes are unencrypted, as in the sample. Sizes are moto's defaults (the sample uses 20/50 GiB). |
| S3 `GetObjectLockConfiguration` | moto returns `Days` and `Years: 0` together; `_moto_fixups` unsets the unused `Years` on org-trail-logs so only `Days: 365` comes back, as in AWS (Terraform rejects both). |
| ALB attributes, listener certificate | Defaults. The listener's ACM certificate **exists** in moto (requested in prod), so the sample's "ACM collector not in catalog" unresolved-reference gap only appears if no ACM collector runs. |
| RDS | No `DbiResourceId`/endpoint matching the sample. `MasterUserPassword` is never returned (as in AWS). |
| IAM `RoleLastUsed` | Always empty: moto cannot set last-used data. The sample's `last_used` values are not reproducible. |
| IAM role `cloudmap-readonly` | Fixture-only. It exists in all 8 accounts, trusts `arn:aws:iam::111100000000:root`, and is what the scanner assumes. It is not in the sample (which uses audit `cloudmap-scanner` → `cloudmap-reader`, plus OAAR in sandbox-1). Both sample roles are built too. Exclude `cloudmap-readonly` from the comparison. |
| OrganizationAccountAccessRole | moto's CreateAccount makes one in every new account. The fixture deletes them, except in sandbox-1, where its trust is edited to add dev (as in the sample). Its path is `/` (moto passes an empty path). |
| sts:AssumeRole | moto never checks that the role exists, nor its trust policy or ExternalId. Every role ARN is assumable, so "account unreachable" can only come from `fixtures/chaos.py` rules (AssumeRole + target account). |
| Organizations | RCPs are enabled and the AWS-managed `p-FullAWSAccess`/`p-RCPFullAWSAccess` exist with the sample's targets. `DescribeOrganization.AvailablePolicyTypes` lists only SCP. `JoinedTimestamp` is build time. The management account's name/email are set by `_moto_fixups` (moto says `master` / `master@example.com`). |
| Identity Center | Built: instance, permission set `AdministratorAccess` with the AWS managed policy, group `contractors` in the identity store, and assignments to prod/dev/sandbox-1. The instance ARN, permission set ARN and group id are moto's, not the sample's. Provisioning does not create the `AWSReservedSSO_*` roles; the fixture creates them directly with IAM. `GetPermissionsBoundaryForPermissionSet` is not implemented, so every permission set row of a moto scan is `partial` (a partial_capture gap names that call). |
| Network Firewall firewall | `DeleteProtection`, `SubnetChangeProtection` and `FirewallPolicyChangeProtection` come back `true` (moto defaults; the sample has `false`). There is no `EncryptionConfiguration`. |
| Route 53 | Zone ids are moto's. The S3 interface endpoint has a **single** moto-format `DnsEntries` item (`vpce-<id>-<x>.com.amazonaws.us-east-1.s3`), so both private-zone aliases (apex and `*.`) point at that one DNS name. The `*` record name comes back as `*.s3…` (AWS returns `\052.s3…`). The private zone is associated with prod's VPC directly (moto does not check cross-account association authorization). |
| GuardDuty | Detectors and features match the sample (none in prod). `CreatedAt`/`UpdatedAt` are build time. Audit is the delegated admin, but members are not linked (no `ListMembers` data). |
| KMS | Keys have moto ids. The AWS-managed aliases (`alias/aws/*`) are pre-created by moto in every account-region. |
| eu-west-1 | Empty in every account, as in the sample. |

## C. Fixture-only additions (no curated collector; Tier B)

All in prod us-east-1, and not in the sample:

- SQS queue `orders-events`, with a policy whose principal is `arn:aws:iam::222200000005:role/app-role`
- SNS topic `orders-alerts`, subscribed to the queue
- DynamoDB table `sessions`

Exclude them from the sample comparison. The Tier B test uses them.

## C2. W2 collector types (`build_w2`, prod us-east-1) and what moto lacks

Added by `build_w2`: IAM user/group/local policy/service-linked role, Lambda `orders-fn` (planted env value), launch template `app-lt`
(planted user data), Secrets Manager `orders/db` (planted description), RDS cluster and snapshot, EBS snapshot, DHCP options,
flow log, peering connection, network interface, CloudWatch alarm with an e-mail subscription, metric filter, Config recorder.
Not in the estate: an Auto Scaling group (moto's autoscaling makes every later id differ between two builds); `test_col_specs` builds one.

Moto lacks (listed as `expected_missing` or answered from `CANNED` in `test_col_specs.py`, never a failure):
- `account:ListRegions` / `GetRegionOptStatus`, `ec2:DescribeIpams` / `DescribeIpamPools`, Security Hub `DescribeHub` (InvalidAccessException), Inspector2 `BatchGetAccountStatus`, Access Analyzer `ListAnalyzers`
- `iam:ListServiceSpecificCredentials` (NotImplemented: status `unavailable`); `PolicyName` in `GetAccountAuthorizationDetails` policies
- `NotificationMetadata` of Auto Scaling lifecycle hooks (planted value cannot be returned); the default RDS cluster parameter group (`DescribeDBClusterParameters` is `not_found`)

## D. How the fixture depends on moto internals

`build()` needs moto **in the test process** (`mock_aws`, or a `ThreadedMotoServer` started by the test). It:

1. patches `moto.organizations.utils.make_random_{org,root,ou,account,policy}_id` around single calls, to get the sample's ids;
2. writes to moto's backends in `_moto_fixups`, for the cross-account TGW items, orphan NACLs and the management account name/email;
3. sets `MOTO_IAM_LOAD_MANAGED_POLICIES=true` (if unset) before moto touches any account, so AWS managed policies (SecurityAudit, ViewOnlyAccess, ...) exist.

Against an external `moto_server` process, `build()` raises. Ids are reproducible only in-process (`mock_aws`). Through a ThreadedMotoServer only names and structure are stable: `estate.signature(info)` is equal across builds and across both modes.
