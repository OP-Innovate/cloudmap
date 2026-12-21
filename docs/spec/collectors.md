# Brief: collectors (Sonnet 5.5) and spec-writer (Haiku 5.5)

**Owns:**
- `collectors/curated/`: the existing Python collectors, the new spec loader and `specs/<service>/<type>.yaml`.
- `edges/declared.py`.
- `test_col_*`.
- New resources added to `tests/scan/fixtures/estate.py` (append-only).

Read `00-common.md` first.

## 1. What exists
- The PoC has 36 curated types in Python (`ec2`, `iam`, `s3`, `elbv2`, `data`, `netfw_dns`, `sso`, `ram`, plus `_common.py`, 1,069 lines).
- Discovery emits the Organizations types.
- **Keep the Python collectors as they are.** They pass their tests. New types are YAML. Use Python hooks only where YAML
  can't express the logic.

## 2. W1: the spec loader (collectors agent)
Build the loader from design §5's declarative format. It compiles each spec into an object that implements the existing
`Collector` protocol (`enumerate`/`on_result`), so the engine, guard and writer stay unchanged.
```yaml
# specs/sqs/queue.yaml
type: AWS::SQS::Queue
service: sqs
scope: regional                     # org | global | regional
enumerate:
  op: ListQueues                    # paginated via botocore paginator when one exists
  items: QueueUrls[]                # path into the merged response
  id: "@"                           # "@" = the item itself; else a field path
  params: {}                        # optional
detail:
  - op: GetQueueAttributes
    params: {QueueUrl: "{id}", AttributeNames: ["All"]}
    into: configuration.Attributes  # or supplementary (default: supplementary["svc:Op"])
  - op: ListQueueTags
    params: {QueueUrl: "{id}"}
    into: tags
    optional: true                  # failure → field partial, row stays
    on_error: {AccessDenied: partial}
absent_codes: []                    # e.g. NoSuchBucketPolicy → {"status":"absent"}
arn: configuration.Attributes.QueueArn
name: configuration.QueueName       # optional
redact:                             # extra sensitive pointers (policies are kept verbatim)
  - pointer: /configuration/Attributes/Policy
    keep: true
edges:                              # consumed by edges/declared.py
  - from_policy: /configuration/Attributes/Policy
  - ref: /configuration/Attributes/RedrivePolicy/deadLetterTargetArn
    rel: dead_letter_to
summarize: false                    # true for high-volume types → count-only mode (see §4)
hooks: specs/sqs/queue.py           # optional: normalise(res) / extra_calls(res)
```
- `ops` is derived from `enumerate` and `detail`, so the allowlist stays complete automatically.
- **Validate every spec at load time.** Each op must exist in the botocore model with a read-type name, and the params must
  match the input shape. A bad spec becomes a banner plus a `capture_gap`, never a crash.
- `edges/declared.py` turns `from_policy` into input for the policy extractor (the links agent owns the policy parser:
  call it) and `ref` into `EdgeOut` with `evidence_pointer`.
- **One data-driven test (`test_col_specs.py`)** loads every spec, scans the moto estate and checks for each type:
  - the configuration shape
  - uid/ARN
  - the supplementary statuses
  - declared edges

  Fields moto lacks are listed in `poc/scanner/fixtures/MOTO_GAPS.md`. Mark them `expected_missing` in the test data and
  don't treat them as failures.
- **Proof:** port 2 existing Python types (SQS-like simple types first) to YAML in a scratch test and diff their rows against
  the Python output. They must be identical. Then keep the Python versions anyway.

## 3. W2 and W4: new types (spec-writer writes, collectors reviews)
- **spec-writer (Haiku)** gets 5–8 table rows per call, the SQS spec above as the reference, and the
  fixture pattern from `estate.py`. It returns YAML specs and fixture snippets only.
- **collectors (Sonnet)** reviews and runs `test_col_specs.py`, fixes the specs, and writes the hooks.
- **W2:** every row with Status MVP or PoC that has no code yet. **W4:** every row with Status Later.
- The tier changes from B to A with no schema change, and a curated type is automatically excluded from Tier B.

## 4. Special behaviours (implement in the loader or hooks)
- **IAM:** one paginated `GetAccountAuthorizationDetails` per account (users, groups, roles and policies in one pass),
  then per-user `ListAccessKeys`, `GetAccessKeyLastUsed`, `ListMFADevices` and `GetLoginProfile`, as metadata only.
  Service-linked roles have the path `/aws-service-role/`.
- **S3:** `ListBuckets`, then `GetBucketLocation`, then route each per-bucket detail call to the bucket's own Region
  (`Call(region=…)`). The PoC relies on redirects, which is the LLD §24 gap. `GetBucketAcl` is asked for every bucket. An ACL
  names an account by canonical user id, mapped through that account's own bucket ACL `Owner.ID`; a grant to another scanned
  account becomes `grants_access` (via `bucket_acl`), held back by the bucket policy's Deny statements as policy grants are.
  `BucketOwnerEnforced` means ACLs are off.
- **Console defaults:** collect them in every enabled Region: default VPC, subnets, SG, NACL and main route table (flags
  `IsDefault`/main) and every account and Region switch in the Account settings rows.
- **Count-only mode** (`summarize: true`, configurable): for snapshots, AMIs and Route 53 records. Store the counts per
  (account, Region, type) and a `summarized` gap, so the gap stays visible.
- **Lambda:** only `GetFunctionConfiguration`, never `GetFunction`, which returns a code URL. Env values are redacted.
- **EC2 user data** is read through `DescribeInstanceAttribute userData` and stored only as a marker.
- **Secrets Manager:** `DescribeSecret` and `GetResourcePolicy` only, never the value.
- **SSO identity store:** users and groups are pseudonymised (keyed fingerprint) and never stored in clear.
- **Snapshots:** read attributes (`createVolumePermission`, restore) for the public/shared posture.
- **Load balancer listeners:** `DescribeRules` (paged) for each HTTP/HTTPS listener, stored as supplementary `elbv2:DescribeRules`;
  network and gateway listeners have their default action only. Rules give `forwards_to` too. An `ip` target (private IPv4) is the
  instance whose interface holds the address in the target group's VPC, else that interface (inferred, `elbv2.ip_target_address`).
  Tier B skips `DescribeRules`.
- **KMS:** customer managed keys only (AWS managed and pending-deletion keys are skipped). Per key `DescribeKey`, `GetKeyPolicy`,
  `GetKeyRotationStatus`, `ListAliases` and paginated `ListGrants`. `ListGrants` returns no grant tokens; encryption-context
  values are fingerprinted and their keys kept. An AWS grantee becomes `grants_access` to the key (via `kms_grant`) as in key
  policies, held back by the key policy's Deny statements; a service grantee gives no relation.

## 5. Tier A types (from the design coverage table; PoC code = type string in `curated/` or `discovery/`)
| Group | Type | Scope | Enumerate | Detail calls | Status | PoC code |
|---|---|---|---|---|---|---|
| Organization | AWS::Organizations::Organization | org | organizations:DescribeOrganization | ListRoots, ListAWSServiceAccessForOrganization, ListDelegatedAdministrators, ListDelegatedServicesForAccount | PoC | no |
| Organization | AWS::Organizations::OrganizationalUnit | org | organizations:ListOrganizationalUnitsForParent (recursive) | ListTagsForResource | PoC | yes |
| Organization | AWS::Organizations::Account | org | organizations:ListAccountsForParent | DescribeAccount, ListTagsForResource, account:GetAlternateContact, account:GetContactInformation | PoC | yes |
| Organization | AWS::Organizations::Policy | org | organizations:ListPolicies (SCP, RCP, TAG, BACKUP, AISERVICES, DECLARATIVE, S3) | DescribePolicy, ListTargetsForPolicy, DescribeEffectivePolicy (per account) | PoC | yes |
| Organization | AWS::Account::Region | global | account:ListRegions (all opt-in states) | account:GetRegionOptStatus | MVP | no |
| Identity | AWS::IAM::Role | global | iam:GetAccountAuthorizationDetails (one pass: users, groups, roles, policies) | ListRoleTags, GetRole (last used, max session) | PoC | yes |
| Identity | AWS::IAM::User | global | iam:GetAccountAuthorizationDetails | ListAccessKeys, GetAccessKeyLastUsed, ListMFADevices, GetLoginProfile, ListSSHPublicKeys, ListServiceSpecificCredentials, ListSigningCertificates | MVP | no |
| Identity | AWS::IAM::Group | global | iam:GetAccountAuthorizationDetails | — | MVP | no |
| Identity | AWS::IAM::ManagedPolicy | global | iam:GetAccountAuthorizationDetails (Scope=Local) | GetPolicyVersion (non-default versions) | MVP | no |
| Identity | AWS::IAM::InstanceProfile | global | iam:ListInstanceProfiles | — | PoC | yes |
| Identity | AWS::IAM::OIDCProvider | global | iam:ListOpenIDConnectProviders | GetOpenIDConnectProvider | PoC | yes |
| Identity | AWS::IAM::SAMLProvider | global | iam:ListSAMLProviders | GetSAMLProvider | PoC | yes |
| Identity | AWS::IAM::AccountSettings | global | iam:GetAccountPasswordPolicy, GetAccountSummary, ListAccountAliases | — | MVP | no |
| Identity | AWS::IAM::ServiceLinkedRole | global | (from GetAccountAuthorizationDetails, path /aws-service-role/) | — | MVP | no |
| Identity | AWS::SSO::Instance | org | sso-admin:ListInstances | identitystore:ListUsers, ListGroups, ListGroupMemberships (pseudonymised) | PoC | no |
| Identity | AWS::SSO::PermissionSet | org | sso-admin:ListPermissionSets | DescribePermissionSet, GetInlinePolicyForPermissionSet, ListManagedPoliciesInPermissionSet, ListCustomerManagedPolicyReferencesInPermissionSet, GetPermissionsBoundaryForPermissionSet, ListTagsForResource | PoC | yes |
| Identity | AWS::SSO::Assignment | org | sso-admin:ListAccountsForProvisionedPermissionSet → ListAccountAssignments | — | PoC | yes |
| Network | AWS::EC2::VPC | regional | ec2:DescribeVpcs | DescribeVpcAttribute (dns support, dns hostnames, network address usage metrics), DescribeVpcBlockPublicAccessExclusions | PoC | yes |
| Network | AWS::EC2::Subnet | regional | ec2:DescribeSubnets | — | PoC | yes |
| Network | AWS::EC2::RouteTable | regional | ec2:DescribeRouteTables | — | PoC | yes |
| Network | AWS::EC2::InternetGateway | regional | ec2:DescribeInternetGateways, DescribeEgressOnlyInternetGateways | — | PoC | yes |
| Network | AWS::EC2::NatGateway | regional | ec2:DescribeNatGateways | — | PoC | yes |
| Network | AWS::EC2::EIP | regional | ec2:DescribeAddresses | DescribeAddressesAttribute | PoC | yes |
| Network | AWS::EC2::SecurityGroup | regional | ec2:DescribeSecurityGroups | DescribeSecurityGroupRules (rule ids, needed for import), DescribeSecurityGroupReferences | PoC | yes |
| Network | AWS::EC2::NetworkAcl | regional | ec2:DescribeNetworkAcls | — | PoC | yes |
| Network | AWS::EC2::NetworkInterface | regional | ec2:DescribeNetworkInterfaces | DescribeNetworkInterfaceAttribute | MVP | no |
| Network | AWS::EC2::FlowLog | regional | ec2:DescribeFlowLogs | — | MVP | no |
| Network | AWS::EC2::DHCPOptions | regional | ec2:DescribeDhcpOptions | — | MVP | no |
| Network | AWS::EC2::VPCPeeringConnection | regional | ec2:DescribeVpcPeeringConnections | — | MVP | no |
| Network | AWS::EC2::VPCEndpoint | regional | ec2:DescribeVpcEndpoints | — | PoC | yes |
| Network | AWS::EC2::TransitGateway | regional | ec2:DescribeTransitGateways | DescribeTransitGatewayRouteTables, SearchTransitGatewayRoutes, GetTransitGatewayRouteTableAssociations, GetTransitGatewayRouteTablePropagations | PoC | yes |
| Network | AWS::EC2::TransitGatewayAttachment | regional | ec2:DescribeTransitGatewayAttachments, DescribeTransitGatewayVpcAttachments | — | PoC | yes |
| Network | AWS::EC2::VPNConnection | regional | ec2:DescribeVpnConnections, DescribeCustomerGateways, DescribeVpnGateways | — | PoC | yes |
| Network | AWS::NetworkFirewall::Firewall | regional | network-firewall:ListFirewalls | DescribeFirewall, DescribeFirewallPolicy, DescribeRuleGroup, DescribeLoggingConfiguration | PoC | yes |
| Network | Console defaults | regional | (flags on the above: IsDefault, main table, default SG/NACL) | — | PoC | — |
| Compute | AWS::EC2::Instance | regional | ec2:DescribeInstances | DescribeInstanceAttribute (userData → redacted, disableApiTermination, shutdown behaviour), DescribeVolumes, DescribeIamInstanceProfileAssociations | PoC | yes |
| Compute | AWS::EC2::LaunchTemplate | regional | ec2:DescribeLaunchTemplates | DescribeLaunchTemplateVersions | MVP | no |
| Compute | AWS::AutoScaling::AutoScalingGroup | regional | autoscaling:DescribeAutoScalingGroups | DescribeLifecycleHooks, DescribePolicies, DescribeScheduledActions | MVP | no |
| Compute | AWS::ElasticLoadBalancingV2::LoadBalancer | regional | elbv2:DescribeLoadBalancers | DescribeLoadBalancerAttributes, DescribeTags | PoC | yes |
| Compute | AWS::ElasticLoadBalancingV2::Listener | regional | elbv2:DescribeListeners | DescribeRules, DescribeListenerCertificates, DescribeListenerAttributes | PoC | yes |
| Compute | AWS::ElasticLoadBalancingV2::TargetGroup | regional | elbv2:DescribeTargetGroups | DescribeTargetHealth, DescribeTargetGroupAttributes | PoC | yes |
| Compute | AWS::Lambda::Function | regional | lambda:ListFunctions | GetFunctionConfiguration, GetPolicy, GetFunctionUrlConfig, ListEventSourceMappings, GetFunctionConcurrency, ListTags (never GetFunction: code URL) | MVP | no |
| Data | AWS::S3::Bucket | global | s3:ListBuckets (+ GetBucketLocation) | GetBucketPolicy, GetPublicAccessBlock, GetBucketOwnershipControls, GetBucketAcl, GetBucketEncryption, GetBucketVersioning, GetBucketLogging, GetBucketLifecycleConfiguration, GetBucketReplication, GetObjectLockConfiguration, GetBucketCors, GetBucketWebsite, GetBucketNotificationConfiguration, GetBucketTagging | PoC | yes |
| Data | AWS::RDS::DBInstance | regional | rds:DescribeDBInstances | DescribeDBParameters (non-default), DescribeDBSubnetGroups, DescribeOptionGroups | PoC | yes |
| Data | AWS::RDS::DBCluster | regional | rds:DescribeDBClusters | DescribeDBClusterParameters | MVP | no |
| Data | Snapshots (RDS, EBS) | regional | rds:DescribeDBSnapshots, DescribeDBClusterSnapshots, ec2:DescribeSnapshots (OwnerIds=self) | rds:DescribeDBSnapshotAttributes, ec2:DescribeSnapshotAttribute (createVolumePermission) | MVP | — |
| Data | AWS::DynamoDB::Table | regional | dynamodb:ListTables | DescribeTable, DescribeContinuousBackups, DescribeTimeToLive, GetResourcePolicy, ListTagsOfResource | MVP | no |
| Data | AWS::KMS::Key | regional | kms:ListKeys, ListAliases | DescribeKey, GetKeyPolicy, GetKeyRotationStatus, ListGrants, ListResourceTags | PoC | yes |
| Data | AWS::SecretsManager::Secret | regional | secretsmanager:ListSecrets | DescribeSecret, GetResourcePolicy (never GetSecretValue) | MVP | no |
| Account settings | EBS / EC2 / VPC defaults | regional | ec2:GetEbsEncryptionByDefault, GetEbsDefaultKmsKeyId, GetInstanceMetadataDefaults, GetSerialConsoleAccessStatus, DescribeVpcBlockPublicAccessOptions, GetImageBlockPublicAccessState, GetSnapshotBlockPublicAccessState | — | MVP | — |
| Account settings | S3 account public access block | global | s3control:GetPublicAccessBlock | — | MVP | — |
| Account settings | IPAM | regional | ec2:DescribeIpams, DescribeIpamPools | GetIpamPoolCidrs, GetIpamPoolAllocations | MVP | — |
| Detection | AWS::CloudTrail::Trail | regional | cloudtrail:DescribeTrails (includeShadowTrails) | GetTrailStatus, GetEventSelectors, GetInsightSelectors | PoC | yes |
| Detection | AWS::GuardDuty::Detector | regional | guardduty:ListDetectors | GetDetector (features), GetAdministratorAccount, ListMembers, DescribeOrganizationConfiguration | PoC | yes |
| Detection | AWS::Config::ConfigurationRecorder | regional | config:DescribeConfigurationRecorders, DescribeConfigurationRecorderStatus, DescribeDeliveryChannels | DescribeConfigurationAggregators | MVP | no |
| Detection | Security Hub / Inspector / Access Analyzer | regional | securityhub:DescribeHub, inspector2:BatchGetAccountStatus, accessanalyzer:ListAnalyzers | securityhub:GetEnabledStandards, GetFindings; inspector2:ListFindings; accessanalyzer:ListFindingsV2 (findings in the MVP, per your answers) | MVP | — |
| Detection | CloudWatch alarms and metric filters | regional | cloudwatch:DescribeAlarms, logs:DescribeMetricFilters | sns:ListSubscriptionsByTopic (endpoints fingerprinted) | MVP | — |
| DNS | AWS::Route53::HostedZone | global | route53:ListHostedZones | GetHostedZone (VPC associations), ListTagsForResource, GetDNSSEC, ListQueryLoggingConfigs | PoC | yes |
| DNS | AWS::Route53::RecordSet | global | route53:ListResourceRecordSets | — | PoC | yes |
| DNS | Resolver rules / endpoints | regional | route53resolver:ListResolverRules, ListResolverEndpoints, ListResolverRuleAssociations | — | Later | — |
| Later | API Gateway v1/v2, CloudFront, ACM, WAF | regional | apigateway:GetRestApis, apigatewayv2:GetApis, cloudfront:ListDistributions, acm:ListCertificates, wafv2:ListWebACLs | per-resource Get*/Describe* | Later | — |
| Later | ECS, EKS, ECR | regional | ecs:ListClusters/ListServices, eks:ListClusters, ecr:DescribeRepositories | Describe*, eks:ListAccessEntries, ecr:GetRepositoryPolicy | Later | — |
| Later | SNS, SQS, EFS, ElastiCache, OpenSearch, Redshift, Backup | regional | List*/Describe* per service | Get*Policy / attributes | Later | — |
| Later | RAM, Cloud WAN, Direct Connect, VPC Lattice | regional | ram:GetResourceShares, networkmanager:ListCoreNetworks, directconnect:DescribeConnections, vpc-lattice:ListServiceNetworks | Get*/List* associations | Later | — |
| Later | Control Tower, LZA, AFT | org | controltower:ListLandingZones, ListEnabledControls, ListEnabledBaselines | GetLandingZone | Later | — |

"—" means a group row (several types, or settings on other types): the reviewer checks it against the PoC by hand. Types the PoC has that this table does not list (CustomerGateway, VPNGateway, EgressOnlyInternetGateway, TransitGatewayRouteTable, NetworkFirewall FirewallPolicy, RAM ResourceShare) stay as they are.
