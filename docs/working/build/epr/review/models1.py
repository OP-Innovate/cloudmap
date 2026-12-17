import botocore.session, json, re, sys
s = botocore.session.get_session()
avail = s.get_available_services()
print("services with access/account/identity/sso:", [x for x in avail if any(k in x for k in ('access','account','identity','sso','profiles','rolesanywhere'))])
def ops(svc):
    m = s.get_service_model(svc)
    return m
def has_pag(svc, op):
    try:
        p = s.get_paginator_model(svc)
        return op in p._paginator_config
    except Exception as e:
        return f"no paginator model ({e.__class__.__name__})"
checks = {
 'sso-admin': ['ListInstances','DescribeInstance','ListPermissionSets','DescribePermissionSet','ListManagedPoliciesInPermissionSet','ListCustomerManagedPolicyReferencesInPermissionSet','GetInlinePolicyForPermissionSet','GetPermissionsBoundaryForPermissionSet','ListPermissionSetsProvisionedToAccount','ListAccountsForProvisionedPermissionSet','ListAccountAssignments','DescribeInstanceAccessControlAttributeConfiguration','ListPermissionSetProvisioningStatus','DescribePermissionSetProvisioningStatus','ListAccountAssignmentsForPrincipal','ListApplications'],
 'identitystore': ['ListUsers','ListGroups','ListGroupMemberships','DescribeIdentityStore','DescribeUser','ListGroupMembershipsForMember'],
 'kms': ['ListKeys','DescribeKey','ListKeyPolicies','GetKeyPolicy','ListGrants'],
 's3control': ['ListAccessPoints','GetAccessPoint','GetAccessPointPolicy','GetAccessPointPolicyStatus','GetPublicAccessBlock','ListAccessPointsForDirectoryBuckets','ListMultiRegionAccessPoints'],
 's3': ['GetBucketPolicy','GetBucketPolicyStatus','GetBucketOwnershipControls','GetBucketAcl','GetPublicAccessBlock'],
 'organizations': ['DescribeEffectivePolicy','ListPoliciesForTarget','ListParents','DescribePolicy','ListTargetsForPolicy'],
 'ec2': ['DescribeVpcEndpoints','DescribeRouteTables','DescribeManagedPrefixLists','GetManagedPrefixListEntries','DescribeNatGateways','DescribeAddresses','DescribeNetworkInterfaces','DescribeVpcAttribute','DescribeDhcpOptions','DescribeClientVpnEndpoints','DescribeClientVpnTargetNetworks','SearchTransitGatewayRoutes','DescribeTransitGatewayAttachments'],
 'route53': ['ListHostedZonesByVPC'],
 'route53resolver': ['ListResolverRules','ListResolverRuleAssociations'],
 'iam': ['ListSAMLProviders','GetSAMLProvider','ListOpenIDConnectProviders','SimulateCustomPolicy','SimulatePrincipalPolicy','GetAccountAuthorizationDetails'],
 'eks': ['ListPodIdentityAssociations','DescribePodIdentityAssociation','ListClusters'],
 'rolesanywhere': ['ListTrustAnchors','ListProfiles'],
 'lambda': ['ListFunctionUrlConfigs','GetFunctionUrlConfig','GetPolicy'],
 'accessanalyzer': ['ListFindingsV2','ListFindings','CheckAccessNotGranted','GetFindingV2'],
 'sts': ['AssumeRoot','AssumeRole','DecodeAuthorizationMessage'],
}
for svc, oplist in checks.items():
    try:
        m = ops(svc)
    except Exception as e:
        print(svc, "MODEL MISSING", e); continue
    names = set(m.operation_names)
    for op in oplist:
        print(f"{svc:16s} {op:55s} {'OK' if op in names else 'MISSING'}  paginator={has_pag(svc, op) if op in names else '-'}")
