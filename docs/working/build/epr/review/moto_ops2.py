import importlib
checks = {
 "moto.ssoadmin.models:SSOAdminBackend": ["list_permission_set_provisioning_status","describe_permission_set_provisioning_status","list_account_assignments_for_principal"],
 "moto.identitystore.models:IdentityStoreBackend": ["describe_identity_store","list_group_memberships_for_member"],
 "moto.kms.models:KmsBackend": ["get_key_policy","list_key_policies","list_grants"],
 "moto.s3control.models:S3ControlBackend": ["get_access_point","get_access_point_policy","get_access_point_policy_status","list_access_points","get_public_access_block"],
 "moto.eks.models:EKSBackend": ["list_pod_identity_associations","describe_pod_identity_association"],
 "moto.ec2.models:EC2Backend": ["get_transit_gateway_attachment_nat_configuration","describe_vpc_endpoints","get_managed_prefix_list_entries","describe_client_vpn_endpoints"],
 "moto.route53.models:Route53Backend": ["list_hosted_zones_by_vpc"],
 "moto.route53resolver.models:Route53ResolverBackend": ["list_resolver_rules","list_resolver_rule_associations"],
 "moto.rolesanywhere.models:RolesAnywhereBackend": ["list_trust_anchors","list_profiles"],
 "moto.lambda_.models:LambdaBackend": ["get_function_url_config","list_function_url_configs","get_policy"],
 "moto.iam.models:IAMBackend": ["simulate_custom_policy","list_saml_providers","get_saml_provider"],
 "moto.accessanalyzer.models:AccessAnalyzerBackend": ["list_findings_v2"],
}
for path, ops in checks.items():
    mod, cls = path.split(":")
    try:
        m = importlib.import_module(mod); c = getattr(m, cls)
        print(cls, {op: hasattr(c, op) for op in ops})
    except Exception as e:
        print(path, "IMPORT FAIL", type(e).__name__, str(e)[:80])
