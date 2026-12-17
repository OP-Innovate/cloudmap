import botocore.session, re
s = botocore.session.get_session()
def strip(t, n=700):
    t = re.sub(r'<[^>]+>', '', t or ''); t = re.sub(r'\s+', ' ', t); return t[:n]
iam = s.get_service_model('iam')
sh = iam.operation_model('SimulateCustomPolicy').input_shape.members['OrderedOrganizationPolicyInputList']
print("OrderedOrganizationPolicyInputList:", sh.type_name, sh.metadata, "| member:", sh.member.name, sh.member.type_name, getattr(sh.member,'members',None) and list(sh.member.members))
print(strip(sh.documentation, 2000))
for k,v in (getattr(sh.member,'members',{}) or {}).items():
    print("  member field", k, v.type_name, v.metadata, strip(v.documentation,300))
aa = s.get_service_model('account-access')
le = aa.operation_model('ListEntitlements').input_shape.members['filter']
print("ListEntitlements filter:", le.type_name, list(le.members), {k:strip(v.documentation,200) for k,v in le.members.items()})
la = aa.operation_model('ListApplications').output_shape.members['applications']
print("ListApplications item:", list(la.member.members))
ent = aa.operation_model('ListEntitlements').output_shape.members['entitlements']
print("ListEntitlements item:", list(ent.member.members))
for k,v in ent.member.members.items():
    if hasattr(v,'members'): print("   ", k, list(v.members))
print("account-access metadata:", aa.metadata)
org = s.get_service_model('organizations')
print("EffectivePolicyType enum:", org.shape_for('EffectivePolicyType').enum)
print("PolicyType enum:", org.shape_for('PolicyType').enum)
kms = s.get_service_model('kms')
print("GetKeyPolicy.PolicyName doc:", strip(kms.operation_model('GetKeyPolicy').input_shape.members['PolicyName'].documentation, 600))
print("ListKeyPolicies doc:", strip(kms.operation_model('ListKeyPolicies').documentation, 600))
ec2 = s.get_service_model('ec2')
print("ec2 ops with Nat:", [o for o in ec2.operation_names if 'Nat' in o])
ng = ec2.shape_for('NatGateway')
print("NatGateway members:", list(ng.members))
for k in ng.members:
    if k in ('AvailabilityMode','ConnectivityType','AutoScalingIps','AutoProvisionZones','RouteTableId','NatGatewayAddresses'):
        print("   ", k, strip(ng.members[k].documentation, 300))
eks = s.get_service_model('eks')
print("PodIdentityAssociationSummary:", list(eks.shape_for('PodIdentityAssociationSummary').members))
print("PodIdentityAssociation:", list(eks.shape_for('PodIdentityAssociation').members))
s3c = s.get_service_model('s3control')
print("GetAccessPoint output:", list(s3c.operation_model('GetAccessPoint').output_shape.members))
print("ListAccessPoints AccessPoint:", list(s3c.shape_for('AccessPoint').members))
sts = s.get_service_model('sts')
print("AssumeRole input:", list(sts.operation_model('AssumeRole').input_shape.members))
ids = s.get_service_model('identitystore')
print("identitystore User:", list(ids.shape_for('User').members))
lam = s.get_service_model('lambda')
print("FunctionUrlConfig:", list(lam.shape_for('FunctionUrlConfig').members))
acc = s.get_service_model('accessanalyzer')
print("ListFindingsV2 doc:", strip(acc.operation_model('ListFindingsV2').documentation, 400))
print("AnalyzerType enum:", acc.shape_for('Type').enum if 'Type' in acc.shape_names else None)
