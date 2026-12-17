import botocore.session, re
s = botocore.session.get_session()
def strip(t, n=700):
    t = re.sub(r'<[^>]+>', '', t or ''); t = re.sub(r'\s+', ' ', t); return t[:n]
def tree(shape, depth=0, maxd=3):
    out = {}
    if depth>maxd: return '...'
    if shape.type_name == 'structure':
        for k,v in shape.members.items():
            out[k] = tree(v, depth+1, maxd) if v.type_name in ('structure','list') else v.type_name + (f" enum={v.enum}" if getattr(v,'enum',None) else '')
        return out
    if shape.type_name == 'list':
        return [tree(shape.member, depth+1, maxd) if shape.member.type_name in ('structure','list') else shape.member.type_name]
    return shape.type_name
aa = s.get_service_model('account-access')
print("ListEntitlements input:", tree(aa.operation_model('ListEntitlements').input_shape))
print("ListEntitlements output:", tree(aa.operation_model('ListEntitlements').output_shape))
print("GetApplication output:", tree(aa.operation_model('GetApplication').output_shape))
o = aa.operation_model('ListEntitlements')
print("http:", o.http)
print("ListApplications http:", aa.operation_model('ListApplications').http)
ec2 = s.get_service_model('ec2')
g = ec2.operation_model('GetTransitGatewayAttachmentNatConfiguration')
print("GetTGWAttNat doc:", strip(g.documentation, 800))
print("  input:", tree(g.input_shape)); print("  output:", tree(g.output_shape, maxd=4))
eks = s.get_service_model('eks')
pia = eks.shape_for('PodIdentityAssociation')
for k in ('policy','targetRoleArn','externalId','disableSessionTags'):
    print("PodIdentityAssociation.",k, strip(pia.members[k].documentation, 500))
ids = s.get_service_model('identitystore')
print("ListUsers input:", list(ids.operation_model('ListUsers').input_shape.members))
print("User.Extensions:", strip(ids.shape_for('User').members['Extensions'].documentation, 500))
print("User.UserStatus:", ids.shape_for('User').members['UserStatus'].type_name, getattr(ids.shape_for('User').members['UserStatus'],'enum',None))
sso = s.get_service_model('sso-admin')
print("ListPermissionSetProvisioningStatus input:", tree(sso.operation_model('ListPermissionSetProvisioningStatus').input_shape))
print("  output:", tree(sso.operation_model('ListPermissionSetProvisioningStatus').output_shape))
print("DescribePermissionSetProvisioningStatus output:", tree(sso.operation_model('DescribePermissionSetProvisioningStatus').output_shape))
print("ListPermissionSetsProvisionedToAccount input:", tree(sso.operation_model('ListPermissionSetsProvisionedToAccount').input_shape))
print("DescribeInstance output:", tree(sso.operation_model('DescribeInstance').output_shape))
print("ListAccountAssignments input:", tree(sso.operation_model('ListAccountAssignments').input_shape))
print("ListAccountAssignments doc:", strip(sso.operation_model('ListAccountAssignments').documentation, 600))
print("ListPermissionSetsProvisionedToAccount doc:", strip(sso.operation_model('ListPermissionSetsProvisionedToAccount').documentation, 600))
