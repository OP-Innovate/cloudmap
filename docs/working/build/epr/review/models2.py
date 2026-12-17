import botocore.session, re
s = botocore.session.get_session()
def strip(t, n=700):
    t = re.sub(r'<[^>]+>', '', t or ''); t = re.sub(r'\s+', ' ', t); return t[:n]
def show_op(svc, op, n=900, members=True):
    m = s.get_service_model(svc); o = m.operation_model(op)
    print(f"=== {svc}.{op}: {strip(o.documentation, n)}")
    if members and o.input_shape is not None:
        req = o.input_shape.required_members
        print("   input:", {k: ('REQ' if k in req else 'opt') for k in o.input_shape.members})
    if members and o.output_shape is not None:
        print("   output:", list(o.output_shape.members))
aa = s.get_service_model('account-access')
print("account-access ops:", aa.operation_names, "| signing:", aa.signing_name, aa.metadata.get('endpointPrefix'))
for op in aa.operation_names:
    if op.startswith(('List','Get','Describe')):
        show_op('account-access', op, 500)
ar = s.get_service_model('account-access-runtime'); print("account-access-runtime ops:", ar.operation_names, ar.signing_name)
show_op('identitystore','DescribeIdentityStore', 600)
show_op('iam','SimulateCustomPolicy', 300)
o = s.get_service_model('iam').operation_model('SimulateCustomPolicy')
for k,v in o.input_shape.members.items():
    print("   ", k, '->', strip(v.documentation, 400))
