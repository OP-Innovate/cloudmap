"""Prototype (botocore models only, no network): member-path <-> wire-path maps per operation, used to
(1) compile member-path redaction rules into wire-path matchers and (2) translate evidence pointers (Page.ptr)."""
import botocore.session
def name_map(shape, seen=frozenset()):
    """Returns a nested dict: member name -> (wire name, child map); '*' for list/map elements."""
    if shape is None or shape.name in seen: return {}
    seen = seen | {shape.name}
    if shape.type_name == "structure":
        return {n: (m.serialization.get("name", n), name_map(m, seen)) for n, m in shape.members.items()
                if m.serialization.get("location") not in ("header", "headers", "statusCode")}
    if shape.type_name == "list": return {"*": ("*", name_map(shape.member, seen))}
    if shape.type_name == "map": return {"*": ("*", name_map(shape.value, seen))}
    return {}
def to_wire(nm, member_path):
    out, cur = [], nm
    for p in member_path:
        key = "*" if isinstance(p, int) or p not in cur else p
        wire, cur = cur.get(key, (str(p), {}))
        out.append(str(p) if key == "*" else wire)
    return "/" + "/".join(x.replace("~", "~0").replace("/", "~1") for x in out)
s = botocore.session.get_session()
for svc, op, path in [("guardduty", "ListDetectors", ("DetectorIds", 0)), ("guardduty", "GetDetector", ("DataSources", "S3Logs", "Status")),
                      ("lambda", "ListFunctions", ("Functions", 3, "Environment", "Variables")), ("kafka", "DescribeCluster", ("ClusterInfo", "ClusterArn"))]:
    nm = name_map(s.get_service_model(svc).operation_model(op).output_shape)
    print(f"{svc}:{op} member {path} -> stored-body pointer {to_wire(nm, path)}")
