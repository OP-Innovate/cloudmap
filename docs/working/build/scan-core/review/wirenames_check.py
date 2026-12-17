"""Local census (botocore models only, no network): output members whose wire name differs from the member name
in json/rest-json services, and output members bound to headers/status code (not in the JSON body)."""
import collections, botocore.session
s = botocore.session.get_session()
diff = collections.Counter(); examples = {}; header_bound = collections.Counter(); hb_ex = {}
sens_on_renamed = []
def walk(shape, path, svc, op, seen):
    if shape is None or shape.name in seen: return
    seen = seen | {shape.name}
    if shape.type_name == "structure":
        for name, m in shape.members.items():
            wire = m.serialization.get("name", name)
            loc = m.serialization.get("location")
            if loc in ("header", "headers", "statusCode"):
                header_bound[svc] += 1; hb_ex.setdefault(svc, f"{op}:{path}/{name} ({loc})")
                continue
            if wire != name:
                diff[svc] += 1; examples.setdefault(svc, f"{op}:{path}/{name} -> wire '{wire}'")
                if getattr(m, "metadata", {}).get("sensitive") or m.serialization.get("sensitive"):
                    sens_on_renamed.append((svc, op, path + "/" + name))
            walk(m, f"{path}/{wire}", svc, op, seen)
    elif shape.type_name == "list":
        walk(shape.member, f"{path}/*", svc, op, seen)
    elif shape.type_name == "map":
        walk(shape.value, f"{path}/*", svc, op, seen)
n_svc = 0
for svc in s.get_available_services():
    m = s.get_service_model(svc)
    if m.resolved_protocol not in ("json", "rest-json"): continue
    n_svc += 1
    for op in m.operation_names:
        if not op.startswith(("Describe", "List", "Get", "BatchGet")): continue
        walk(m.operation_model(op).output_shape, "", svc, op, frozenset())
print("json/rest-json services:", n_svc)
print("services with renamed output members:", len(diff))
for svc, n in diff.most_common(8): print("  ", svc, n, examples[svc])
print("services with header/status-bound output members:", len(header_bound))
for svc, n in header_bound.most_common(5): print("  ", svc, n, hb_ex[svc])
for name in ("lambda", "ecs", "organizations", "mediaconvert", "apigateway", "eks", "amplify"):
    print(name, "renamed:", diff.get(name, 0), examples.get(name, ""))
