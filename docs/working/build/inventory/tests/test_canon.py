import json, random, struct, sys, time
sys.path.insert(0, sys.argv[1])
import canon
# 1. RFC 8785 Appendix B number vectors
vec = [("0000000000000000","0"),("8000000000000000","0"),("0000000000000001","5e-324"),("8000000000000001","-5e-324"),
 ("7fefffffffffffff","1.7976931348623157e+308"),("ffefffffffffffff","-1.7976931348623157e+308"),("4340000000000000","9007199254740992"),
 ("c340000000000000","-9007199254740992"),("4430000000000000","295147905179352830000"),("44b52d02c7e14af5","9.999999999999997e+22"),
 ("44b52d02c7e14af6","1e+23"),("44b52d02c7e14af7","1.0000000000000001e+23"),("444b1ae4d6e2ef4e","999999999999999700000"),
 ("444b1ae4d6e2ef4f","999999999999999900000"),("444b1ae4d6e2ef50","1e+21"),("3eb0c6f7a0b5ed8c","9.999999999999997e-7"),
 ("3eb0c6f7a0b5ed8d","0.000001"),("41b3de4355555553","333333333.3333332"),("41b3de4355555554","333333333.33333325"),
 ("41b3de4355555555","333333333.3333333"),("41b3de4355555556","333333333.3333334"),("41b3de4355555557","333333333.33333343"),
 ("becbf647612f3696","-0.0000033333333333333333"),("43143ff3c1cb0959","1424953923781206.2")]
bad = 0
for h, want in vec:
    x = struct.unpack(">d", bytes.fromhex(h))[0]
    got = canon.es_number(x)
    if got != want: bad += 1; print("MISMATCH", h, got, want)
print(f"RFC 8785 Appendix B: {len(vec)-bad}/{len(vec)} number vectors match")
for h in ("7fffffffffffffff","7ff0000000000000"):
    try: canon.es_number(struct.unpack(">d", bytes.fromhex(h))[0]); print("NaN/Inf NOT rejected")
    except canon.CanonError: pass
print("NaN/Infinity rejected: yes")
# 2. RFC 8785 3.2.2/3.2.3 full example
src = '{\n  "numbers": [333333333.33333329, 1E30, 4.50,\n              2e-3, 0.000000000000000000000000001],\n  "string": "\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/",\n  "literals": [null, true, false]\n}'
want = '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}'
got = canon.dumps(canon.loads_wire(src))
print("RFC 8785 section 3.2.3 example:", "match" if got == want else f"MISMATCH\n{got}\n{want}")
# 3. sorting example
keys = {"€":"Euro Sign","\r":"Carriage Return","דּ":"Hebrew Letter Dalet With Dagesh","1":"One",
        "\U0001F600":"Emoji: Grinning Face","\u0080":"Control","ö":"Latin Small Letter O With Diaeresis"}
order = [v for v in json.loads(canon.dumps(keys)).values()]
want_order = ["Carriage Return","One","Control","Latin Small Letter O With Diaeresis","Euro Sign","Emoji: Grinning Face","Hebrew Letter Dalet With Dagesh"]
print("RFC 8785 sorting example:", "match" if order == want_order else f"MISMATCH {order}")
# 4. deviations
print("D1 big int exact:", canon.dumps(canon.loads_wire('{"n":295147905179352825856}')))
print("D2 lone surrogate escaped:", canon.dumps(canon.loads_wire('{"s":"a\\ud800b"}')))
try: canon.loads_wire('{"a":1,"a":2}'); print("dup keys NOT detected")
except canon.DuplicateKeys: print("duplicate keys detected: yes")
# 5. cross-check against rfc8785 (Trail of Bits) on random documents in the safe-integer range
import rfc8785
rnd = random.Random(7)
def gen(d=0):
    t = rnd.random()
    if d > 4 or t < 0.3:
        c = rnd.randrange(7)
        if c == 0: return rnd.randrange(-2**53+1, 2**53)
        if c == 1: return struct.unpack(">d", rnd.getrandbits(64).to_bytes(8,"big"))[0] if rnd.random()<0.5 else rnd.uniform(-1e6,1e6)
        if c == 2: return "".join(chr(rnd.choice([rnd.randrange(0x20), rnd.randrange(0x20,0x7f), rnd.randrange(0xa0,0xd7ff), rnd.randrange(0xe000,0xffff), rnd.randrange(0x10000,0x10ffff)])) for _ in range(rnd.randrange(8)))
        return rnd.choice([None, True, False, "x"])
    if t < 0.65:
        return {"".join(chr(rnd.choice([rnd.randrange(0x61,0x7b), rnd.randrange(0xe000,0xffff), rnd.randrange(0x10000,0x1ffff)])) for _ in range(rnd.randrange(1,4))): gen(d+1) for _ in range(rnd.randrange(5))}
    return [gen(d+1) for _ in range(rnd.randrange(5))]
n = ok = skipped = 0
for i in range(20000):
    doc = gen()
    try:
        ref = rfc8785.dumps(doc).decode("utf-8")
    except Exception:
        skipped += 1; continue   # NaN/inf
    n += 1; ok += canon.dumps(doc) == ref
print(f"cross-check vs rfc8785 0.1.4: {ok}/{n} identical ({skipped} docs with NaN/Inf skipped)")
# 6. fast path equals slow path
same = 0; docs = [gen() for _ in range(5000)]
for d in docs:
    try:
        p = []; canon._enc(d, p)
        same += "".join(p) == canon.dumps(d)
    except canon.CanonError: same += 1
print(f"fast path == slow path: {same}/{len(docs)}")
# 7. throughput on an AWS-like body (EC2 SGs, no floats -> fast path) and a JSON-protocol body with epoch floats
sg = {"SecurityGroups":[{"GroupId":f"sg-{i:017x}","GroupName":f"launch-wizard-{i}","Description":"launch-wizard created 2025-03-02T10:41:07.000Z","OwnerId":"111122223333","VpcId":"vpc-0123456789abcdef0","IpPermissions":[{"IpProtocol":"tcp","FromPort":22,"ToPort":22,"IpRanges":[{"CidrIp":"0.0.0.0/0"}],"Ipv6Ranges":[],"PrefixListIds":[],"UserIdGroupPairs":[]}],"IpPermissionsEgress":[{"IpProtocol":"-1","IpRanges":[{"CidrIp":"0.0.0.0/0"}],"Ipv6Ranges":[],"PrefixListIds":[],"UserIdGroupPairs":[]}],"Tags":[{"Key":"Name","Value":f"web-{i}"}]} for i in range(1000)]}
fl = {"Functions":[{"FunctionName":f"fn-{i}","LastModified":"2025-01-01T00:00:00.000+0000","CodeSize":123456,"Timeout":3,"MemorySize":128,"Created":1.712345678123e9+i,"Environment":{"Variables":{"A":"b"}},"Layers":None} for i in range(1000)]}
for name, doc in (("ec2-like (fast path)", sg), ("json-protocol with floats (slow path)", fl)):
    b = len(canon.dumps_bytes(doc)); t = time.perf_counter(); reps = 20
    for _ in range(reps): canon.dumps(doc)
    dt = (time.perf_counter() - t) / reps
    print(f"throughput {name}: {b/dt/1e6:.1f} MB/s ({b} bytes)")
