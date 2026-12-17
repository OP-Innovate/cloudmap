"""E3: prototype of the differential / property tests planned for map/policy.py (stdlib only;
the real suite uses Hypothesis).  Shows three things the property suite must pin down:

  P-GLOB   IAM wildcards are only '*' and '?'.  fnmatch treats '[...]' as a character class,
           so an fnmatch-based matcher disagrees with IAM on literal brackets.
  P-ARN    ArnLike checks the six colon-delimited components separately (the 6th keeps its
           colons), so '*' never crosses a colon before the resource part; StringLike does.
  P-JCS    RFC 8785 number serialisation (IEEE-754 doubles) silently changes integers above
           2**53, so canonical JSON for a lossless inventory must keep integer lexemes exact.
"""
import fnmatch, json, random, re, sys
from functools import lru_cache

ALPHA = "ab:/*?[]-.\\x"

def iam_glob_regex(pattern: str, ignore_case: bool) -> re.Pattern:
    out = []
    for ch in pattern:
        out.append(".*" if ch == "*" else "." if ch == "?" else re.escape(ch))
    return re.compile("".join(out), re.DOTALL | (re.IGNORECASE if ignore_case else 0))

def iam_glob(pattern: str, value: str, ignore_case: bool = False) -> bool:
    return iam_glob_regex(pattern, ignore_case).fullmatch(value) is not None

def ref_glob(p: str, v: str) -> bool:
    """Reference: textbook DP, written independently of the regex translation."""
    @lru_cache(None)
    def m(i, j):
        if i == len(p):
            return j == len(v)
        if p[i] == "*":
            return m(i + 1, j) or (j < len(v) and m(i, j + 1))
        if j < len(v) and (p[i] == "?" or p[i] == v[j]):
            return m(i + 1, j + 1)
        return False
    return m(0, 0)

def arn_like(pattern: str, arn: str) -> bool:
    pp, aa = pattern.split(":", 5), arn.split(":", 5)
    if len(pp) != 6 or len(aa) != 6:
        return False
    return all(iam_glob(p, a) for p, a in zip(pp, aa))

def es6_number(n) -> str:
    """What an RFC 8785 serializer must emit: the ECMAScript form of an IEEE-754 double."""
    return json.dumps(float(n)) if isinstance(n, float) else repr(float(n)).rstrip("0").rstrip(".") if abs(n) >= 2**53 else str(n)

def main(seed=20261119, n=20000):
    rnd = random.Random(seed)
    res = {"seed": seed}
    disagree_ref = disagree_fn = 0
    example_fn = None
    for _ in range(n):
        p = "".join(rnd.choice(ALPHA) for _ in range(rnd.randint(0, 8)))
        v = "".join(rnd.choice(ALPHA.replace("*", "").replace("?", "")) for _ in range(rnd.randint(0, 8)))
        a, b = iam_glob(p, v), ref_glob(p, v)
        disagree_ref += a != b
        try:
            c = fnmatch.fnmatchcase(v, p)
        except re.error:
            c = None
        if c is not None and c != b:
            disagree_fn += 1
            example_fn = example_fn or (p, v, b, c)
    res["P-GLOB regex vs reference DP disagreements"] = disagree_ref
    res["P-GLOB fnmatch vs reference disagreements"] = disagree_fn
    res["P-GLOB first fnmatch counterexample (pattern, value, iam, fnmatch)"] = example_fn
    res["P-GLOB literal bracket"] = {"pattern": "s3:Get[Object]", "value": "s3:Get[Object]",
                                     "iam": iam_glob("s3:Get[Object]", "s3:Get[Object]"),
                                     "fnmatch": fnmatch.fnmatchcase("s3:Get[Object]", "s3:Get[Object]")}
    res["P-GLOB action names are case-insensitive"] = iam_glob("S3:get*", "s3:GetObject", ignore_case=True)
    pat, val = "arn:aws:*:123456789012:x", "arn:aws:sns:us-east-1:123456789012:x"
    res["P-ARN star cannot cross a colon"] = {"StringLike": iam_glob(pat, val), "ArnLike": arn_like(pat, val)}
    res["P-ARN resource part keeps its colons"] = arn_like("arn:aws:logs:*:*:log-group:app:*",
                                                           "arn:aws:logs:eu-west-1:111122223333:log-group:app:log-stream:x")
    big = 2**53 + 1
    res["P-JCS"] = {"wire": "9007199254740993", "python_json_roundtrip": json.dumps(json.loads("9007199254740993")),
                    "via_ieee754_double": repr(float(big)), "exact_after_double": int(float(big)) == big}
    print(json.dumps(res, indent=1))

if __name__ == "__main__":
    main()
