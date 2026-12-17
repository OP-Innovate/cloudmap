"""cmap-canon/1: canonical JSON for cloudmap inventories (prototype of src/cloudmap/inventory/canon.py).

RFC 8785 (JCS) with two documented deviations, both needed to stay lossless:
  D1. Integers parsed from JSON are serialized exactly (decimal digits), even beyond +-(2**53-1),
      where JCS would round through an IEEE-754 double. Inside the safe range output is identical to JCS.
  D2. Lone surrogates (only possible via \\udXXX escapes on the wire) are written as lowercase \\udxxx
      escapes instead of aborting, and the call gets parse_note='lone_surrogate'.
Everything else follows RFC 8785: UTF-16 code-unit key order, ECMAScript number formatting for floats,
-0 -> 0, NaN/Infinity rejected, minimal string escaping with lowercase \\u00xx, UTF-8 output, no whitespace.
"""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import json
import math
import re
from decimal import Decimal
from typing import Any

CANON_ID = "cmap-canon/1"

_SURR = re.compile("[\ud800-\udfff]")
_dumps_str = json.encoder.py_encode_basestring  # escapes " \\ \b \f \n \r \t and other C0 as \u00xx (lowercase)
try:  # C accelerator, same escaping rules
    from _json import encode_basestring as _c_encode_str  # type: ignore
    _dumps_str = _c_encode_str
except Exception:  # pragma: no cover
    pass


class CanonError(ValueError):
    pass


def es_number(x: float) -> str:
    """ECMAScript Number::toString for a finite double (RFC 8785 section 3.2.2.3)."""
    if x != x or x in (math.inf, -math.inf):
        raise CanonError("NaN/Infinity are not allowed in JSON")
    if x == 0:
        return "0"  # also -0
    r = repr(x)  # shortest round-trip digits, correctly rounded (same digit choice as ES 'Note 2')
    neg = r[0] == "-"
    if neg:
        r = r[1:]
    if "e" in r:
        mant, e = r.split("e")
        e = int(e)
    else:
        mant, e = r, 0
    if "." in mant:
        ip, fp = mant.split(".")
    else:
        ip, fp = mant, ""
    digits = (ip + fp).lstrip("0")
    # value = int(ip+fp) * 10**(e - len(fp)); strip trailing zeros into the exponent
    exp10 = e - len(fp)
    stripped = digits.rstrip("0")
    exp10 += len(digits) - len(stripped)
    s = stripped
    k = len(s)
    n = exp10 + k  # value = 0.s * 10**n
    if k <= n <= 21:
        out = s + "0" * (n - k)
    elif 0 < n <= 21:
        out = s[:n] + "." + s[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + s
    else:
        sign = "+" if n - 1 >= 0 else "-"
        out = (s[0] + ("." + s[1:] if k > 1 else "")) + "e" + sign + str(abs(n - 1))
    return "-" + out if neg else out


def _key(k: str):
    return k if k.isascii() else k.encode("utf-16-be", "surrogatepass")


def _str(s: str) -> str:
    out = _dumps_str(s)
    if _SURR.search(out):
        out = _SURR.sub(lambda m: "\\u%04x" % ord(m.group(0)), out)
    return out


def _enc(o: Any, parts: list) -> None:
    if o is None:
        parts.append("null")
    elif o is True:
        parts.append("true")
    elif o is False:
        parts.append("false")
    elif isinstance(o, str):
        parts.append(_str(o))
    elif isinstance(o, int):
        parts.append(str(int(o)))
    elif isinstance(o, float):
        parts.append(es_number(o))
    elif isinstance(o, dict):
        parts.append("{")
        first = True
        ks = list(o)
        for k in ks:
            if not isinstance(k, str):
                raise CanonError(f"non-string key {k!r}")
        if all(k.isascii() for k in ks):
            ks.sort()
        else:  # RFC 8785 3.2.3: compare UTF-16 code units as unsigned integers
            ks.sort(key=lambda k: k.encode("utf-16-be", "surrogatepass"))
        for k in ks:
            if not isinstance(k, str):
                raise CanonError(f"non-string key {k!r}")
            if not first:
                parts.append(",")
            first = False
            parts.append(_str(k))
            parts.append(":")
            _enc(o[k], parts)
        parts.append("}")
    elif isinstance(o, (list, tuple)):
        parts.append("[")
        for i, v in enumerate(o):
            if i:
                parts.append(",")
            _enc(v, parts)
        parts.append("]")
    elif isinstance(o, RawCanon):
        parts.append(o.text)
    else:
        raise CanonError(f"type {type(o).__name__} is not canonical JSON; run to_jsonable() first")


class RawCanon:
    """Already-canonical JSON text spliced verbatim (used by the seal for JSON-typed columns)."""
    __slots__ = ("text",)

    def __init__(self, text: str):
        self.text = text


def _needs_slow(o: Any) -> bool:
    """True if json.dumps(sort_keys=True) could differ from JCS: floats, non-ASCII keys, surrogates, raw splices."""
    stack = [o]
    while stack:
        v = stack.pop()
        t = type(v)
        if t is float or t is RawCanon:
            return True
        if t is dict:
            for k, x in v.items():
                if not k.isascii():
                    return True
                stack.append(x)
        elif t is list or t is tuple:
            stack.extend(v)
        elif t is str:
            if not v.isascii() and _SURR.search(v):
                return True
    return False


def dumps(o: Any) -> str:
    if not _needs_slow(o):
        # ASCII keys sort identically by code point and by UTF-16 unit; ints/strings/bools/null encode identically.
        return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    parts: list = []
    _enc(o, parts)
    return "".join(parts)


def dumps_bytes(o: Any) -> bytes:
    return dumps(o).encode("utf-8", "surrogatepass")


def sha256_hex(o: Any) -> str:
    return hashlib.sha256(dumps_bytes(o)).hexdigest()


class DuplicateKeys(ValueError):
    pass


def _pairs(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise DuplicateKeys(k)
        d[k] = v
    return d


def _no_const(c):
    raise CanonError(f"non-JSON constant {c}")


def loads_wire(data: bytes | str) -> Any:
    """Parse a wire JSON body losslessly: exact ints, explicit nulls kept, unknown keys kept, duplicates rejected."""
    return json.loads(data, object_pairs_hook=_pairs, parse_constant=_no_const)


def rfc3339(ts: _dt.datetime) -> str:
    if ts.tzinfo is None:
        raise CanonError("naive datetime")
    ts = ts.astimezone(_dt.timezone.utc)
    return ts.isoformat(timespec="microseconds" if ts.microsecond else "seconds").replace("+00:00", "Z")


def to_jsonable(o: Any) -> Any:
    """botocore parsed output (XML/query protocols) -> canonical-ready JSON values."""
    if isinstance(o, dict):
        return {k: to_jsonable(v) for k, v in o.items() if k != "ResponseMetadata"}
    if isinstance(o, (list, tuple)):
        return [to_jsonable(v) for v in o]
    if isinstance(o, _dt.datetime):
        return rfc3339(o)
    if isinstance(o, (bytes, bytearray)):
        return base64.b64encode(bytes(o)).decode("ascii")  # AWS JSON wire encoding for blobs
    if isinstance(o, Decimal):
        return int(o) if o == o.to_integral_value() else float(o)
    return o


def is_canonical(text: str) -> bool:
    try:
        return dumps(loads_wire(text)) == text
    except (ValueError, CanonError):
        return False
