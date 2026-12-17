"""Prototype of cloudmap/deploy/scp_preflight.py on a minimal three-valued SCP/RCP layer evaluator.

Semantics (AWS Organizations): an action is allowed for a member principal only if EVERY level of the chain
(root, each OU, the account) has an Allow that matches, and NO level has a matching Deny.
Three values: True (applies), False (does not apply), None (unknown -> CONDITIONAL).
Bitset optimisation: each statement's Action/NotAction is compiled once against the action universe into an int.
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
from dataclasses import dataclass

ALLOW, DENY, CONDITIONAL = "ALLOW", "DENY", "CONDITIONAL"


def _as_list(v):
    return v if isinstance(v, list) else [v]


def _match_str(op: str, actual, expected) -> bool:
    exp = [str(e) for e in _as_list(expected)]
    a = str(actual)
    if op in ("StringEquals", "ArnEquals"):
        return a in exp
    if op == "StringEqualsIgnoreCase":
        return a.lower() in [e.lower() for e in exp]
    if op in ("StringLike", "ArnLike"):
        return any(fnmatch.fnmatchcase(a, e) for e in exp)
    if op == "Bool":
        return a.lower() in [e.lower() for e in exp]
    raise KeyError(op)


_NEG = {"StringNotEquals": "StringEquals", "StringNotLike": "StringLike", "ArnNotEquals": "ArnEquals",
        "ArnNotLike": "ArnLike", "StringNotEqualsIgnoreCase": "StringEqualsIgnoreCase"}


def eval_condition_block(cond: dict, ctx: dict) -> bool | None:
    """AND over operators and keys. ctx maps key(lowercase) -> value | list | UNKNOWN sentinel (missing => absent)."""
    result: bool | None = True
    for raw_op, kv in (cond or {}).items():
        qualifier, _, op = raw_op.rpartition(":")
        if_exists = op.endswith("IfExists")
        op = op[:-8] if if_exists else op
        for key, expected in kv.items():
            k = key.lower()
            present = k in ctx
            actual = ctx.get(k)
            if actual is UNKNOWN:
                r = None
            elif op == "Null":
                r = (not present) == (str(_as_list(expected)[0]).lower() == "true")
            elif not present:
                # IAM: an absent key fails positive operators and satisfies negated ones; ...IfExists -> true;
                # ForAllValues over an absent/empty key -> true; ForAnyValue -> false.
                r = True if if_exists else (op in _NEG)
                if qualifier == "ForAllValues":
                    r = True
                elif qualifier == "ForAnyValue" and not if_exists:
                    r = False
            else:
                vals = _as_list(actual)
                base = _NEG.get(op, op)
                try:
                    hits = [_match_str(base, v, expected) for v in vals]
                except KeyError:
                    r = None
                else:
                    if qualifier == "ForAllValues":
                        r = all(hits)
                    else:
                        r = any(hits)
                    if op in _NEG and r is not None:
                        r = not r
            if r is False:
                return False
            if r is None:
                result = None
    return result


class _Unknown:
    def __repr__(self):
        return "UNKNOWN"


UNKNOWN = _Unknown()


@dataclass
class CompiledStatement:
    effect: str
    action_bits: int
    not_action: bool
    resource_any: bool
    condition: dict
    sid: str
    policy_id: str


def compile_policy(policy_id: str, doc: dict, universe: list[str]) -> list[CompiledStatement]:
    out = []
    lowered = [u.lower() for u in universe]
    for st in _as_list(doc["Statement"]):
        not_action = "NotAction" in st
        pats = [p.lower() for p in _as_list(st.get("NotAction") if not_action else st.get("Action", []))]
        bits = 0
        for i, u in enumerate(lowered):
            if any(fnmatch.fnmatchcase(u, p) for p in pats):
                bits |= 1 << i
        res = _as_list(st.get("Resource", "*"))
        out.append(CompiledStatement(st["Effect"], bits, not_action, res == ["*"] or "NotResource" in st,
                                     st.get("Condition", {}), st.get("Sid", ""), policy_id))
    return out


def evaluate_chain(levels: list[list[CompiledStatement]], ctx: dict, nbits: int):
    """Return (allow_bits, deny_bits, cond_bits, evidence) for all actions at once under one request context."""
    full = (1 << nbits) - 1
    deny_bits = 0
    cond_bits = 0
    allowed_everywhere = full
    allowed_unknown = 0
    evidence = {}
    for level in levels:
        lvl_allow = 0
        lvl_allow_unknown = 0
        for st in level:
            mask = (full & ~st.action_bits) if st.not_action else st.action_bits
            if not mask:
                continue
            c = eval_condition_block(st.condition, ctx)
            if c is False:
                continue
            if st.effect == "Deny":
                if not st.resource_any:
                    cond_bits |= mask
                elif c is True:
                    deny_bits |= mask
                    evidence.setdefault("deny", []).append((st.policy_id, st.sid))
                else:
                    cond_bits |= mask
            else:
                if c is True and st.resource_any:
                    lvl_allow |= mask
                else:
                    lvl_allow_unknown |= mask
        allowed_unknown |= (lvl_allow_unknown & ~lvl_allow)
        allowed_everywhere &= (lvl_allow | lvl_allow_unknown)
    implicit_deny = full & ~allowed_everywhere
    deny_bits |= implicit_deny
    cond_bits |= allowed_unknown
    cond_bits &= ~deny_bits
    allow_bits = full & ~deny_bits & ~cond_bits
    return allow_bits, deny_bits, cond_bits, evidence


def chain_key(levels_ids: list[list[str]], referenced_values: dict) -> str:
    blob = json.dumps([levels_ids, sorted(referenced_values.items())], sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()[:16]


def region_matrix(levels, universe, regional_actions_idx, regions, base_ctx):
    """For each region: classify the scanner's regional action set as ALLOW / PARTIAL / DENY / CONDITIONAL."""
    nbits = len(universe)
    reg_mask = 0
    for i in regional_actions_idx:
        reg_mask |= 1 << i
    out = {}
    for r in regions:
        ctx = dict(base_ctx)
        ctx["aws:requestedregion"] = r
        a, d, c, ev = evaluate_chain(levels, ctx, nbits)
        a &= reg_mask
        d &= reg_mask
        c &= reg_mask
        if d == reg_mask:
            verdict = DENY
        elif a == reg_mask:
            verdict = ALLOW
        elif d and not c:
            verdict = "PARTIAL"
        else:
            verdict = CONDITIONAL if c else "PARTIAL"
        denied = [universe[i] for i in range(nbits) if d >> i & 1]
        out[r] = {"verdict": verdict, "denied": len(denied), "allowed": bin(a).count("1"),
                  "conditional": bin(c).count("1"), "still_allowed_examples":
                      [universe[i] for i in range(nbits) if a >> i & 1][:4], "deny_evidence": ev.get("deny", [])[:2]}
    return out
