"""Completeness auditor (minimal): the operation ledger rolls up into operation_coverage and collection_attempt rows,
and every account, Region, denied operation or failed detail call that was not read becomes a gap with a reason.
Unscanned is never clean."""
from __future__ import annotations

OP_STATUS = {"denied": "access_denied", "throttled": "throttled", "opted_out": "opt_in_required",
             "not_enabled": "not_enabled", "unavailable": "not_implemented", "invalid": "error", "error": "error",
             "not_found": "ok_empty", "skipped": "skipped"}
ATT_STATUS = {"denied": "access_denied", "throttled": "throttled", "opted_out": "opt_in_required",
              "not_enabled": "not_enabled", "invalid": "error", "error": "error", "not_found": "ok_empty"}
NOISE_KEYS = {"NextToken", "Marker", "NextMarker", "IsTruncated", "MaxResults", "MaxItems", "nextToken"}


def _nonempty(body) -> bool:
    if not isinstance(body, dict):
        return bool(body)
    for k, v in body.items():
        if k in NOISE_KEYS:
            continue
        if v not in (None, [], {}, ""):
            return True
    return False


def _unit_failed(u) -> bool:
    return u.outcome not in ("ok",) and not u.absent


def _truncated(u) -> str | None:
    """Why the engine stopped before the last page of this unit, or None."""
    return u.attempts[-1].get("truncated") if u.attempts else None


def _att_status_for(u) -> str:
    if u.state == "skipped":
        return "skipped"
    if u.outcome == "unavailable":
        code = (u.error_code or "")
        if code in ("EndpointConnectionError", "UnknownService", "UnknownEndpoint", "ConnectTimeoutError"):
            return "region_not_offered"
        return "not_implemented"
    return ATT_STATUS.get(u.outcome, "error")


def audit(scan) -> dict:
    ledger = scan.engine.ledger
    part, org = scan.partition, scan.org_id
    sweep_absent = {getattr(w, "name", None): set(getattr(w, "absent_codes", ()) or ()) for w in scan.sweeps}
    gaps = list(scan.gaps)

    # ---- operation coverage (one row per account x region x service x operation)
    ops: dict[tuple, dict] = {}
    for u in sorted(ledger.values(), key=lambda x: (x.account_id, x.region, x.service, x.operation, x.params)):
        k = (u.account_id, u.region, u.service, u.operation)
        o = ops.setdefault(k, {"calls": 0, "pages": 0, "errors": 0, "first_error_code": None, "outcomes": [],
                               "nonempty": False, "skip_reason": None, "tried": set(), "truncated": None})
        n_att = len(u.attempts) if u.state == "done" else 0
        o["calls"] += n_att
        o["pages"] += int(u.pages or 0) if u.state == "done" else 0
        absent = u.absent or (u.outcome != "ok" and u.error_code in sweep_absent.get(u.collector, ()))   # "cannot list this type"
        fails = [a for a in u.attempts if a.get("outcome") != "ok"
                 and not (absent and a is u.attempts[-1])]
        o["errors"] += len(fails) if u.state == "done" else 0
        if fails and not o["first_error_code"]:
            o["first_error_code"] = fails[0].get("error_code")
        if u.outcome == "denied":
            o["tried"] |= {(a.get("principal"), a.get("error_code")) for a in fails if a.get("outcome") == "denied"}
        if u.state == "skipped":
            o["outcomes"].append("skipped")
            o["skip_reason"] = o["skip_reason"] or u.skip_reason
            o["first_error_code"] = o["first_error_code"] or u.error_code
        elif absent:
            o["outcomes"].append("absent")
        else:
            o["outcomes"].append(u.outcome)
        o["truncated"] = o["truncated"] or _truncated(u)
        if u.outcome == "ok" and _nonempty(u.body if u.body is not None else scan.queue.get_blob(u.body_sha256) if u.body_sha256 else None):
            o["nonempty"] = True
    op_rows = []
    for (a, r, svc, op), o in sorted(ops.items()):
        outs = set(o["outcomes"])
        good = outs & {"ok", "absent"}
        bad = outs - {"ok", "absent", "not_found"}
        if o["truncated"]:
            bad.add("truncated")
        if good and not bad:
            st = "ok" if o["nonempty"] else "ok_empty"
        elif good and bad:
            st = "partial"
        elif not good and bad:
            first = sorted(bad)[0] if len(bad) > 1 else next(iter(bad))
            if "denied" in bad:
                first = "denied"
            st = OP_STATUS.get(first, "error")
        else:
            st = "ok_empty"
        op_rows.append(dict(account_id=a, partition=part, org_id=org, region=r, service=svc, operation=op, status=st,
                            calls=o["calls"], pages=o["pages"], errors=o["errors"],
                            first_error_code=o["first_error_code"], skip_reason=o["skip_reason"]))
        if st == "access_denied" or (st == "partial" and "denied" in outs):
            gaps.append({"kind": "blind_access_denied", "subject": f"{a}|{r}|{svc}:{op}", "account": a, "region": r,
                         "rtype": None, "severity": "minor" if st == "partial" else "major", "call": None,
                         "detail": {"operation": f"{svc}:{op}", "status": st, "error_code": o["first_error_code"],
                                    "principals_tried": [{"principal": p, "error_code": c} for p, c in sorted(o["tried"])],
                                    "meaning": "unknown, not assumed empty"}})
        elif st in ("throttled", "error", "skipped", "not_implemented", "opt_in_required") \
                or (st == "partial" and bad != {"not_enabled"}):
            gaps.append({"kind": "capture_gap", "subject": f"{a}|{r}|{svc}:{op}", "account": a, "region": r,
                         "rtype": None, "severity": "minor", "call": None,
                         "detail": {"operation": f"{svc}:{op}", "status": st, "error_code": o["first_error_code"],
                                    "skip_reason": o["skip_reason"], "truncated": o["truncated"],
                                    "meaning": "unknown, not assumed empty"}})

    # ---- collection attempts (per account x region x collector x type)
    att_rows = []
    by_unit_type: dict[tuple, int] = {}
    partial_items: dict[tuple, int] = {}
    for rec in scan.records.values():
        k = (rec.src_ukey, rec.collector, rec.type)
        by_unit_type[k] = by_unit_type.get(k, 0) + 1
    by_name = {(getattr(c, "name", None) or c.service): c for c in scan.collectors}
    for (acct, region, coll, rtype), a in sorted(scan.attempts.items()):
        sc = getattr(by_name.get(coll), "scopes", None)
        if sc is not None and not (a["root"] or a["detail"]) and (acct, region) not in sc:
            continue                  # Tier B service with no evidence here: it was never asked, so no attempt row (not "empty")
        units = [ledger[k] for k in dict.fromkeys(a["root"] + a["detail"]) if k in ledger]
        roots = [ledger[k] for k in dict.fromkeys(a["root"]) if k in ledger]
        types = {}
        ukeys = set(a["root"]) | set(a["detail"])
        for (uk, c, t), n in by_unit_type.items():
            if uk in ukeys and c == coll:
                types[t] = types.get(t, 0) + n
        types.setdefault(rtype, 0)
        failed_roots = [u for u in roots if _unit_failed(u)]
        calls = sum(len(u.attempts) for u in units if u.state == "done")
        pages = sum(int(u.pages or 0) for u in units if u.state == "done")
        retries = sum(int(x.get("retries") or 0) for u in units for x in u.attempts)
        for t, n in sorted(types.items()):
            err_code = err_msg = skip = None
            off = False
            if roots and len(failed_roots) == len(roots):
                st = _att_status_for(failed_roots[0])
                if st == "ok_empty" and n:
                    st = "ok"
                err_code, err_msg = failed_roots[0].error_code, (failed_roots[0].error_message or "")[:500] or None
                if st == "skipped":
                    skip = {"budget_exhausted": "budget_exhausted", "source_over_budget": "budget_exhausted"}.get(
                        failed_roots[0].skip_reason, "dependency_failed")
            elif failed_roots:
                st = "partial"
                err_code = failed_roots[0].error_code
            else:
                st = "ok" if n else "ok_empty"
                if (n and (a["items_denied"] or a["items_error"])) \
                        or any(_unit_failed(u) and u.outcome not in ("not_found", "not_enabled") for u in units):
                    st = "partial"
            if not roots and not n and getattr(by_name.get(coll), "offered_in", lambda _r: True)(region) is False:
                st, off = "region_not_offered", True     # botocore endpoint data: the service does not exist in this Region
            cut = any(_truncated(u) for u in units)
            if cut and st in ("ok", "ok_empty"):
                st = "partial"
            if a["errors"] and st in ("ok", "ok_empty"):
                st = "partial" if n else "error"
                err_code = err_code or "CollectorError"
                err_msg = err_msg or a["errors"][0][1][:500]
            att_rows.append(dict(account_id=acct, partition=part, org_id=org, region=region, collector=coll,
                                 resource_type=t, status=st, items=n if st not in ("access_denied", "skipped") else None,
                                 pages=pages, calls=calls, truncated=int(cut), retries=retries, items_denied=a["items_denied"],
                                 items_error=a["items_error"], items_absent=a["items_absent"], error_code=err_code,
                                 error_message=err_msg, deny_policy_type=None, deny_policy_arn=None, skip_reason=skip,
                                 accepted_exception=None, started_at=a["started_at"], duration_ms=a.get("duration_ms", 0),
                                 first_call=(units[0].ukey if units else None), last_call=(units[-1].ukey if units else None)))
            if st == "access_denied":
                gaps.append({"kind": "blind_access_denied", "subject": f"{acct}|{region}|{t}", "account": acct,
                             "region": region, "rtype": t, "severity": "major", "call": failed_roots[0].ukey,
                             "detail": {"collector": coll, "error_code": err_code, "meaning": "unknown, not assumed empty"}})
            elif not off and st in ("throttled", "error", "not_implemented", "skipped", "opt_in_required",
                                    "region_not_offered"):      # a connection error: not offered there, or a network fault
                gaps.append({"kind": "capture_gap", "subject": f"{acct}|{region}|{t}", "account": acct, "region": region,
                             "rtype": t, "severity": "major" if st not in ("not_implemented", "region_not_offered") else "minor",
                             "call": failed_roots[0].ukey if failed_roots else None,
                             "detail": {"collector": coll, "status": st, "error_code": err_code}})

    # ---- partial resources
    for uid, rec in sorted(scan.records.items()):
        bad = {role: v for role, v in rec.failed.items() if v[1] != "absent"}
        if bad:
            gaps.append({"kind": "partial_capture", "subject": uid, "account": rec.account, "region": rec.region,
                         "rtype": rec.type, "severity": "minor", "call": sorted(bad.values())[0][0],
                         "detail": {"missing": {r: {"outcome": v[1], "error_code": v[2]} for r, v in sorted(bad.items())}}})

    # ---- accounts and Regions
    for acct in sorted(scan.account_ids):
        info = scan.region_info.get(acct) or {"regions": {}, "skip": "not_scanned_account"}
        reach = scan.planner.reachability(acct) if acct in scan.in_scope else "skipped"
        if acct in scan.in_scope and reach != "ok" and info.get("skip") == "not_scanned_account":
            tried = [{"role_arn": r["role_arn"], "status": r["status"], "error_code": r["error_code"]}
                     for (a, _), r in sorted(scan.planner.paths.items()) if a == acct]
            gaps.append({"kind": "unreachable_account", "subject": acct, "account": acct, "region": None, "rtype": None,
                         "severity": "blocking", "call": None,
                         "detail": {"reachability": reach, "access_paths": tried, "meaning": "unknown, not assumed empty"}})
            att_rows.append(dict(account_id=acct, partition=part, org_id=org, region="*", collector="*", resource_type="*",
                                 status="skipped", items=None, pages=None, calls=None, truncated=0, retries=0,
                                 items_denied=0, items_error=0, items_absent=0, error_code=(tried[0]["error_code"] if tried else None),
                                 error_message=None, deny_policy_type=None, deny_policy_arn=None,
                                 skip_reason="account_unreachable", accepted_exception=None, started_at=None,
                                 duration_ms=None, first_call=None, last_call=None))
            continue
        if acct not in scan.in_scope:
            continue
        scanned = set(scan.regions_for.get(acct, []))
        disabled = sorted(r for r, s in info["regions"].items() if s in ("DISABLED", "DISABLING", "ENABLING") and r not in scanned)
        excluded = sorted(r for r in info["regions"] if r not in scanned and r not in disabled)
        for r in disabled:
            att_rows.append(dict(account_id=acct, partition=part, org_id=org, region=r, collector="*", resource_type="*",
                                 status="region_disabled", items=None, pages=None, calls=None, truncated=0, retries=0,
                                 items_denied=0, items_error=0, items_absent=0, error_code=None, error_message=None,
                                 deny_policy_type=None, deny_policy_arn=None, skip_reason="opt_in_region",
                                 accepted_exception=None, started_at=None, duration_ms=None, first_call=None, last_call=None))
        for r in excluded:
            att_rows.append(dict(account_id=acct, partition=part, org_id=org, region=r, collector="*", resource_type="*",
                                 status="skipped", items=None, pages=None, calls=None, truncated=0, retries=0,
                                 items_denied=0, items_error=0, items_absent=0, error_code=None, error_message=None,
                                 deny_policy_type=None, deny_policy_arn=None, skip_reason="excluded_by_config",
                                 accepted_exception=None, started_at=None, duration_ms=None, first_call=None, last_call=None))
        if disabled or excluded:
            gaps.append({"kind": "region_unscannable", "subject": f"{acct}|*|*", "account": acct, "region": None,
                         "rtype": None, "severity": "major", "call": info.get("ukey"),
                         "detail": {"regions_disabled_blind": disabled, "regions_not_read": excluded,
                                    "reason": "excluded_by_config" if excluded else "opt_in_region",
                                    "region_source": info.get("source"), "meaning": "unknown, not assumed empty"}})

    # dedupe gaps on the primary key (kind, subject): first wins, deterministic order
    seen, out = set(), []
    for g in sorted(gaps, key=lambda g: (g["kind"], g["subject"])):
        k = (g["kind"], g["subject"])
        if k in seen:
            continue
        seen.add(k)
        out.append(g)
    # attempt rows unique on PK
    seen_a, atts = set(), []
    for r in att_rows:
        k = (r["account_id"], r["region"], r["collector"], r["resource_type"])
        if k in seen_a:
            continue
        seen_a.add(k)
        atts.append(r)
    cov = {"operation_coverage": op_rows, "collection_attempt": atts, "gaps": out}
    try:
        return finish(scan, cov)
    except Exception as e:  # noqa: BLE001  (never stop: the minimal audit still seals; the breadth rows are a gap)
        cov["gaps"].append({"kind": "capture_gap", "subject": "audit:breadth", "account": None, "region": None, "rtype": None,
                            "severity": "major", "call": None, "detail": {"error": repr(e)[:500],
                                                                          "meaning": "reconciliation and coverage unknown"}})
        return cov


def finish(scan, cov: dict) -> dict:
    """The breadth rows on top of the minimal audit: reconciliation, source capability and observations, cost signal, gaps for
    what the sweeps saw and nobody stored, the six denominators, the coverage score and the settings coverage."""
    import json
    from .coverage import denominators, score, settings
    from .reconcile import reconcile
    rc = reconcile(scan, cov["collection_attempt"])
    known = {(g["kind"], g["subject"]) for g in cov["gaps"]}
    cov["gaps"] += [g for g in rc.pop("gaps") if (g["kind"], g["subject"]) not in known]
    cov.update(rc)
    settings(scan)
    rot = getattr(scan, "rotation", None) or {}
    cov["meta"] = {"coverage": {"denominators": denominators(scan, cov, cov["reconciliation"]), "score": score(cov)}}
    if rot.get("cycle"):
        cov["meta"]["longtail_rotation"] = {k: rot[k] for k in ("cycle", "next", "promoted", "not_yet") if k in rot}
    return cov
