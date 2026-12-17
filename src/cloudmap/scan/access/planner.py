"""The access planner: reach map (principal x account via sts:GetCallerIdentity), ranking, per-call fallback on
AccessDenied with a deny cache per (principal, service:action, account), and access_path rows as the report."""
from __future__ import annotations

import threading

from .base import AccessFailure, classify_assume_error
from ..engine.sessions import session_policy_sha256, utcnow


class Planner:
    def __init__(self, factory, principals=(), partition: str = "aws"):
        self.factory = factory
        self.partition = partition
        self.principals = list(principals)
        self.lock = threading.RLock()
        self.reach_map: dict[str, list] = {}          # account -> [(principal, session)] in rank order
        self.failures: dict[tuple, AccessFailure] = {}  # (account, principal id) -> failure
        self.deny: dict[tuple, str] = {}              # (principal id, service:op, account) -> error code
        self.paths: dict[tuple, dict] = {}            # (account, role_arn) -> access_path row
        self.used: dict[tuple, int] = {}              # (account, principal id) -> successful calls
        self.dropped: dict[tuple, dict] = {}          # (account, principal id) -> why it left the reach map (renewal)
        self._reach_locks: dict[tuple, threading.Lock] = {}   # one reach computation per (account, bootstrap)

    def add(self, *ps) -> None:
        with self.lock:
            self.principals.extend(ps)

    def ranked(self, collect_only: bool = True):
        ps = [p for p in self.principals if p.collect or not collect_only]
        return sorted(ps, key=lambda p: (p.rank, p.id))

    # ---- reach
    def reach(self, account: str, include_bootstrap: bool = False) -> list:
        key = (account, include_bootstrap)
        with self.lock:
            if key in self.reach_map:
                return self.reach_map[key]
            klock = self._reach_locks.setdefault(key, threading.Lock())
        with klock:                       # parallel workers: the first computes, the others wait for its answer
            with self.lock:
                if key in self.reach_map:
                    return self.reach_map[key]
            return self._reach(account, include_bootstrap, key)

    def _reach(self, account: str, include_bootstrap: bool, key: tuple) -> list:
        ok = []
        for p in self.ranked(collect_only=not include_bootstrap):
            if p.hint(account) is False:
                continue
            row = self._path_row(account, p)
            row["first_attempt_at"] = row["first_attempt_at"] or utcnow()
            try:
                s = p.open(account, self.factory)
                sts = self.factory.client(s, p.id, "sts", self.factory.global_region(), account=account)
                ident = sts.get_caller_identity()
                if ident.get("Account") != account:
                    raise AccessFailure("error", "TrustMismatch",
                                        f"credentials resolved to account {ident.get('Account')}, expected {account}")
                ok.append((p, s))
                row.update(status="ok", reason=None, error_code=None, error_message=None, assumed_at=utcnow())
                row["assumed_n"] += 1
            except Exception as e:  # noqa: BLE001
                f = classify_assume_error(e)
                with self.lock:
                    self.failures[(account, p.id)] = f
                if f.status == "not_attempted":
                    with self.lock:
                        self.paths.pop((account, p.role_arn(account)), None)
                    continue
                row.update(status=f.status if f.status in ("ok", "denied", "no_role", "trust_mismatch", "expired",
                                                             "throttled", "error", "not_attempted", "skipped") else "error",
                           reason=f.reason if f.status != "ok" else None, error_code=f.code,
                           error_message=(f.message or "")[:500])
                if row["status"] == "skipped" and not (row["reason"] or "").startswith("skipped_"):
                    row["reason"] = None
                if row["status"] not in ("skipped",) and row["reason"] and row["reason"].startswith("skipped_"):
                    row["reason"] = None
                if row["status"] == "denied":
                    row["deny_policy_type"] = "role trust" if f.reason == "role_trust_denies" else None
        with self.lock:
            self.reach_map[key] = ok
        return ok

    def _path_row(self, account: str, p) -> dict:
        arn = p.role_arn(account)
        k = (account, arn)
        with self.lock:
            row = self.paths.get(k)
            if row is None:
                row = self.paths[k] = {
                    "account_id": account, "role_arn": arn, "hop": p.hop(), "method": p.method, "status": "not_attempted",
                    "reason": None, "error_code": None, "error_message": None, "deny_policy_type": None,
                    "sts_region": self.factory.global_region(), "session_name": self.factory.scan_tag,
                    "session_policy_sha256": None if p.client_side_only or p.kind in ("caller", "ambient", "profile")
                    else session_policy_sha256(self.partition),
                    "first_attempt_at": None, "assumed_at": None, "assumed_n": 0, "principal": p.id,
                    "client_side_only": p.client_side_only}
            return row

    def mark_skipped(self, account: str, reason: str) -> None:
        with self.lock:
            self.paths[(account, "")] = {
                "account_id": account, "role_arn": "", "hop": 2, "method": "none", "status": "skipped", "reason": reason,
                "error_code": None, "error_message": None, "deny_policy_type": None, "sts_region": None,
                "session_name": None, "session_policy_sha256": None, "first_attempt_at": None, "assumed_at": None,
                "assumed_n": 0, "principal": None, "client_side_only": False}

    def drop(self, account: str, principal_id: str, code: str, message: str = "", reason: str = "session_renewal_failed") -> bool:
        """Take a principal out of an account's reach (its session could not be renewed): the remaining calls go to the
        next principal in rank order, or find none left. Returns True the first time."""
        with self.lock:
            if (account, principal_id) in self.dropped:
                return False
            self.dropped[(account, principal_id)] = {"code": code, "message": (message or "")[:300], "reason": reason}
            for key in ((account, False), (account, True)):
                if key in self.reach_map:
                    self.reach_map[key] = [(p, s) for p, s in self.reach_map[key] if p.id != principal_id]
            return True

    def dropped_in(self, account: str) -> list[tuple[str, dict]]:
        with self.lock:
            return sorted((pid, d) for (a, pid), d in self.dropped.items() if a == account)

    # ---- per call
    def candidates(self, account: str, service: str, op: str, include_bootstrap: bool = False) -> list:
        reached = self.reach(account, include_bootstrap)
        with self.lock:
            return [(p, s) for p, s in reached if (p.id, f"{service}:{op}", account) not in self.deny]

    def record_deny(self, principal, service: str, op: str, account: str, code: str | None) -> None:
        pid = principal if isinstance(principal, str) else principal.id
        with self.lock:
            self.deny[(pid, f"{service}:{op}", account)] = code or "AccessDenied"

    def deny_code(self, account: str, service: str, op: str) -> str | None:
        with self.lock:
            for (pid, act, acct), code in sorted(self.deny.items()):
                if acct == account and act == f"{service}:{op}":
                    return code
        return None

    def tried(self, account: str, service: str, op: str) -> list:
        """Principals tried and their deny codes (for gap explanations)."""
        with self.lock:
            return sorted((pid, code) for (pid, act, acct), code in self.deny.items()
                          if acct == account and act == f"{service}:{op}")

    def reachability(self, account: str) -> str:
        if self.reach(account):
            return "ok"
        sts = [r["status"] for (a, _), r in sorted(self.paths.items()) if a == account]
        with self.lock:
            renewed_out = any(a == account for (a, _) in self.dropped)
        if renewed_out:
            return "ok"           # reached, then its session(s) could not be renewed: reached, with gaps after that
        if "denied" in sts:
            return "denied"
        if "no_role" in sts:
            return "no_role"
        if "trust_mismatch" in sts:
            return "trust_mismatch"
        if not sts:
            return "not_attempted"
        if all(s == "skipped" for s in sts):
            return "skipped"
        return "error"

    def report(self) -> dict:
        """Reach matrix and deny cache: an access report in its own right."""
        with self.lock:
            return {"reach": {a: [p.id for p, _ in v] for (a, inc), v in sorted(self.reach_map.items()) if not inc},
                    "denies": [{"principal": p, "action": act, "account": a, "code": c}
                               for (p, act, a), c in sorted(self.deny.items())]}
