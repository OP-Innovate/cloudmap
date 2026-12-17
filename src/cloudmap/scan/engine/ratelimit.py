"""Token buckets per (account, region, service), adapted on throttling; circuit breaker per
(principal, account, region, service).

W1 concurrency caps: Organizations is one org-wide API (every call lands on the management account or the delegated
admin), so all its calls share ONE bucket at half the seed rate whatever the number of workers; sts:AssumeRole is
capped at 50/s across the whole scan (`ASSUME_LIMIT`, used by sessions.SessionFactory.assume)."""
from __future__ import annotations

import threading
import time

# seeded rates (calls/second) where AWS publishes limits or practice shows them; default otherwise
SEED_RATES = {"ec2": 20.0, "iam": 10.0, "organizations": 4.0, "sts": 10.0, "s3": 20.0, "route53": 4.0,
              "cloudtrail": 5.0, "kms": 20.0, "rds": 10.0, "elbv2": 10.0, "sso-admin": 10.0, "guardduty": 10.0,
              "lambda": 10.0, "sso": 5.0, "account": 5.0}
DEFAULT_RATE = 10.0
# services whose quota is org-wide: one bucket for the whole scan, at this fraction of the seed rate
ORG_WIDE = {"organizations": 0.5}
ASSUME_ROLE_RATE = 50.0        # sts:AssumeRole across the scan (calls/second)


class TokenBucket:
    def __init__(self, rate: float, burst: float | None = None, clock=time.monotonic, sleep=time.sleep):
        self.rate = self.base_rate = float(rate)
        self.burst = float(burst if burst is not None else max(1.0, rate * 2))
        self.tokens = self.burst
        self.t = clock()
        self.clock, self.sleep = clock, sleep
        self.lock = threading.Lock()
        self.throttles = 0

    def _refill(self):
        now = self.clock()
        self.tokens = min(self.burst, self.tokens + (now - self.t) * self.rate)
        self.t = now

    def acquire(self) -> float:
        """Take one token, sleeping as needed; returns seconds waited."""
        waited = 0.0
        while True:
            with self.lock:
                self._refill()
                if self.tokens >= 1.0:
                    self.tokens -= 1.0
                    return waited
                need = (1.0 - self.tokens) / self.rate
            self.sleep(need)
            waited += need

    def on_throttle(self):
        with self.lock:
            self.throttles += 1
            self.rate = max(0.5, self.rate / 2)
            self.tokens = 0.0

    def on_success(self):
        with self.lock:
            if self.rate < self.base_rate:
                self.rate = min(self.base_rate, self.rate * 1.05 + 0.05)


class RateLimiter:
    def __init__(self, scale: float = 1.0, rates: dict | None = None):
        self.scale = scale
        self.rates = dict(SEED_RATES, **(rates or {}))
        self.buckets: dict[tuple, TokenBucket] = {}
        self.lock = threading.Lock()

    def bucket(self, account: str, region: str, service: str) -> TokenBucket:
        frac = ORG_WIDE.get(service)
        k = ("*", "*", service) if frac else (account, region, service)
        with self.lock:
            b = self.buckets.get(k)
            if b is None:
                b = self.buckets[k] = TokenBucket(self.rates.get(service, DEFAULT_RATE) * self.scale * (frac or 1.0))
            return b


# sts:AssumeRole across the whole scan (every provider's open() goes through SessionFactory.assume)
ASSUME_LIMIT = TokenBucket(ASSUME_ROLE_RATE)


class CircuitBreaker:
    """Opens for a key after `threshold` consecutive hopeless outcomes (unavailable / not_enabled / opted_out /
    error), or at once for outcomes that hold for the whole (account, region, service) (opted_out). Open keys
    short-circuit later calls, which are still recorded as skipped."""
    HOPELESS = {"unavailable", "opted_out", "error"}
    IMMEDIATE = {"opted_out"}

    def __init__(self, threshold: int = 4):
        self.threshold = threshold
        self.fails: dict[tuple, int] = {}
        self.open: dict[tuple, tuple[str, str]] = {}
        self.lock = threading.Lock()

    def is_open(self, key) -> tuple[str, str] | None:
        with self.lock:
            return self.open.get(key)

    def open_now(self, key, outcome: str, code: str = "") -> None:
        with self.lock:
            self.open[key] = (outcome, code)

    def record(self, key, outcome: str, code: str = "") -> None:
        with self.lock:
            if outcome in self.IMMEDIATE:
                self.open[key] = (outcome, code)
            elif outcome in self.HOPELESS:
                n = self.fails.get(key, 0) + 1
                self.fails[key] = n
                if n >= self.threshold:
                    self.open[key] = (outcome, code)
            else:
                self.fails[key] = 0
