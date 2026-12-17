"""Interval engine over IPv4/IPv6 space (prototype of cloudmap/map/recon/ipspace.py).

Stdlib only (ipaddress, bisect). Never calls ipaddress.is_private / is_global:
their results changed in CPython 3.12.4 / 3.13 (CVE-2024-4032), which would make
labels differ across the supported 3.12-3.15 range. The special-purpose registry
is shipped as data instead.
"""
from __future__ import annotations

import bisect
import ipaddress
from dataclasses import dataclass

V4_MAX = (1 << 32) - 1
V6_MAX = (1 << 128) - 1


@dataclass(frozen=True, slots=True)
class Net:
    family: int          # 4 or 6
    start: int
    end: int             # inclusive
    prefixlen: int
    canonical: str       # e.g. "10.0.0.0/8"
    noncanonical: bool   # host bits were set in the source text
    single: bool         # /32 or /128

    @property
    def size(self) -> int:
        return self.end - self.start + 1


class NetParseError(ValueError):
    pass


def parse_net(text: str) -> Net:
    """Parse an IP or CIDR the way IAM/EC2 accept them; host bits allowed.

    IPv4-mapped IPv6 (::ffff:a.b.c.d[/n>=96]) folds to IPv4 so one address has
    one identity. A bare IP becomes /32 or /128 (IAM's documented default).
    """
    if not isinstance(text, str) or len(text) > 64:
        raise NetParseError("not an address")
    raw = text.strip()
    try:
        net = ipaddress.ip_network(raw, strict=False)
    except ValueError as e:
        raise NetParseError(str(e)) from None
    noncanonical = "/" in raw and str(net) != raw.lower()
    if net.version == 6 and net.network_address.ipv4_mapped is not None and net.prefixlen >= 96:
        v4 = ipaddress.ip_network(
            f"{net.network_address.ipv4_mapped}/{net.prefixlen - 96}", strict=False)
        net = v4
    start = int(net.network_address)
    end = int(net.broadcast_address)
    return Net(net.version, start, end, net.prefixlen, str(net), noncanonical,
               net.num_addresses == 1)


class IntervalIndex:
    """Elementary-interval partition with label sets.

    add(): O(1). freeze(): O(N log N) for N ranges (sort 2N endpoints, sweep).
    at(): O(log S) point query. overlap(): O(log S + k) for k segments hit.
    Labels are small ints into a side table owned by the caller.
    """

    def __init__(self) -> None:
        self._pending = {4: [], 6: []}
        self._starts = {4: [], 6: []}
        self._ends = {4: [], 6: []}
        self._labels = {4: [], 6: []}
        self._frozen = False

    def add(self, family: int, start: int, end: int, label: int) -> None:
        assert not self._frozen
        self._pending[family].append((start, end, label))

    def add_net(self, net: Net, label: int) -> None:
        self.add(net.family, net.start, net.end, label)

    def freeze(self) -> None:
        for fam in (4, 6):
            events = []
            for s, e, lab in self._pending[fam]:
                events.append((s, 1, lab))
                events.append((e + 1, -1, lab))
            events.sort(key=lambda t: (t[0], t[1]))
            active: dict[int, int] = {}
            starts, ends, labels = [], [], []
            prev = None
            i = 0
            n = len(events)
            while i < n:
                pos = events[i][0]
                if prev is not None and active and pos > prev:
                    starts.append(prev)
                    ends.append(pos - 1)
                    labels.append(tuple(sorted(active)))
                while i < n and events[i][0] == pos:
                    _, d, lab = events[i]
                    c = active.get(lab, 0) + d
                    if c:
                        active[lab] = c
                    else:
                        active.pop(lab, None)
                    i += 1
                prev = pos
            self._starts[fam], self._ends[fam], self._labels[fam] = starts, ends, labels
            self._pending[fam] = []
        self._frozen = True

    def at(self, family: int, addr: int) -> tuple[int, ...]:
        starts = self._starts[family]
        i = bisect.bisect_right(starts, addr) - 1
        if i >= 0 and addr <= self._ends[family][i]:
            return self._labels[family][i]
        return ()

    def overlap(self, family: int, start: int, end: int):
        """Yield (seg_start, seg_end, labels) clipped to [start, end], including
        unlabeled gaps as labels=() so callers can count unidentified space."""
        starts, ends, labels = self._starts[family], self._ends[family], self._labels[family]
        i = max(bisect.bisect_right(starts, start) - 1, 0)
        cur = start
        while i < len(starts) and starts[i] <= end:
            s, e = starts[i], ends[i]
            if e < cur:
                i += 1
                continue
            if s > cur:
                yield (cur, s - 1, ())
                cur = s
            seg_end = min(e, end)
            yield (cur, seg_end, labels[i])
            cur = seg_end + 1
            if cur > end:
                return
            i += 1
        if cur <= end:
            yield (cur, end, ())

    def segment_count(self) -> int:
        return len(self._starts[4]) + len(self._starts[6])


def subtract_intervals(base: list[tuple[int, int]], minus: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Sorted, non-overlapping interval difference; O((a+b) log(a+b))."""
    base = merge_intervals(base)
    minus = merge_intervals(minus)
    out, j = [], 0
    for s, e in base:
        cur = s
        while j < len(minus) and minus[j][1] < cur:
            j += 1
        k = j
        while k < len(minus) and minus[k][0] <= e:
            ms, me = minus[k]
            if ms > cur:
                out.append((cur, ms - 1))
            cur = max(cur, me + 1)
            if cur > e:
                break
            k += 1
        if cur <= e:
            out.append((cur, e))
    return out


def merge_intervals(iv: list[tuple[int, int]]) -> list[tuple[int, int]]:
    iv = sorted(iv)
    out: list[tuple[int, int]] = []
    for s, e in iv:
        if out and s <= out[-1][1] + 1:
            if e > out[-1][1]:
                out[-1] = (out[-1][0], e)
        else:
            out.append((s, e))
    return out


def int_to_hex(family: int, value: int) -> str:
    """Fixed-width hex so TEXT columns sort numerically in SQLite (no 128-bit ints)."""
    return format(value, "08x" if family == 4 else "032x")
