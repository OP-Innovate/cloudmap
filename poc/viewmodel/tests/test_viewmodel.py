#!/usr/bin/env python3
"""View-model tests. Writes only to WORK (default: <scratchpad>/vmtest, override with VM_WORK).

    python3 POC/viewmodel/tests/test_viewmodel.py [--no-browser]

1. build from inventory/sample.cmap.sqlite and inventory/current.cmap.sqlite (with and without ip-ranges)
2. determinism: two builds byte-identical
3. JSON Schema validation (SP/motoenv/bin/python + jsonschema)
4. generator --check, and render with --views stack3d,explorer,matrix
5. no hard-coded sample ids leak: build_view/rules/resolver source contains no sample account ids or names
6. comparison with POC/sample/view.json (coverage table)
7. Playwright: the data-driven POC/tests/{stack3d_test,explorer_test,matrix.spec}.js (output to WORK) and shell_test.js
   (via a path-redirected copy: it otherwise writes POC/out and POC/tests/out) on every input: the hand-written
   POC/sample/view.json, the views built from inventory/sample and inventory/current, and a view built from the
   scanner's real moto scan when one exists (SP/core_tmp/e2e/a.cmap.sqlite, or VM_SCAN=path).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
VM = HERE.parent
POC = VM.parent
SP = Path(os.environ.get("CMAP_TOOLCHAIN", str(POC.parent)))  # holds motoenv/, bin/terraform, build/terraform-repro/
WORK = Path(os.environ.get("VM_WORK", SP / "vmtest"))
WORK.mkdir(parents=True, exist_ok=True)
VENV = SP / "motoenv" / "bin" / "python"
IPR = SP / "dl" / "aws" / "ip-ranges.json"
results = []


def check(name, cond, extra=""):
    results.append((bool(cond), name, extra))
    print(("PASS " if cond else "FAIL ") + name + (f" :: {extra}" if extra and not cond else ""))


def run(cmd, timeout=600, **kw):
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True, timeout=timeout, **kw)


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def build(inv, out, ipr=True):
    cmd = [sys.executable, VM / "build_view.py", "--inventory", inv, "-o", out] + (["--ip-ranges", IPR] if ipr and IPR.exists() else [])
    r = run(cmd)
    check(f"build {Path(inv).name}{' +ip-ranges' if ipr else ''}", r.returncode == 0, r.stderr[-800:])
    return r.returncode == 0


def main():
    browser = "--no-browser" not in sys.argv
    views = {}
    scan = Path(os.environ.get("VM_SCAN", SP / "core_tmp" / "e2e" / "a.cmap.sqlite"))
    for inv in ("sample", "current"):
        src = POC / "inventory" / f"{inv}.cmap.sqlite"
        a, b = WORK / f"{inv}.view.json", WORK / f"{inv}.again.view.json"
        if build(src, a) and build(src, b):
            check(f"determinism {inv}: byte-identical", sha(a) == sha(b))
            views[inv] = a
        c = WORK / f"{inv}.noipr.view.json"
        build(src, c, ipr=False)
        views[inv + "-noipr"] = c
    if scan.exists():
        a, b = WORK / "scan.view.json", WORK / "scan.again.view.json"
        if build(scan, a) and build(scan, b):
            check("determinism scan: byte-identical", sha(a) == sha(b))
            views["scan"] = a
    views["hand"] = POC / "sample" / "view.json"
    for name, p in sorted(views.items()):
        if VENV.exists():
            r = run([VENV, "-c", "import json,sys,jsonschema;s=json.load(open(sys.argv[1]));v=json.load(open(sys.argv[2]));"
                     "e=list(jsonschema.Draft202012Validator(s).iter_errors(v));print(len(e));[print(x.json_path,x.message[:150]) for x in e[:5]]",
                     POC / "schema" / "cmap-view-1.schema.json", p])
            check(f"schema {name}", r.returncode == 0 and r.stdout.strip().splitlines()[0] == "0", r.stdout + r.stderr[-300:])
        r = run([sys.executable, POC / "generator" / "cloudmap_map.py", "--from", p, "--check"])
        check(f"generator --check {name}", r.returncode == 0, r.stdout + r.stderr)
        html = WORK / f"{name}.html"
        r = run([sys.executable, POC / "generator" / "cloudmap_map.py", "--from", p, "--views", "stack3d,explorer,matrix", "-o", html])
        check(f"render {name}", r.returncode == 0 and html.exists(), r.stderr)
    # no sample facts in the builder source
    src = "\n".join((VM / f).read_text() for f in ("build_view.py", "facts.py", "rules.py", "resolver.py", "catalog.py", "policy.py"))
    leaks = [w for w in ("111100000000", "2222000000", "o-a1b2", "Northwind", "999988887777", "artifacts", "ci-deploy", "contractors",
                         "3.120.0.10", "vpce-0a1b", "hq-datacenter", "18.200") if w in src]
    check("no sample-org facts hard-coded in the builder", not leaks, ", ".join(leaks))
    # comparison
    if "sample" in views:
        r = run([sys.executable, HERE / "compare_sample.py", views["sample"], "--json", WORK / "compare.json"])
        print(r.stdout)
        rep = json.loads((WORK / "compare.json").read_text())["report"]
        check("all sample findings derived", not rep["findings"]["missing"], rep["findings"]["missing"])
        check("all sample paths derived", not rep["paths"]["missing"], rep["paths"]["missing"])
        check("all sample nodes matched", not rep["nodes"]["missing"], rep["nodes"]["missing"])
        check("all sample decisions derived", not rep["decisions"]["missing"], rep["decisions"]["missing"])
    if not browser:
        return summary()
    shots = WORK / "shots"
    shots.mkdir(exist_ok=True)
    labels = [x for x in ("hand", "sample", "current", "scan") if x in views]
    for label in labels:
        html = WORK / f"{label}.html"
        for t in ("stack3d_test.js", "explorer_test.js", "matrix.spec.js"):
            sd = shots / label / t.split(".")[0]
            sd.mkdir(parents=True, exist_ok=True)
            r = run(["node", POC / "tests" / t, html, sd], timeout=900, cwd=POC / "tests")
            out = r.stdout + r.stderr
            fails = [l for l in out.splitlines() if l.startswith("FAIL")]
            npass = len([l for l in out.splitlines() if l.startswith("PASS")])
            crashed = "TimeoutError" in out or ("Error" in out and not fails and r.returncode != 0)
            reason = "; ".join(fails[:6]) or (re.findall(r"waiting for locator\('([^']+)'\)", out) or [out[-200:]])[0]
            check(f"playwright {t} [{label}] ({npass} pass, {len(fails)} fail{', stopped early' if crashed else ''})",
                  not fails and not crashed and r.returncode == 0, reason)
    # shell_test.js, path-redirected copy
    st = (POC / "tests" / "shell_test.js").read_text()
    so = WORK / "shell_out"
    so.mkdir(exist_ok=True)
    st = st.replace("const POC = path.resolve(__dirname, '..');", f"const POC = {json.dumps(str(POC))};")
    st = st.replace("const OUT = path.join(__dirname, 'out');", f"const OUT = {json.dumps(str(so))};")
    st = st.replace("const STUBS = path.join(__dirname, 'stubs');", f"const STUBS = {json.dumps(str(POC / 'tests' / 'stubs'))};")
    st = st.replace("const FIXTURE = path.join(__dirname, 'fixtures', 'tiny.view.json');",
                    f"const FIXTURE = {json.dumps(str(POC / 'tests' / 'fixtures' / 'tiny.view.json'))};")
    st = st.replace("path.join(POC, 'out', 'cloudmap-map.html')", f"{json.dumps(str(so / 'real.html'))}")
    for label in labels:
        sl = st.replace("const SAMPLE = path.join(POC, 'sample', 'view.json');", f"const SAMPLE = {json.dumps(str(views[label]))};")
        (WORK / f"shell_test_{label}.js").write_text(sl)
        r = run(["node", WORK / f"shell_test_{label}.js", "--real"], timeout=900, cwd=POC / "tests")
        out = r.stdout + r.stderr
        fails = [l for l in out.splitlines() if l.startswith("FAIL")]
        npass = len([l for l in out.splitlines() if l.startswith("PASS")])
        check(f"playwright shell_test.js [{label}] ({npass} pass, {len(fails)} fail)", not fails and r.returncode == 0,
              "; ".join(fails[:6]) or out[-300:])
    return summary()


def summary():
    bad = [r for r in results if not r[0]]
    print(f"\n{len(results) - len(bad)} passed, {len(bad)} failed")
    (WORK / "results.json").write_text(json.dumps([{"ok": a, "name": b, "detail": str(c)} for a, b, c in results], indent=1))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
