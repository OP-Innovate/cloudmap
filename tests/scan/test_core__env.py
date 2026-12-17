"""Shared safety prologue for test_core_* / test_e2e_* (no tests here). Import FIRST.

Fake credentials, every AWS config path blanked, IMDS off, CMAP_OFFLINE=1, a fixed fingerprint key; never ~/.aws."""
from __future__ import annotations

import os
import sys
from pathlib import Path

SAFE_ENV = {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_SESSION_TOKEN": "testing",
            "AWS_CONFIG_FILE": "/dev/null", "AWS_SHARED_CREDENTIALS_FILE": "/dev/null",
            "AWS_EC2_METADATA_DISABLED": "true", "AWS_DEFAULT_REGION": "us-east-1", "CMAP_OFFLINE": "1",
            "CMAP_FP_KEY": "cmap-test-fp-key", "CMAP_BACKOFF": "0.001", "MOTO_IAM_LOAD_MANAGED_POLICIES": "true"}
# default work DBs (no --work) go under the toolchain's scratch area, never ~/.cache, during tests
SAFE_ENV["CMAP_WORK_DIR"] = str(Path(os.environ.get("CMAP_TOOLCHAIN", str(Path.home() / ".venvs" / "cloudmap-toolchain")))
                                / "core_tmp" / "work")
for _k, _v in SAFE_ENV.items():
    os.environ[_k] = _v
for _k in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "CMAP_CHAOS", "CMAP_CHAOS_KILL_AFTER", "CMAP_TEST_HOOKS"):
    os.environ.pop(_k, None)

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
SRC = REPO / "src"
SCANNER = SRC  # import root of cloudmap.scan (PYTHONPATH and cwd for scanner subprocesses)
POC = REPO / "poc"  # frozen reference: sample inventory, tfgen, viewmodel, generator
SP = Path(os.environ.get("CMAP_TOOLCHAIN", str(Path.home() / ".venvs" / "cloudmap-toolchain")))  # motoenv/, bin/terraform, build/terraform-repro/
for p in (str(HERE), str(SRC), str(SRC / "cloudmap" / "inventory")):
    if p not in sys.path:
        sys.path.insert(0, p)

PY = str(SP / "motoenv" / "bin" / "python")


def scratch(name: str, clean: bool = True) -> Path:
    import shutil
    d = SP / "core_tmp" / f"run-{os.getpid()}" / name  # per process: parallel runs never share files
    if clean and d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True, exist_ok=True)
    return d


def all_inventory_text(path) -> str:
    """Every text a sealed inventory holds, bodies decompressed (for planted-secret greps)."""
    import sqlite3
    import zlib
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    parts = []
    for (name,) in con.execute("SELECT name FROM sqlite_schema WHERE type='table'"):
        for row in con.execute(f"SELECT * FROM {name}"):
            for v in row:
                if isinstance(v, bytes):
                    try:
                        v = zlib.decompress(v)
                    except zlib.error:
                        pass
                    v = v.decode("utf-8", "replace")
                parts.append(str(v))
    con.close()
    return "\n".join(parts)


def work_db_text(path) -> str:
    import sqlite3
    import zlib
    con = sqlite3.connect(str(path))
    parts = [str(r) for r in con.execute("SELECT * FROM unit")]
    parts += [zlib.decompress(z).decode("utf-8", "replace") for (z,) in con.execute("SELECT z FROM blob")]
    con.close()
    return "\n".join(parts)
