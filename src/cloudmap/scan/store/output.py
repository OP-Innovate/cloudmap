"""Output files: age encryption (--encrypt-to, optional extra `encrypt`) and the JSON-lines export (--export)."""
from __future__ import annotations

import json
import os
import zlib
from pathlib import Path


def load_recipients(specs) -> list:
    """age recipients (age1...). Raises ValueError when pyrage is missing or a recipient is bad; pyrage is imported
    only here and in write_output, so a scan without --encrypt-to never needs it."""
    if not specs:
        return []
    try:
        import pyrage
    except ImportError:
        raise ValueError("--encrypt-to needs the optional pyrage package: pip install 'cloudmap[encrypt]'") from None
    out = []
    for n, s in enumerate(specs, start=1):
        try:
            out.append(pyrage.x25519.Recipient.from_str(s))
        except pyrage.RecipientError:       # never echo it: it may be a private key pasted by mistake
            raise ValueError(f"--encrypt-to #{n} is not an age recipient (age1...)") from None
    return out


def encrypted_path(p) -> Path:
    """x.cmap.sqlite -> x.cmap.age, x.jsonl -> x.jsonl.age; a name that already ends in .age is kept."""
    p = Path(p)
    return p if p.suffix == ".age" else p.with_name(p.name.removesuffix(".sqlite") + ".age")


def write_output(path: Path, chunks, recipients=()) -> None:
    """Write atomically, 0600. With recipients only ciphertext reaches the disk.
    shortcut: an encrypted file is built in memory; stream it (pyrage.encrypt_io) if inventories outgrow RAM."""
    if recipients:
        import pyrage
        chunks = [pyrage.encrypt(b"".join(chunks), list(recipients))]
    tmp = path.with_name(path.name + ".building")
    try:
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
            f.writelines(chunks)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def export_lines(con, tables):
    """One JSON object per inventory row, {"table": ..., column: value}, in primary-key order; bodies as JSON text."""
    for t in tables:
        cols = t["cols"]
        for row in con.execute(f"SELECT {', '.join(cols)} FROM {t['name']} ORDER BY {', '.join(t['pk'])}"):
            d = dict(zip(cols, row))
            if t["name"] == "body":
                d["data"] = (zlib.decompress(d["data"]) if d["codec"] == "zlib" else d["data"]).decode("utf-8", "replace")
                d["codec"] = "identity"
            yield json.dumps({"table": t["name"], **d}, ensure_ascii=False).encode("utf-8", "surrogatepass") + b"\n"
