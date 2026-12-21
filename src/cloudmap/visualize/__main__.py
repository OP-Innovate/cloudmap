"""python -m cloudmap.visualize <scan.cmap.sqlite> [-o map.html]: the 3D map of a sealed scan inventory."""
import argparse
import sqlite3
import sys
from pathlib import Path

from ..scan.store.output import write_output
from . import model, page


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="cloudmap-visualize", description="Draw a sealed scan inventory as a 3D map: one offline HTML file.")
    ap.add_argument("inventory", type=Path, help="the *.cmap.sqlite file that the scan wrote")
    ap.add_argument("-o", "--out", type=Path, help="the HTML file to write (default: <inventory name>.map.html beside the inventory)")
    a = ap.parse_args(argv)
    out = a.out or a.inventory.with_name(a.inventory.name.removesuffix(".sqlite").removesuffix(".cmap") + ".map.html")
    if out.resolve() == a.inventory.resolve():
        ap.error("--out is the inventory itself")
    try:
        m = model.build(a.inventory)
    except (FileNotFoundError, ValueError, sqlite3.DatabaseError) as e:
        print(f"cloudmap: cannot read {a.inventory}: {e or 'no such file'}\n"
              "cloudmap: it must be a sealed inventory (*.cmap.sqlite); decrypt a *.cmap.age file first", file=sys.stderr)
        return 2
    try:
        write_output(out, [page.render(m).encode()])
    except OSError as e:
        print(f"cloudmap: cannot write {out}: {e.strerror}", file=sys.stderr)
        return 2
    print(f"cloudmap: {out} maps {m['scan']['rows']:,} resources of {m['scan']['accounts_scanned']} of {m['scan']['accounts_total']} accounts "
          f"({len(m['findings'])} findings, {sum(c['status'] != 'ok' for c in m['coverage'])} coverage notes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
