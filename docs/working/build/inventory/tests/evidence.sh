#!/bin/sh
# Reproduces the inventory-store measurements cited in the part spec. No network, no AWS.
set -e
B=/tmp/claude-1000/-mnt-c-Users-miace-Desktop-personalProjects-cloudmap/366df38c-3f7a-42e1-bfb8-df6a21bac69c/scratchpad/build/inventory
cd $B/run
rm -f ew1.sqlite* ew2.sqlite* e353.cmap.sqlite e337.cmap.sqlite e2.cmap.sqlite ewr.sqlite* ewr.cmap.sqlite
python3 -I ../proto.py gen ew1.sqlite 42 >/dev/null
python3 -I ../proto.py gen ew2.sqlite 42 shuffle >/dev/null
echo "== determinism (final schema)"
python3 -I ../proto.py seal ew1.sqlite e353.cmap.sqlite | cut -c1-110
python3 -I ../proto.py seal ew2.sqlite e2.cmap.sqlite >/dev/null
LD_LIBRARY_PATH=$B/lib337 python3 -I ../proto.py seal ew1.sqlite e337.cmap.sqlite >/dev/null
sha256sum e353.cmap.sqlite e2.cmap.sqlite e337.cmap.sqlite
python3 -I - <<'PY'
import sqlite3, struct
for f in ("e353.cmap.sqlite","e337.cmap.sqlite"):
    print(f, "content_sha256", sqlite3.connect(f).execute("select value from meta where key='content_sha256'").fetchone()[0][:16])
a=open("e353.cmap.sqlite","rb").read(); b=open("e337.cmap.sqlite","rb").read()
d=[i for i in range(min(len(a),len(b))) if a[i]!=b[i]]
print("3.53.4 vs 3.37.2 seal of identical data: size", len(a), len(b), "| differing pages", len({i//4096 for i in d}), "of", len(a)//4096, "| header offsets differing", [i for i in d if i<100])
print("SQLITE_VERSION_NUMBER at offset 96:", struct.unpack(">I",a[96:100])[0], struct.unpack(">I",b[96:100])[0])
PY
echo "== size by physical layout (same data)"
sed 's/) STRICT;/) STRICT, WITHOUT ROWID;/' $B/schema.sql | sed 's/^\(CREATE TABLE \(body\|api_call\|resource\|observation\|egress_event\|scan\|party_evidence\) (\)/\1/' > /dev/null
ls -l e353.cmap.sqlite | awk '{print "rowid tables + partition/org on scoped rows:", $5}'
rm -f ew1.sqlite* ew2.sqlite* e2.cmap.sqlite e337.cmap.sqlite
