"""Lead cross-part checks (local only, no network): part-prefix registry vs the tables each part ships,
and SQLite name resolution for a table name present in both derived.db (main) and the attached inventory."""
import re, sqlite3, sys, pathlib, json
B = pathlib.Path(sys.argv[1])
PART_PREFIXES = {  # from the inventory part's design (register_part_tables contract)
  'map': ('finding', 'check_run', 'facet', 'pipe', 'graph_', 'import_'),
  'ui': ('ui_',), 'terraform': ('tf_', 'gap_ledger'), 'repro': ('repro_', 'rebuild_id_map', 'fidelity_'),
  'policy': ('epr_',), 'recon0a': ('recon_',), 'inventory': ('diff_',)}
def tables(path):
    txt = pathlib.Path(path).read_text()
    return re.findall(r'CREATE TABLE(?: IF NOT EXISTS)?\s+(\w+)', txt)
shipped = {
  'analysis (claims part=analysis)': [t for t in tables(B/'analysis/proto/derived_analysis.sql') if t not in ('derived_meta','suppression')] + ['acceptance_state'],
  'map-ui (claims part=map-ui)': tables(B/'map-ui/derived_ui.sql'),
  'terraform (claims part=terraform)': tables(B/'terraform-repro/review/e8_sql/derived_tf_v2.sql'),
  'recon (claims part=recon0a)': tables(B/'recon-min/review/sql/recon_block.sql'),
}
out = {}
for who, ts in shipped.items():
    rows = []
    for t in ts:
        owners = [p for p, pre in PART_PREFIXES.items() if t.startswith(pre)]
        rows.append((t, owners))
    bad = [t for t, o in rows if not o]
    out[who] = {'tables': len(ts), 'no_prefix_owner': bad, 'owner_parts': sorted({o for _, os_ in rows for o in os_})}
print(json.dumps(out, indent=1))
# name resolution: same table name in main (derived) and attached inv
con = sqlite3.connect(':memory:')
con.execute("CREATE TABLE edge_evidence(src TEXT)"); con.execute("INSERT INTO edge_evidence VALUES ('derived')")
con.execute("ATTACH ':memory:' AS inv"); con.execute("CREATE TABLE inv.edge_evidence(src TEXT)")
con.execute("INSERT INTO inv.edge_evidence VALUES ('inventory')")
print('unqualified edge_evidence resolves to:', con.execute("SELECT src FROM edge_evidence").fetchone()[0], '| sqlite', sqlite3.sqlite_version)
