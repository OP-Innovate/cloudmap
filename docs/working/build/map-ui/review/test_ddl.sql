-- part_table as defined by the inventory part's derived.sql
CREATE TABLE part_table (table_name TEXT NOT NULL PRIMARY KEY, part TEXT NOT NULL, part_schema_version INTEGER NOT NULL,
  table_class TEXT NOT NULL CHECK (table_class IN ('rebuildable','durable')), ddl_sha256 TEXT NOT NULL) STRICT, WITHOUT ROWID;
.read derived_ui_v2.sql
INSERT INTO part_table VALUES ('ui_build','map-ui',2,'rebuildable','x'),('ui_scene_stat','map-ui',2,'rebuildable','x'),
  ('ui_omitted_detail','map-ui',2,'rebuildable','x'),('ui_layout_slot','map-ui',2,'durable','x');
INSERT INTO ui_build(inventory_sha256,input_digest,profile,detail,pseudonymized,tool_version,payload_format,layout_version,vendor_manifest_sha256,zlib_runtime,payload_sha256,html_sha256,html_bytes)
  VALUES ('a','{}','full','auto',0,'1.0.0','cmap-ui/1',1,'v','1.3.2','p','h',123);
SELECT 'ok build rows', count(*) FROM ui_build;
-- copyable query shown in the drawer for omitted raw data: json_extract only, string literal with '' escaping
CREATE TABLE resource (uid TEXT PRIMARY KEY, configuration TEXT, supplementary TEXT NOT NULL DEFAULT '{}') STRICT;
INSERT INTO resource VALUES ('AWS::EC2::SecurityGroup|aws|111122223333|us-east-1|sg-0a1b','{"GroupName":"o''brien","IpPermissions":[{"IpProtocol":"tcp","FromPort":22}]}','{}');
SELECT 'copyable', json_extract(configuration,'$.IpPermissions[0].FromPort') FROM resource WHERE uid = 'AWS::EC2::SecurityGroup|aws|111122223333|us-east-1|sg-0a1b';
