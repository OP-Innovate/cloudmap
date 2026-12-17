#!/bin/sh
# Runs the plan's two sample queries on the revised schema with SQLite 3.37.2 CLIs (with and without JSON1).
set -u
BIN=../../recon-min/sqlite3372-bin
rm -f ps.db
/usr/bin/python3.14 - <<'PY'
import sqlite3, sys
sys.path.insert(0, '.')
import proto_review as P
con = sqlite3.connect('ps.db')
for s in P.TABLE_DDL + P.INDEX_DDL: con.execute(s)
sg = '{"GroupName":"launch-wizard-1","IpPermissions":[{"FromPort":22,"IpProtocol":"tcp","IpRanges":[{"CidrIp":"0.0.0.0/0"}],"Ipv6Ranges":[],"ToPort":22}]}'
con.execute("INSERT INTO account(account_id,partition,org_id,tenant_id,name,in_scope,reachability) VALUES ('111122223333','aws','o-a1b2c3d4e5','o-a1b2c3d4e5','prod',1,'ok')")
con.execute("INSERT INTO region_status(account_id,partition,org_id,region,opt_status,source,scannable,scp_prediction,scan_mode) VALUES ('111122223333','aws','o-a1b2c3d4e5','us-east-1','ENABLED_BY_DEFAULT','account:ListRegions',1,'ALLOW','full')")
con.execute("""INSERT INTO resource(uid,tenant_id,partition,account_id,org_id,region,resource_type,id_parts,primary_id,name,capture_status,discovered_by,configuration,captured_at,config_sha256,stable_sha256)
 VALUES ('AWS::EC2::SecurityGroup|aws|111122223333|us-east-1|sg-1','o-a1b2c3d4e5','aws','111122223333','o-a1b2c3d4e5','us-east-1','AWS::EC2::SecurityGroup','["sg-1"]','sg-1','launch-wizard-1','recorded','["collector:ec2"]',?,'2026-11-19T10:00:00Z','x','x')""", (sg,))
con.execute("INSERT INTO collection_attempt(account_id,partition,org_id,region,collector,resource_type,status,error_code) VALUES ('111122223333','aws','o-a1b2c3d4e5','us-east-1','ec2','AWS::EC2::Instance','access_denied','AccessDenied')")
con.commit()
PY
echo "== JSON1 build: $($BIN/sqlite3-json1 --version | cut -c1-21)"
$BIN/sqlite3-json1 -bail ps.db < plan_sample.sql; echo "exit=$?"
echo "== stock build without JSON1: $($BIN/sqlite3 --version | cut -c1-21)"
$BIN/sqlite3 -bail ps.db < plan_sample.sql 2>&1; echo "exit=$?"
rm -f ps.db
