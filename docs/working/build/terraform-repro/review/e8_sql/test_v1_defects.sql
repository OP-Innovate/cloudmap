.read ../../e4_sql/derived_tf.sql
INSERT INTO tf_generation VALUES ('g1','inv1','0.1.0','b1','a','c','terraform','adoption','account','{}','t1','x');
INSERT INTO tf_generation VALUES ('g2','inv1','0.1.0','b2','a','c','terraform','adoption','account','{}','t2','x');
SELECT 'v1: owner=manual (OwnerDecision allows it):';
INSERT INTO tf_owner VALUES ('g1','U8','manual','NO_OWNER','m');
INSERT INTO gap_ledger(entry_id,generation_id,inventory_hash,uid,account_id,region,cfn_type,pointer,field_class,expressibility,gap_class,reason_code,fill_strategy,severity,status,evidence_tier,detail,versions_json)
 VALUES ('e2','g1','inv1','U2','1','r','T','/p','functional','partial','capture_gap','C','manual','functional','predicted','static','d','{}');
SELECT 'v1: same stable entry_id in generation g2:';
INSERT INTO gap_ledger(entry_id,generation_id,inventory_hash,uid,account_id,region,cfn_type,pointer,field_class,expressibility,gap_class,reason_code,fill_strategy,severity,status,evidence_tier,detail,versions_json)
 VALUES ('e2','g2','inv1','U2','1','r','T','/p','functional','partial','capture_gap','C','manual','functional','predicted','static','d','{}');
SELECT 'v1: accepted with empty-string approver passes the CHECK:';
UPDATE gap_ledger SET status='accepted', approver='', accepted_until='' WHERE entry_id='e2';
SELECT entry_id, status, quote(approver) FROM gap_ledger;
