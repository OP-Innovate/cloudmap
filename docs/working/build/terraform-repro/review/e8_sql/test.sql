PRAGMA foreign_keys = ON;
.read stubs_from_inventory_part.sql
.read derived_tf_v2.sql
INSERT INTO build(build_id,kind,table_class,status,inventory_sha256,tool_version,started_at) VALUES (1,'terraform','rebuildable','ok','inv1','0.1.0','t'),(2,'terraform','rebuildable','ok','inv1','0.1.0','t'),(3,'readback','durable','ok','inv1','0.1.0','t');
INSERT INTO acceptance VALUES ('acc-1','ledger','{"uid":"U2","pointer":"/supplementary/EnableNetworkAddressUsageMetrics"}','sec-lead','known','2027-03-31','tomlsha');
INSERT INTO tf_generation VALUES ('g1',1,'inv1','0.1.0','b1','hashicorp/aws 6.73.0','hashicorp/awscc 1.110.0','terraform','adoption','account','{}',NULL,'t1','2026-11-25T00:00:00Z');
INSERT INTO tf_generation VALUES ('g2',2,'inv1','0.1.0','b2','hashicorp/aws 6.74.0','hashicorp/awscc 1.111.0','terraform','adoption','account','{"previous_generation_id":"g1"}','g1','t2','2026-12-09T00:00:00Z');
INSERT INTO tf_owner VALUES ('g1','U1','aws','COVERS_REQUIRED_AND_CREATE_ONLY','terraform/111122223333/','full'),
 ('g1','U2','aws','COVERS_REQUIRED_AND_CREATE_ONLY','terraform/111122223333/','partial'),
 ('g1','U3','cfn_stack','AWSCC_MISSING_TYPE','terraform/111122223333/','procedural'),
 ('g1','U4','excluded','MANAGED_BY:controltower','terraform/111122223333/','manual'),
 ('g1','U5','aws','COVERS_REQUIRED_AND_CREATE_ONLY','terraform/111122223333/','partial'),
 ('g1','U6','aws','COVERS_REQUIRED_AND_CREATE_ONLY','terraform/111122223333/','irreproducible'),
 ('g1','U7','reference_only','AWS_MANAGED','terraform/111122223333/','not_applicable'),
 ('g1','U8','manual','NO_OWNER_COVERS_REQUIRED','terraform/111122223333/','manual');
INSERT INTO gap_ledger(generation_id,entry_id,inventory_hash,uid,account_id,region,cfn_type,pointer,field_class,expressibility,essential,gap_class,reason_code,fill_strategy,severity,status,evidence_tier,detail,versions_json) VALUES
 ('g1','e2','inv1','U2','111122223333','us-east-1','AWS::EC2::VPC','/supplementary/EnableNetworkAddressUsageMetrics','functional','partial',0,'capture_gap','CM_CAPTURE_DENIED','manual','functional','predicted','static','read denied','{}'),
 ('g1','e3','inv1','U3','111122223333','us-east-1','AWS::CloudFront::Distribution','','functional','partial',0,'provider_lag','CM_OWNER_CFN','cfn_stack','functional','predicted','static','awscc lacks the type','{}'),
 ('g1','e4','inv1','U4','111122223333','us-east-1','AWS::CloudTrail::Trail','','security','not_expressible',0,'managed_by_other_engine','EXCLUDED_RESOURCES','not_reproduced','security','predicted','static','Control Tower owns it','{}'),
 ('g1','e5a','inv1','U5','111122223333','eu-west-1','AWS::RDS::DBInstance','/configuration/MasterUserPassword','security','expressible',0,'secret','CM_SECRET_NOT_MANAGED_ON_ADOPTION','terraform','security','predicted','static','omitted on adoption; password_wo only in repro','{}'),
 ('g1','e5b','inv1','U5','111122223333','eu-west-1','AWS::RDS::DBInstance','','functional','not_expressible',0,'data','CM_DATA','not_reproduced','functional','predicted','static','contents','{}'),
 ('g1','e6','inv1','U6','111122223333','us-east-1','AWS::EC2::EIP','/configuration/PublicIp','functional','not_expressible',1,'physical','CM_PHYSICAL_ADDRESS','not_reproduced','functional','predicted','static','a specific public IPv4 cannot be re-obtained','{}'),
 ('g1','e8','inv1','U8','111122223333','us-east-1','AWS::Foo::Bar','','functional','not_expressible',0,'unmapped','CM_UNMAPPED','manual','functional','predicted','static','no mechanism','{}');
-- the same stable entry_ids coexist in a second generation (the v1 PK made this impossible)
INSERT INTO gap_ledger SELECT 'g2',entry_id,inventory_hash,uid,account_id,region,cfn_type,pointer,field_class,expressibility,essential,gap_class,reason_code,fill_strategy,severity,status,evidence_tier,value_digest,value_preview,tf_address,api_call_id,detail,acceptance_id,approver,accepted_until,versions_json FROM gap_ledger WHERE generation_id='g1' AND entry_id<>'e3';
.headers on
.mode list
SELECT 'Q1 badge rollup';
WITH g AS (
  SELECT o.uid, o.owner,
    COALESCE(SUM(l.essential=1 AND l.expressibility='not_expressible'),0) AS ess,
    COALESCE(SUM(l.expressibility='not_expressible' AND l.gap_class NOT IN ('data','kms_key_material','physical')),0) AS man,
    COALESCE(SUM(l.expressibility='partial' OR (l.expressibility='not_expressible' AND l.gap_class IN ('data','kms_key_material','physical'))),0) AS part
  FROM tf_owner o LEFT JOIN gap_ledger l ON l.generation_id=o.generation_id AND l.uid=o.uid
  WHERE o.generation_id='g1' GROUP BY o.uid, o.owner)
SELECT uid, owner,
  CASE WHEN owner IN ('reference_only','data_source') THEN 'not_applicable'
       WHEN owner IN ('excluded','manual') OR man>0 THEN 'manual'
       WHEN ess>0 THEN 'irreproducible'
       WHEN owner IN ('cfn_stack','sdk_step') THEN 'procedural'
       WHEN part>0 THEN 'partial'
       ELSE 'full' END AS computed_badge,
  (SELECT badge FROM tf_owner t WHERE t.generation_id='g1' AND t.uid=g.uid) AS stored_badge
FROM g ORDER BY uid;
SELECT 'Q2 IaC-reproducible % (badge full / in-scope objects)';
SELECT printf('%.1f', 100.0*SUM(badge='full')/COUNT(*)) AS iac_reproducible_pct, COUNT(*) AS in_scope
FROM tf_owner WHERE generation_id='g1' AND owner NOT IN ('reference_only','data_source','excluded');
SELECT 'Q3 ledger diff g1 -> g2 by stable entry_id';
SELECT 'closed' AS change, a.entry_id, a.uid, a.gap_class FROM gap_ledger a WHERE a.generation_id='g1'
  AND NOT EXISTS (SELECT 1 FROM gap_ledger b WHERE b.generation_id='g2' AND b.entry_id=a.entry_id)
UNION ALL
SELECT 'opened', b.entry_id, b.uid, b.gap_class FROM gap_ledger b WHERE b.generation_id='g2'
  AND NOT EXISTS (SELECT 1 FROM gap_ledger a WHERE a.generation_id='g1' AND a.entry_id=b.entry_id);
SELECT 'Q4 json_extract (3.37-safe)', json_extract(options_json,'$.previous_generation_id') FROM tf_generation WHERE generation_id='g2';
SELECT 'Q5 foreign_key_check rows:', COUNT(*) FROM pragma_foreign_key_check;
SELECT 'Q6 accepted without acceptance_id must fail:';
UPDATE gap_ledger SET status='accepted', approver='sec-lead', accepted_until='2027-03-31' WHERE generation_id='g1' AND entry_id='e2';
SELECT 'Q7 accepted with acceptance row:';
UPDATE gap_ledger SET status='accepted', approver='sec-lead', accepted_until='2027-03-31', acceptance_id='acc-1' WHERE generation_id='g1' AND entry_id='e2';
SELECT status, acceptance_id FROM gap_ledger WHERE generation_id='g1' AND entry_id='e2';
SELECT 'Q8 preview on a secret must fail:';
UPDATE gap_ledger SET value_preview='"x"' WHERE generation_id='g1' AND entry_id='e5a';
SELECT 'Q9 unknown owner value must fail:';
INSERT INTO tf_owner VALUES ('g1','U9','terraformer','X','m','full');
