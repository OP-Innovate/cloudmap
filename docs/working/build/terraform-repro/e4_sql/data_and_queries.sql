INSERT INTO tf_generation VALUES ('g1','inv1','0.1.0','b1','hashicorp/aws 6.73.0','hashicorp/awscc 1.110.0','terraform','adoption','account','{}','t1','2026-11-20T00:00:00Z');
INSERT INTO tf_generation VALUES ('g2','inv1','0.1.0','b2','hashicorp/aws 6.74.0','hashicorp/awscc 1.111.0','terraform','adoption','account','{}','t2','2026-11-27T00:00:00Z');
INSERT INTO tf_owner VALUES ('g1','U1','aws','COVERS_REQUIRED_AND_CREATE_ONLY','terraform/111122223333/'),('g1','U2','aws','COVERS_REQUIRED_AND_CREATE_ONLY','terraform/111122223333/'),
  ('g1','U3','cfn_stack','AWSCC_MISSING_TYPE','terraform/111122223333/'),('g1','U4','excluded','MANAGED_BY:controltower','terraform/111122223333/'),('g1','U5','aws','COVERS_REQUIRED_AND_CREATE_ONLY','terraform/111122223333/');
-- U1 has no gaps (full); U2 has a cosmetic partial gap; U3 procedural; U4 managed by another engine; U5 data (irreproducible part) + write_only expressible
INSERT INTO gap_ledger(entry_id,generation_id,inventory_hash,uid,account_id,region,cfn_type,pointer,field_class,expressibility,gap_class,reason_code,fill_strategy,severity,status,evidence_tier,value_digest,value_preview,tf_address,api_call_id,detail,approver,accepted_until,versions_json) VALUES
 ('e2','g1','inv1','U2','111122223333','us-east-1','AWS::EC2::VPC','/supplementary/EnableNetworkAddressUsageMetrics','functional','partial','capture_gap','CM_CAPTURE_DENIED','manual','functional','predicted','static',NULL,NULL,'aws_vpc.prod_da50d8',17,'read denied','','', '{}'),
 ('e3','g1','inv1','U3','111122223333','us-east-1','AWS::CloudFront::Distribution','/','functional','partial','provider_lag','CM_OWNER_CFN','cfn_stack','functional','predicted','static',NULL,NULL,NULL,18,'awscc lacks the type','','', '{}'),
 ('e4','g1','inv1','U4','111122223333','us-east-1','AWS::CloudTrail::Trail','/','security','not_expressible','managed_by_other_engine','EXCLUDED_RESOURCES','not_reproduced','security','predicted','static',NULL,NULL,NULL,19,'Control Tower owns it','','', '{}'),
 ('e5a','g1','inv1','U5','111122223333','eu-west-1','AWS::RDS::DBInstance','/write-only/MasterUserPassword','security','expressible','write_only','CM_WRITE_ONLY_WO','terraform','security','predicted','static',NULL,NULL,'aws_db_instance.orders_db_1a2b3c',20,'password_wo','','', '{}'),
 ('e5b','g1','inv1','U5','111122223333','eu-west-1','AWS::RDS::DBInstance','/data','functional','not_expressible','data','CM_DATA','not_reproduced','functional','predicted','static',NULL,NULL,NULL,20,'contents','','', '{}');
UPDATE gap_ledger SET approver=NULL, accepted_until=NULL;
-- g2 (provider upgrade) closes e3: the generator now maps CloudFront through awscc
INSERT INTO gap_ledger SELECT 'x'||entry_id,'g2',inventory_hash,uid,account_id,region,cfn_type,pointer,field_class,expressibility,gap_class,reason_code,fill_strategy,severity,status,evidence_tier,value_digest,value_preview,tf_address,api_call_id,detail,approver,accepted_until,versions_json FROM gap_ledger WHERE generation_id='g1' AND entry_id<>'e3';

.headers on
.mode column
-- Q1: per-object badge for the map (full / procedural / partial / manual / irreproducible)
WITH g AS (
  SELECT o.uid, o.owner,
         SUM(l.expressibility='not_expressible' AND l.fill_strategy='not_reproduced' AND l.gap_class IN ('data','kms_key_material')) AS irr,
         SUM(l.expressibility='not_expressible' AND l.gap_class NOT IN ('data','kms_key_material')) AS man,
         SUM(l.expressibility='partial') AS part
  FROM tf_owner o LEFT JOIN gap_ledger l ON l.uid=o.uid AND l.generation_id=o.generation_id
  WHERE o.generation_id='g1' GROUP BY o.uid, o.owner)
SELECT uid, owner,
  CASE WHEN owner='excluded' OR man>0 THEN 'manual'
       WHEN irr>0 AND part=0 AND owner IN ('aws','awscc') THEN 'partial'
       WHEN part>0 AND owner IN ('cfn_stack','sdk_step') THEN 'procedural'
       WHEN part>0 THEN 'partial'
       WHEN owner IN ('cfn_stack','sdk_step') THEN 'procedural'
       ELSE 'full' END AS badge
FROM g ORDER BY uid;
-- Q2: IaC-reproducible % (objects whose every captured setting is expressible by the owner chain)
SELECT printf('%.1f', 100.0*SUM(NOT EXISTS (SELECT 1 FROM gap_ledger l WHERE l.uid=o.uid AND l.generation_id=o.generation_id AND l.expressibility<>'expressible'))/COUNT(*)) AS iac_reproducible_pct
FROM tf_owner o WHERE o.generation_id='g1' AND o.owner<>'reference_only';
-- Q3: ledger diff across a provider upgrade: which gaps closed / opened
SELECT 'closed' AS change, a.uid, a.pointer, a.gap_class FROM gap_ledger a WHERE a.generation_id='g1'
  AND NOT EXISTS (SELECT 1 FROM gap_ledger b WHERE b.generation_id='g2' AND b.uid=a.uid AND b.pointer=a.pointer AND b.gap_class=a.gap_class)
UNION ALL
SELECT 'opened', b.uid, b.pointer, b.gap_class FROM gap_ledger b WHERE b.generation_id='g2'
  AND NOT EXISTS (SELECT 1 FROM gap_ledger a WHERE a.generation_id='g1' AND a.uid=b.uid AND a.pointer=b.pointer AND a.gap_class=b.gap_class);
-- Q4: json_extract on versions (3.37-safe)
SELECT entry_id, json_extract('{"aws":"6.73.0"}','$.aws') AS aws FROM gap_ledger WHERE generation_id='g1' LIMIT 1;
-- Q5: the accepted-needs-approver CHECK fires
UPDATE gap_ledger SET status='accepted' WHERE entry_id='e2';
