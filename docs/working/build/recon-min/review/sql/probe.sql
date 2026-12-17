.bail off
SELECT 'version', sqlite_version();
SELECT 'json_extract', json_extract('{"a":{"b":[1,2]}}','$.a.b[1]');
SELECT 'json_each', count(*) FROM json_each('[1,2,3]');
INSERT INTO recon_indicator VALUES ('i1','cidr','52.0.0.0/11',4,'34000000','341fffff',11);
INSERT INTO recon_indicator VALUES ('i2','cidr','x',4,'a','b','notanint');
INSERT INTO recon_occurrence VALUES ('o1','i1','AWS::EC2::SecurityGroup|aws|111122223333|us-east-1|sg-1','111122223333','us-east-1','ingress_source','in|tcp|22|22','/configuration/IpPermissions/0/IpRanges/0/CidrIp',NULL,NULL,'allow','tcp:22','{}');
INSERT INTO recon_occurrence VALUES ('o2','i1','u','a','r','p','k','/x',NULL,'base64','allow','all','{}');
SELECT 'join', o.position, i.value FROM recon_occurrence o JOIN recon_indicator i USING(indicator_id);
SELECT 'arrow', '{"a":1}' ->> '$.a';
SELECT 'format', format('%d', 5);
SELECT 'unixepoch', unixepoch();
SELECT 'iif', iif(1, 'y', 'n');
SELECT 'hexsort', value FROM recon_indicator ORDER BY family, start_hex;
