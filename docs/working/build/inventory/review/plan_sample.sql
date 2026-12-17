-- Security groups that let SSH (or all traffic) in from 0.0.0.0/0 or ::/0, in every scanned account.
-- json_extract and json_each only, so it runs on SQLite 3.37 and newer.
SELECT a.name AS account, r.region, r.name AS security_group,
       json_extract(p.value,'$.IpProtocol') AS proto
FROM resource r
JOIN account a ON a.account_id = r.account_id,
     json_each(r.configuration,'$.IpPermissions') p
WHERE r.resource_type = 'AWS::EC2::SecurityGroup'
  AND (json_extract(p.value,'$.IpProtocol') = '-1'
       OR (json_extract(p.value,'$.IpProtocol') IN ('tcp','6')
           AND json_extract(p.value,'$.FromPort') <= 22
           AND json_extract(p.value,'$.ToPort')   >= 22))
  AND (EXISTS (SELECT 1 FROM json_each(p.value,'$.IpRanges') x
               WHERE json_extract(x.value,'$.CidrIp') = '0.0.0.0/0')
    OR EXISTS (SELECT 1 FROM json_each(p.value,'$.Ipv6Ranges') y
               WHERE json_extract(y.value,'$.CidrIpv6') = '::/0'));

-- Errors and access denials in enabled Regions (or global services) that nobody accepted.
-- Any row here makes `cloudmap scan` exit non-zero: unscanned is never clean.
SELECT c.account_id, c.region, c.collector, c.resource_type, c.status, c.deny_policy_type
FROM collection_attempt c
LEFT JOIN region_status rs ON rs.account_id = c.account_id AND rs.region = c.region
WHERE c.status IN ('error','access_denied')
  AND c.accepted_exception IS NULL
  AND (c.region = 'global' OR rs.opt_status IN ('ENABLED_BY_DEFAULT','ENABLED'))
ORDER BY c.account_id, c.region, c.collector;