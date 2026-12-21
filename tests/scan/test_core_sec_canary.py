"""Canary grep (core.md §6 W1 item 16): plant canary secrets in the moto estate, scan it with the CLI, and grep every
output for them: the sealed inventory (all text and the raw bytes), the work DB (unit rows, decompressed blobs, raw
bytes incl. -wal/-shm), every other file the scan left, and its logs (stdout and stderr, incl. --json). Zero hits.

The canaries are in fixtures/estate.py (CANARY_REDACTED: moto returns them on reads the scanner makes, so capture
redaction must replace them; CANARY_NEVER_READ: only hard-denied calls return them). Positive checks prove the
redacted ones really went through the scanner (their redaction rules fired), so the grep cannot pass vacuously."""
from __future__ import annotations

import test_core__env as env  # noqa: F401  (safety prologue first)

import json
import os
import sqlite3
import subprocess
import unittest
import zlib

OUT = env.scratch("canary")
TEMPLATE = "arn:aws:iam::{account}:role/cloudmap-readonly"
# ECS: botocore marks the whole container `environment` list sensitive, so botocore.sensitive replaces it first
EXPECTED_RULES = {"sns.subscription_endpoint", "lambda.environment_value", "botocore.sensitive",
                  "cfn.parameter_value", "value.aws_access_key_id", "value.url_credentials", "kms.grant_encryption_context",
                  "elbv2.rule_header_value"}
CANARY_READS = {("sns", "ListSubscriptions"), ("lambda", "ListFunctions"), ("ecs", "DescribeTaskDefinition"),
                ("cloudformation", "DescribeStacks"), ("sqs", "ListQueueTags"), ("cloudtrail", "LookupEvents"), ("kms", "ListGrants"),
                ("elbv2", "DescribeRules")}
# a CloudTrail event (moto has no LookupEvents: served by a patch of moto's handler) carrying free-form request data
CANARY_TRAIL = {"cloudtrail.request_parameters": "ct-rp-canary-5v8d", "cloudtrail.user_agent": "ct-ua-canary-3h7j",
                "cloudtrail.session_name": "ct-sess-canary-8n2f", "cloudtrail.source_ip": "198.51.100.231"}
TRAIL_EVENT_ID = "ct-canary-event-0001"


def _lookup_events(account):
    rec = {"eventID": TRAIL_EVENT_ID, "eventName": "PutParameter", "eventSource": "ssm.amazonaws.com", "readOnly": False,
           "eventTime": "2026-01-02T00:00:00Z", "awsRegion": "us-east-1", "recipientAccountId": account,
           "userAgent": f"aws-cli/2 {CANARY_TRAIL['cloudtrail.user_agent']}",
           "sourceIPAddress": CANARY_TRAIL["cloudtrail.source_ip"],
           "requestParameters": {"name": "/app/db", "value": CANARY_TRAIL["cloudtrail.request_parameters"]},
           "userIdentity": {"type": "AssumedRole",
                            "arn": f"arn:aws:sts::{account}:assumed-role/Ops/{CANARY_TRAIL['cloudtrail.session_name']}"}}

    def handler(self):
        return json.dumps({"Events": [{"EventId": TRAIL_EVENT_ID, "EventName": "PutParameter", "EventSource": "ssm.amazonaws.com",
                                       "Username": CANARY_TRAIL["cloudtrail.session_name"], "CloudTrailEvent": json.dumps(rec)}]})
    return handler
NEVER_CALLED = {("secretsmanager", "GetSecretValue"), ("ssm", "GetParameter"), ("ssm", "GetParameters"),
                ("ssm", "GetParametersByPath"), ("s3", "GetObject"), ("sqs", "ReceiveMessage"), ("dynamodb", "Scan"),
                ("dynamodb", "Query"), ("dynamodb", "GetItem"), ("logs", "GetLogEvents"), ("logs", "FilterLogEvents"),
                ("cloudformation", "GetTemplate")}


def _env(tierb):
    e = {k: v for k, v in os.environ.items() if not k.startswith(("AWS_", "CMAP_"))}
    e.update(env.SAFE_ENV)
    e["PYTHONPATH"] = os.pathsep.join([str(env.SRC), str(env.HERE)])
    e["CMAP_TIERB_SERVICES"] = ",".join(tierb)
    return e


def _variants(label: str, value: str) -> list[str]:
    out = [value]
    if "@" in value:
        out.append(value.split("@", 1)[0])            # the local part alone must not leak either
    if value.startswith("+"):
        out.append(value[1:])
    return out


class TestCanaryGrep(unittest.TestCase):
    srv = None

    @classmethod
    def setUpClass(cls):
        from moto.server import ThreadedMotoServer
        from fixtures import estate
        cls.estate = estate
        cls.srv = ThreadedMotoServer(ip_address="127.0.0.1", port=0, verbose=False)
        cls.srv.start()
        host, port = cls.srv.get_host_and_port()
        ep = f"http://{host}:{port}"
        estate.reset_server(ep)
        cls.info = estate.build(endpoint_url=ep)
        cls.canaries = estate.plant_canaries(cls.info)
        cls.out, cls.work = OUT / "c.cmap.sqlite", OUT / "c.work.sqlite"
        cmd = [env.PY, "-m", "cloudmap.scan", "scan", "--role-template", TEMPLATE, "--management-account",
               cls.info.management_account, "--regions", "us-east-1", "--endpoint-url", ep, "--json",
               "--org-key", "acme", "--secret-scan", "--export", str(OUT / "c.jsonl"), "--out", str(cls.out), "--work", str(cls.work)]
        cls.canaries.update(CANARY_TRAIL)
        from unittest import mock
        from moto.cloudtrail.responses import CloudTrailResponse
        with mock.patch.object(CloudTrailResponse, "lookup_events", _lookup_events(estate.PROD), create=True):
            cls.p = subprocess.run(cmd, env=_env(estate.CANARY_TIERB_SERVICES), capture_output=True, text=True,
                                   timeout=1800, cwd=str(env.SCANNER))
        (OUT / "scan-log.txt").write_text(cls.p.stdout + "\n----\n" + cls.p.stderr)

    @classmethod
    def tearDownClass(cls):
        if cls.srv:
            cls.srv.stop()

    def _outputs(self) -> dict[str, str]:
        out = {"log:stdout": self.p.stdout, "log:stderr": self.p.stderr,
               "inventory:text": env.all_inventory_text(self.out), "work:text": env.work_db_text(self.work)}
        for f in sorted(OUT.iterdir()):
            if f.is_file() and f.name != "scan-log.txt":
                raw = f.read_bytes()
                out[f"file:{f.name}"] = raw.decode("latin-1")
                try:                                     # a whole-file zlib stream (none today), just in case
                    out[f"file:{f.name}:z"] = zlib.decompress(raw).decode("latin-1")
                except zlib.error:
                    pass
        return out

    def test_scan_sealed(self):
        self.assertEqual(self.p.returncode, 0, self.p.stderr[-3000:])
        self.assertTrue(self.out.exists())
        self.assertTrue(json.loads(self.p.stdout.strip().splitlines()[-1]))

    def test_zero_canary_hits_in_every_output(self):
        outputs = self._outputs()
        self.assertTrue(any(k.startswith("file:c.work") for k in outputs), sorted(outputs))
        self.assertIn("file:c.jsonl", outputs)
        hits = [(label, where) for label, value in sorted(self.canaries.items()) for v in _variants(label, value)
                for where, text in outputs.items() if v in text]
        self.assertEqual(hits, [])

    def test_redacted_canaries_went_through_the_scanner(self):
        con = sqlite3.connect(f"file:{self.out}?mode=ro", uri=True)
        rules = {r[0] for r in con.execute("SELECT DISTINCT rule_id FROM redaction")}
        ok = {(s, o) for s, o in con.execute("SELECT DISTINCT service, operation FROM api_call WHERE outcome='ok' "
                                             "AND account_id=?", (self.estate.PROD,))}
        con.close()
        self.assertLessEqual(EXPECTED_RULES, rules, sorted(EXPECTED_RULES - rules))
        self.assertLessEqual(CANARY_READS, ok, sorted(CANARY_READS - ok))
        self.assertIn(TRAIL_EVENT_ID, env.all_inventory_text(self.out))      # the CloudTrail event was read and kept (reduced)

    def test_secret_scan_found_the_planted_ones_and_every_output_says_it_ran(self):
        doc = json.loads(self.p.stdout.strip().splitlines()[-1])
        self.assertTrue([n for n in doc["notices"] if n["kind"] == "secret_finding"])
        for where, text in self._outputs().items():
            if where in ("log:stdout", "inventory:text", "file:c.jsonl", "file:c.cmap.sqlite", "file:c.work.sqlite"):
                self.assertIn("SECRET SCAN ON", text, where)

    def test_hard_denied_reads_never_called(self):
        con = sqlite3.connect(f"file:{self.out}?mode=ro", uri=True)
        called = {(s, o) for s, o in con.execute("SELECT DISTINCT service, operation FROM api_call")}
        con.close()
        self.assertTrue(called)
        self.assertEqual(sorted(called & NEVER_CALLED), [])


if __name__ == "__main__":
    unittest.main()
