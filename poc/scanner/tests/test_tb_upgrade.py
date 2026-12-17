"""The "botocore upgrade" proof: a service botocore did not ship (a FAKE model injected through the loader's
search path) gets a working Tier B collector with zero cloudmap code.  Calls are answered by botocore's
Stubber (no network, fake credentials); the collector only sees botocore responses, as with the engine."""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest

import test_tb__env  # noqa: F401

import botocore.session  # noqa: E402
from botocore.stub import Stubber  # noqa: E402

from cloudmap_scan.collectors.modeldriven import collector as C, graph as G  # noqa: E402
from cloudmap_scan.collectors.modeldriven.classify import is_refused  # noqa: E402

SVC = "cloudwidget"
ACCT, R = "111122223333", "eu-west-1"


def _model():
    s = lambda **kw: dict(type="string", **kw)  # noqa: E731
    shapes = {
        "String": s(), "Token": s(),
        "SecretString": s(sensitive=True),
        "WidgetName": s(), "Arn": s(),
        "ListWidgetsRequest": {"type": "structure", "members": {"NextToken": {"shape": "Token"}}},
        "ListWidgetsResponse": {"type": "structure", "members": {"Widgets": {"shape": "WidgetList"},
                                                                 "NextToken": {"shape": "Token"}}},
        "WidgetList": {"type": "list", "member": {"shape": "WidgetSummary"}},
        "WidgetSummary": {"type": "structure", "members": {"WidgetName": {"shape": "WidgetName"},
                                                           "WidgetArn": {"shape": "Arn"}}},
        "DescribeWidgetRequest": {"type": "structure", "required": ["WidgetName"],
                                  "members": {"WidgetName": {"shape": "WidgetName"}}},
        "DescribeWidgetResponse": {"type": "structure", "members": {"Widget": {"shape": "Widget"}}},
        "Widget": {"type": "structure", "members": {"WidgetName": {"shape": "WidgetName"}, "WidgetArn": {"shape": "Arn"},
                                                    "Color": {"shape": "String"}, "ApiKey": {"shape": "SecretString"},
                                                    "TargetQueueArn": {"shape": "Arn"}}},
        "ListTagsForResourceRequest": {"type": "structure", "required": ["ResourceArn"],
                                       "members": {"ResourceArn": {"shape": "Arn"}}},
        "ListTagsForResourceResponse": {"type": "structure", "members": {"Tags": {"shape": "TagMap"}}},
        "TagMap": {"type": "map", "key": {"shape": "String"}, "value": {"shape": "String"}},
        "GetWidgetSettingsRequest": {"type": "structure", "members": {}},
        "GetWidgetSettingsResponse": {"type": "structure", "members": {"DefaultColor": {"shape": "String"}}},
        "GetWidgetContentRequest": {"type": "structure", "required": ["WidgetName"],
                                    "members": {"WidgetName": {"shape": "WidgetName"}}},
        "GetWidgetContentResponse": {"type": "structure", "members": {"Body": {"shape": "String"}}},
        "DeleteWidgetRequest": {"type": "structure", "required": ["WidgetName"],
                                "members": {"WidgetName": {"shape": "WidgetName"}}},
        "DeleteWidgetResponse": {"type": "structure", "members": {}},
    }
    ops = {}
    for name in ("ListWidgets", "DescribeWidget", "ListTagsForResource", "GetWidgetSettings", "GetWidgetContent",
                 "DeleteWidget"):
        ops[name] = {"name": name, "http": {"method": "POST", "requestUri": "/"},
                     "input": {"shape": f"{name}Request"}, "output": {"shape": f"{name}Response"}}
    return {"version": "2.0",
            "metadata": {"apiVersion": "2030-01-01", "endpointPrefix": SVC, "jsonVersion": "1.1", "protocol": "json",
                         "serviceFullName": "Fake Cloud Widget Service", "serviceId": "CloudWidget",
                         "signatureVersion": "v4", "targetPrefix": "CloudWidget_20300101", "uid": f"{SVC}-2030-01-01"},
            "operations": ops, "shapes": shapes}


class BotocoreUpgrade(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="tb-fake-botocore-")
        d = os.path.join(cls.tmp, SVC, "2030-01-01")
        os.makedirs(d)
        with open(os.path.join(d, "service-2.json"), "w") as f:
            json.dump(_model(), f)
        with open(os.path.join(d, "paginators-1.json"), "w") as f:
            json.dump({"pagination": {"ListWidgets": {"input_token": "NextToken", "output_token": "NextToken",
                                                      "result_key": "Widgets"}}}, f)
        cls.session = G.make_session([cls.tmp])

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_bundled_botocore_does_not_know_it(self):
        self.assertNotIn(SVC, G.make_session().get_available_services())
        self.assertIn(SVC, self.session.get_available_services())

    def test_graph_and_allowlist(self):
        g = G.build_graph(SVC, self.session)
        self.assertEqual(g.scope, "regional")          # no endpoints.json entry: assumed everywhere
        self.assertIsNone(g.regions)
        self.assertIn("GetWidgetSettings", g.singletons)
        k = g.kinds["WidgetSummary"]
        self.assertEqual(k.type, "botocore::cloudwidget::WidgetSummary")
        self.assertEqual(k.list_ops, ["ListWidgets"])
        self.assertEqual(k.arn.path, ("WidgetArn",))
        det = {d.op: d for d in k.details}
        self.assertEqual(det["DescribeWidget"].bind["WidgetName"].path, ("WidgetName",))
        self.assertEqual(det["ListTagsForResource"].bind["ResourceArn"].kind, "arn")
        self.assertEqual(g.skipped.get("GetWidgetContent"), "flagged")   # Content$ -> review list, not called
        col = C.build_collectors([SVC], session=self.session)[0]
        self.assertEqual(set(col.ops), {"ListWidgets", "DescribeWidget", "ListTagsForResource", "GetWidgetSettings"})
        self.assertNotIn("DeleteWidget", col.ops)
        self.assertFalse(any(is_refused(SVC, o) for o in col.ops))

    def test_collects_with_zero_code(self):
        col = C.build_collectors([SVC], session=self.session)[0]
        client = self.session.create_client(SVC, region_name=R, endpoint_url="http://127.0.0.1:1",
                                            aws_access_key_id="testing", aws_secret_access_key="testing")
        arn = f"arn:aws:cloudwidget:{R}:{ACCT}:widget/blue"
        with Stubber(client) as st:
            st.add_response("get_widget_settings", {"DefaultColor": "blue"})
            st.add_response("list_widgets", {"Widgets": [{"WidgetName": "blue", "WidgetArn": arn}]})
            st.add_response("describe_widget", {"Widget": {"WidgetName": "blue", "WidgetArn": arn, "Color": "blue",
                                                           "ApiKey": "cmap:redacted:v1:secret:fp=none:len=16-31:rule=botocore.sensitive",
                                                           "TargetQueueArn": f"arn:aws:sqs:{R}:{ACCT}:orders"}},
                            {"WidgetName": "blue"})
            st.add_response("list_tags_for_resource", {"Tags": {"env": "prod"}}, {"ResourceArn": arn})
            ctx = C.SimpleCtx(ACCT, R)
            log = C.drive(col, ctx, lambda svc, reg: client)
            st.assert_no_pending_responses()
        self.assertEqual([c.op for c, o in log if o == "ok"],
                         ["GetWidgetSettings", "ListWidgets", "DescribeWidget", "ListTagsForResource"])
        res = [r for r in ctx.store.values() if r.type == "botocore::cloudwidget::WidgetSummary"]
        self.assertEqual(len(res), 1)
        r = res[0]
        self.assertEqual(r.provider_id, arn)
        self.assertEqual(r.uid_parts, (arn,))
        self.assertEqual(r.name, "blue")
        self.assertEqual(r.tags, {"env": "prod"})
        self.assertEqual(r.configuration["DescribeWidget"]["Widget"]["Color"], "blue")
        self.assertEqual(r.configuration["DescribeWidget"]["Widget"]["TargetQueueArn"], f"arn:aws:sqs:{R}:{ACCT}:orders")
        settings = [r for r in ctx.store.values() if r.type == "botocore::cloudwidget::WidgetSettings"]
        self.assertEqual(settings[0].configuration, {"GetWidgetSettings": {"DefaultColor": "blue"}})
        self.assertEqual(settings[0].provider_id, f"arn:cmap:cloudwidget:{R}:{ACCT}:WidgetSettings/default")


if __name__ == "__main__":
    unittest.main(verbosity=2)
