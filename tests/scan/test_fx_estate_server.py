"""Fixture estate through a ThreadedMotoServer on 127.0.0.1 (no mock_aws active), and the refusal paths.
Same names/structure as the in-process build (ids are only stable in-process; see estate.py docstring)."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import unittest

for k, v in (("AWS_ACCESS_KEY_ID", "testing"), ("AWS_SECRET_ACCESS_KEY", "testing"), ("AWS_SESSION_TOKEN", "testing"),
             ("AWS_CONFIG_FILE", "/dev/null"), ("AWS_SHARED_CREDENTIALS_FILE", "/dev/null"),
             ("AWS_EC2_METADATA_DISABLED", "true"), ("CMAP_OFFLINE", "1")):
    os.environ[k] = v
os.environ.pop("AWS_PROFILE", None)
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/scan (fixtures)
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from moto import mock_aws  # noqa: E402

from fixtures import estate as E  # noqa: E402


class TestEstateServer(unittest.TestCase):
    def test_refuses_without_moto(self):
        self.assertFalse(E._mock_active())
        with self.assertRaisesRegex(RuntimeError, "no active moto"):
            E.build()
        with self.assertRaisesRegex(RuntimeError, "not local"):
            E.build(endpoint_url="https://ec2.us-east-1.amazonaws.com")
        with self.assertRaisesRegex(RuntimeError, "not local"):
            E.reset_server("http://10.0.0.1:5000")

    def test_threaded_server_same_structure(self):
        from moto.server import ThreadedMotoServer
        with mock_aws():
            ref = E.signature(E.build())
        srv = ThreadedMotoServer(ip_address="127.0.0.1", port=0, verbose=False)
        srv.start()
        try:
            host, port = srv.get_host_and_port()
            ep = f"http://{host}:{port}"
            E.reset_server(ep)                     # start from empty backends whatever ran before
            info = E.build(endpoint_url=ep)
            self.assertTrue(info.sample_ids)
            self.assertEqual(set(info.gaps), set(E.KNOWN_RUNTIME_GAPS))
            self.assertEqual(E.signature(info), ref)
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main()
