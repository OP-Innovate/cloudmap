"""Shared setup for Tier B tests (import first): fake credentials, offline switch, no ~/.aws, import path.

    SP/motoenv/bin/python -m unittest discover -s POC/scanner/tests -p 'test_tb_*.py' -v
"""
import os
import sys

FAKE_ENV = dict(AWS_ACCESS_KEY_ID="testing", AWS_SECRET_ACCESS_KEY="testing", AWS_SESSION_TOKEN="testing",
                AWS_CONFIG_FILE="/dev/null", AWS_SHARED_CREDENTIALS_FILE="/dev/null",
                AWS_EC2_METADATA_DISABLED="true", CMAP_OFFLINE="1", AWS_DEFAULT_REGION="us-east-1")
os.environ.update(FAKE_ENV)
os.environ.pop("AWS_PROFILE", None)
os.environ.pop("AWS_DATA_PATH", None)
_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROOT = os.path.join(_REPO, "src")  # import root of cloudmap.scan
POC_INVENTORY = os.path.join(_REPO, "poc", "inventory")  # frozen reference inventories + reader.py
if os.path.dirname(os.path.abspath(__file__)) not in sys.path:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
