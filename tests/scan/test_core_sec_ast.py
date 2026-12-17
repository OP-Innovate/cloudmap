"""AST test (core.md §6 W1 item 13): only engine/sessions.py may create botocore sessions or clients.

Fails if ``boto3``, ``botocore.session`` or ``create_client`` appears in code under src/ outside
src/cloudmap/scan/engine/sessions.py (imports, attribute access, names, and import_module/__import__ strings;
comments and docstrings do not count).

Documented exception, model loading only (Tier B reads botocore service models, it never builds a client):
MODEL_ONLY files may use ``botocore.session`` and nothing else on this list. The list may only shrink."""
from __future__ import annotations

import test_core__env as env  # noqa: F401  (safety prologue first)

import ast
import unittest

SRC = env.SRC
SESSIONS = "cloudmap/scan/engine/sessions.py"
MODEL_ONLY = {"cloudmap/scan/collectors/modeldriven/classify.py", "cloudmap/scan/collectors/modeldriven/graph.py"}


def _dotted(node) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def findings(tree: ast.AST) -> list[tuple[int, str]]:
    """(line, what) for every forbidden use in a module."""
    out = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.name == "boto3" or a.name.startswith("boto3."):
                    out.append((n.lineno, "boto3"))
                elif a.name == "botocore.session" or a.name.startswith("botocore.session."):
                    out.append((n.lineno, "botocore.session"))
        elif isinstance(n, ast.ImportFrom):
            mod = n.module or ""
            names = {a.name for a in n.names}
            if mod == "boto3" or mod.startswith("boto3."):
                out.append((n.lineno, "boto3"))
            elif mod == "botocore.session" or mod.startswith("botocore.session.") or \
                    (mod == "botocore" and "session" in names):
                out.append((n.lineno, "botocore.session"))
            if "create_client" in names:
                out.append((n.lineno, "create_client"))
        elif isinstance(n, ast.Attribute):
            if n.attr == "create_client":
                out.append((n.lineno, "create_client"))
            elif _dotted(n) == "botocore.session":
                out.append((n.lineno, "botocore.session"))
        elif isinstance(n, ast.Name) and n.id in ("boto3", "create_client"):
            out.append((n.lineno, n.id))
        elif isinstance(n, ast.Call) and _dotted(n.func).split(".")[-1] in ("import_module", "__import__") \
                and n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str):
            v = n.args[0].value
            if v == "boto3" or v.startswith("boto3."):
                out.append((n.lineno, "boto3"))
            elif v.startswith("botocore.session"):
                out.append((n.lineno, "botocore.session"))
    return sorted(set(out))


class TestOnlySessionsCreatesClients(unittest.TestCase):
    def test_src_tree(self):
        bad, model_only_used = [], set()
        for path in sorted(SRC.rglob("*.py")):
            rel = path.relative_to(SRC).as_posix()
            if rel == SESSIONS:
                continue
            for line, what in findings(ast.parse(path.read_text(encoding="utf-8"), filename=rel)):
                if rel in MODEL_ONLY and what == "botocore.session":
                    model_only_used.add(rel)
                    continue
                bad.append(f"{rel}:{line}: {what}")
        self.assertEqual(bad, [], "only engine/sessions.py may create sessions/clients")
        self.assertEqual(model_only_used, MODEL_ONLY, "an exception is no longer needed: remove it from MODEL_ONLY")
        self.assertTrue((SRC / SESSIONS).exists())

    def test_detector(self):
        src = ("import boto3\nimport botocore.session\nfrom botocore import session\nfrom boto3.session import Session\n"
               "import importlib\nx = importlib.import_module('boto3')\ny = s.create_client('ec2')\n"
               "z = botocore.session.get_session()\n'''boto3 in a docstring is fine'''\n# create_client in a comment\n")
        kinds = [w for _, w in findings(ast.parse(src))]
        self.assertEqual(sorted(set(kinds)), ["boto3", "botocore.session", "create_client"])
        self.assertEqual(len([1 for line, _ in findings(ast.parse(src)) if line >= 9]), 0)


if __name__ == "__main__":
    unittest.main()
