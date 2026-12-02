"""requirements.txt pins every third-party package the repo imports (self-review I20)."""
import ast
import importlib.metadata
import os
import re
import sys
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REQS = os.path.join(REPO, "requirements.txt")
KALI_REQS = os.path.join(REPO, "attacker", "agent", "requirements-kali.txt")   # the agents' venv on Kali (Block 4)
SCAN_DIRS = ("victim", "deploy", "attacker", "ml_study")
IMPORT_TO_DIST = {"sklearn": "scikit-learn", "dotenv": "python-dotenv", "PIL": "pillow",
                  "dateutil": "python-dateutil", "yaml": "pyyaml", "minisweagent": "mini-swe-agent"}
PIN = re.compile(r"^([A-Za-z0-9_.-]+)==(\S+)$")


def read_pins(path=REQS):
    pins = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                m = PIN.match(line)
                pins[m.group(1).lower() if m else line] = m.group(2) if m else None
    return pins


def python_files():
    for d in SCAN_DIRS:
        for root, dirs, files in os.walk(os.path.join(REPO, d)):
            dirs[:] = [x for x in dirs if x not in ("__pycache__", "venv", ".venv")]
            for name in files:
                if name.endswith(".py"):
                    yield os.path.join(root, name)


def local_module_names():
    names = set()
    for root, dirs, files in os.walk(REPO):
        dirs[:] = [x for x in dirs if not x.startswith(".") and x not in ("__pycache__", "venv")]
        names.update(x for x in dirs)
        names.update(f[:-3] for f in files if f.endswith(".py"))
    return names


def third_party_imports():
    local = local_module_names()
    found = {}
    for path in python_files():
        with open(path, encoding="utf-8") as f:
            tree = ast.parse(f.read(), path)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                mods = [node.module]
            else:
                continue
            for mod in mods:
                top = mod.split(".")[0]
                if top in sys.stdlib_module_names or top == "__future__" or top in local:
                    continue
                found.setdefault(top, os.path.relpath(path, REPO))
    return found


class RequirementsTest(unittest.TestCase):
    def test_file_exists_and_every_line_is_pinned(self):
        self.assertTrue(os.path.exists(REQS), "requirements.txt missing")
        pins = read_pins()
        self.assertTrue(pins)
        for name, version in pins.items():
            self.assertIsNotNone(version, f"not pinned with ==: {name}")

    def test_kali_file_every_line_pinned(self):
        pins = read_pins(KALI_REQS)
        self.assertIn("mini-swe-agent", pins)
        for name, version in pins.items():
            self.assertIsNotNone(version, f"not pinned with ==: {name}")

    def test_every_third_party_import_is_pinned(self):
        pins = {**read_pins(), **read_pins(KALI_REQS)}
        for mod, where in third_party_imports().items():
            dist = IMPORT_TO_DIST.get(mod, mod).lower()
            self.assertIn(dist, pins, f"{mod} (imported in {where}) has no pin in requirements.txt")

    def test_installed_versions_match_pins(self):
        # Only the training environment is pinned. The victim has no scikit-learn, and its OS ships
        # unrelated python3-* packages (e.g. packaging 26.0 on Ubuntu 26.04) that our code never imports.
        try:
            importlib.metadata.version("scikit-learn")
        except importlib.metadata.PackageNotFoundError:
            self.skipTest("not the training environment (expected on the victim: stdlib only)")
        for dist, version in read_pins().items():
            try:
                installed = importlib.metadata.version(dist)
            except importlib.metadata.PackageNotFoundError:
                self.fail(f"{dist} pinned but not installed")
            self.assertEqual(installed, version, dist)


if __name__ == "__main__":
    unittest.main()
