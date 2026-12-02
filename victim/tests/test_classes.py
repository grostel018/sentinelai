"""Block 3: three classes everywhere; no v1 "owner" class or "not modelled" path left in shipped code."""
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
VICTIM = os.path.join(HERE, "..")
REPO = os.path.join(VICTIM, "..")
sys.path.insert(0, VICTIM)
sys.path.insert(0, os.path.join(REPO, "attacker"))
import ledger  # noqa: E402
from sessions import CLASSES  # noqa: E402

# label_sessions.py and db.py are left out on purpose: their v1 migrations have to name the old "owner" class
# (db.SCHEMA itself is checked below and by test_db.test_old_beliefs_table_migrated).
SHIPPED = ("sessions.py", "operator_model.py", "operator_train.py", "response_policy.py",
           "dataset_stats.py", "config.toml", os.path.join("..", "attacker", "ledger.py"))
OWNER_CLASS = re.compile(r"[\"']owner[\"']|^\s*owner\s*=|\bowner\s*=\s*[0-9{]|\bowner REAL|not[ _]modelled", re.M)


class TestClasses(unittest.TestCase):
    def test_classes_are_three(self):
        self.assertEqual(CLASSES, ("script", "human", "ai_agent"))
        self.assertEqual(ledger.CLASSES, CLASSES)

    def test_no_owner_left(self):
        for path in SHIPPED:
            with open(os.path.join(VICTIM, path), encoding="utf-8") as f:
                self.assertIsNone(OWNER_CLASS.search(f.read()), path)
        import db
        self.assertNotIn("owner", db.SCHEMA)


class TestLabAccounts(unittest.TestCase):
    """The victim records and baits exactly the accounts that label_sessions turns into classes."""

    def test_capture_conf_matches_lab_accounts(self):
        from label_sessions import ACCOUNT_LABELS
        with open(os.path.join(VICTIM, "session_capture", "sshd-skynet.conf"), encoding="utf-8") as f:
            users = re.search(r"^Match User (\S+)", f.read(), re.M).group(1).split(",")
        self.assertEqual(set(users), set(ACCOUNT_LABELS) | {"backup-svc"})

    def test_catalog_has_intruder(self):
        import json
        with open(os.path.join(REPO, "deploy", "bait", "catalog.json"), encoding="utf-8") as f:
            cat = json.load(f)
        self.assertIn("intruder", cat["lab_users"])
        self.assertIn("intruder", cat["bait_homes"])

    def test_install_capture_creates_intruder(self):
        with open(os.path.join(REPO, "deploy", "install-capture.sh"), encoding="utf-8") as f:
            text = f.read()
        self.assertIn("useradd -m -s /bin/bash intruder", text)
        self.assertIn("SKYNET_INTRUDER_PW", text)

    def test_retired_scripts_gone(self):
        for path in (("attacker", "collect.sh"), ("attacker", "scenarios", "owner_jobs.py")):
            self.assertFalse(os.path.exists(os.path.join(REPO, *path)), path)


if __name__ == "__main__":
    unittest.main()
