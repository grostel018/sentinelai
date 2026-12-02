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


if __name__ == "__main__":
    unittest.main()
