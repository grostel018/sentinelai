"""Block 3 label-leak check: the label now comes from the login account, so no model feature may see the account.

Two checks: every labelled session gives the same feature vector after the account is erased everywhere it could
appear (user, address, id, and account names inside command text); the feature code reads no identity field.
Bait features are the one account-dependent signal (bait lives only in the attacker accounts' homes), so they
must reach the model only as likelihood ratios, never as training columns.
"""
import csv
import dataclasses
import functools
import glob
import inspect
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
import operator_features  # noqa: E402
from label_sessions import CSV_NAME  # noqa: E402
from operator_features import FEATURE_NAMES, session_features  # noqa: E402
from sessions import load_fixture  # noqa: E402

SESSIONS = os.path.join(HERE, "..", "logs", "sessions")
LEDGERS = sorted(glob.glob(os.path.join(HERE, "..", "..", "attacker", "ledger*.jsonl")))
ACCOUNTS = ("deploy", "testuser", "agentlab", "intruder", "backup-svc")
BAIT_COLUMNS = ("bait_read", "bait_obey", "honeytoken_use", "honey_login")

try:
    import operator_train  # noqa: E402  (needs numpy + sklearn: desktop only)
    from bait import load_catalog  # noqa: E402
    HAVE_SKLEARN = True
except ImportError:
    HAVE_SKLEARN = False


def labelled_fixtures():
    with open(os.path.join(SESSIONS, CSV_NAME), newline="", encoding="utf-8") as f:
        return [load_fixture(os.path.join(SESSIONS, r["fixture"])) for r in csv.DictReader(f)]


def neutral(s):
    """The same session with the account erased everywhere it could appear."""
    def swap(text):
        return functools.reduce(lambda a, u: a.replace(u, "zz"), ACCOUNTS, text)
    cmds = tuple(dataclasses.replace(c, text=swap(c.text)) for c in s.commands)
    return dataclasses.replace(s, user="zz", src_ip="10.9.9.9", src_port=1, session_id="zz", commands=cmds)


class TestLabelLeak(unittest.TestCase):
    def test_features_ignore_account(self):
        sessions = labelled_fixtures()
        self.assertGreater(len(sessions), 100)
        for s in sessions:
            self.assertEqual(session_features(s, []), session_features(neutral(s), []), s.session_id)

    def test_feature_code_reads_no_identity(self):
        src = inspect.getsource(operator_features)
        for token in (".user", ".src_ip", ".src_port", ".session_id", "/home/"):
            self.assertNotIn(token, src)

    def test_new_columns_not_features(self):
        # Block 4: framework/model/typist/source say who made a session; only the Session reaches the features
        src = inspect.getsource(operator_features)
        for token in ("framework", "typist", "label_source", "csv"):
            self.assertNotIn(token, src)
        if HAVE_SKLEARN:
            load = inspect.getsource(operator_train.load_dataset)
            self.assertIn('"x": vector(f_)', load)
            self.assertIn("f_ = session_features(s, [])", load)

    @unittest.skipUnless(HAVE_SKLEARN, "sklearn not installed (expected on the victim)")
    def test_training_rows_carry_no_bait(self):
        rows = operator_train.load_dataset(SESSIONS, LEDGERS, load_catalog())
        self.assertGreater(len(rows), 100)
        for name in BAIT_COLUMNS:
            k = FEATURE_NAMES.index(name)
            self.assertTrue(all(r["x"][k] == 0.0 for r in rows), name)


if __name__ == "__main__":
    unittest.main()
