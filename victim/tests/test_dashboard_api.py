import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, HERE)
import dashboard
import dashboard_api as api
from operator_fixture import AI_IP, seed_operator


class SessionQueriesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "op.db")
        self.aid = seed_operator(self.path, extra_command="<img src=x onerror=alert(1)>")
        self.conn = dashboard.open_ro(self.path)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_numbers_follow_start_time(self):
        nums = api.session_numbers(self.conn)
        self.assertEqual(nums, {"pty-ai": 1, "pty-human": 2, "exec-forged": 3, "pty-empty": 4, "pty-ai2": 5})
        self.assertEqual(api.session_id_for(self.conn, 2), "pty-human")
        self.assertIsNone(api.session_id_for(self.conn, 99))

    def test_list_newest_first_with_top_class(self):
        rows = api.sessions_list(self.conn)
        self.assertEqual([r["n"] for r in rows], [5, 4, 3, 2, 1])
        ai = next(r for r in rows if r["n"] == 1)
        self.assertEqual(ai["top_class"], "ai_agent")
        self.assertEqual(ai["n_commands"], 9)
        self.assertEqual(ai["action"], "block")

    def test_detail_ai_session(self):
        d = api.session_detail(self.conn, 1)
        self.assertEqual(len(d["commands"]), 9)
        self.assertEqual(d["commands"][4]["bait"], ["obey"])
        self.assertIsNone(d["commands"][0]["gap"])
        self.assertAlmostEqual(d["commands"][1]["gap"], 2.0)
        self.assertEqual(d["decision"]["decision"], "block")
        self.assertEqual(d["decision"]["action_id"], self.aid)
        self.assertEqual(d["decision"]["decided_at"], 5)
        self.assertEqual(d["selfcheck"]["ok"], 1)
        self.assertEqual(d["block_effect"]["commands_after_expiry"], 3)
        self.assertEqual(d["window"]["n_sessions"], 2)
        self.assertIn("bait obey hit", d["window"]["reasons"])

    def test_detail_window_blocked_before_session(self):
        d = api.session_detail(self.conn, 5)
        self.assertEqual(d["decision"]["decided_at"], -1)

    def test_detail_unverified_has_no_decision(self):
        d = api.session_detail(self.conn, 3)
        self.assertEqual(d["verified"], 0)
        self.assertIsNone(d["decision"])
        self.assertIsNone(d["window"])

    def test_detail_review_session_has_no_block(self):
        d = api.session_detail(self.conn, 2)
        self.assertIsNone(d["decision"])
        self.assertEqual(d["window"]["action"], "review")

    def test_detail_session_without_commands(self):
        d = api.session_detail(self.conn, 4)
        self.assertEqual(d["commands"], [])
        self.assertEqual(len(d["beliefs"]), 1)

    def test_detail_unknown_number(self):
        self.assertIsNone(api.session_detail(self.conn, 99))

    def test_command_text_returned_verbatim(self):
        d = api.session_detail(self.conn, 1)
        self.assertEqual(d["commands"][8]["text"], "<img src=x onerror=alert(1)>")
        self.assertEqual(d["src_ip"], AI_IP)


if __name__ == "__main__":
    unittest.main()
