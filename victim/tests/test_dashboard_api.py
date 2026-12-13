import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, HERE)
import dashboard
import dashboard_api as api
from operator_fixture import AI_IP, HUMAN_IP, seed_operator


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

    def test_block_window_without_action_is_not_acted(self):
        import sqlite3
        w = sqlite3.connect(self.path)
        for t in ("selfchecks", "block_effects"):
            w.execute(f"DELETE FROM {t} WHERE action_id = ?", (self.aid,))
        w.execute("DELETE FROM actions WHERE id = ?", (self.aid,))
        w.commit()
        w.close()
        ai = next(r for r in api.sessions_list(self.conn) if r["n"] == 1)
        self.assertEqual(ai["action"], "block (not acted)")
        self.assertIsNone(api.session_detail(self.conn, 1)["decision"])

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

    def test_detail_no_block_when_window_downgraded_to_review(self):
        # A per-IP window can be re-assessed to 'review' after an earlier block action; a session in it
        # was not ultimately blocked, so its detail must not carry the stale block (dashboard list agrees).
        import sqlite3
        wid = api.session_detail(self.conn, 1)["window"]["window_id"]
        w = sqlite3.connect(self.path)
        w.execute("UPDATE ip_windows SET action = 'review' WHERE window_id = ?", (wid,))
        w.commit()
        w.close()
        d = api.session_detail(self.conn, 1)
        self.assertEqual(d["window"]["action"], "review")
        self.assertIsNone(d["decision"])
        self.assertEqual(next(r for r in api.sessions_list(self.conn) if r["n"] == 1)["action"], "review")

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

    # ---- attackers and the decision log (dashboard: surface data the page never showed) ----

    def test_attackers_one_row_per_address(self):
        rows = api.attackers(self.conn)
        by = {r["ip"]: r for r in rows}
        self.assertEqual(set(by), {AI_IP, HUMAN_IP})
        ai = by[AI_IP]
        self.assertEqual(ai["sessions"], 3)                 # pty-ai, exec-forged, pty-ai2
        self.assertEqual(ai["commands"], 12)                # 9 + 1 + 2
        self.assertEqual(ai["bait"], {"obey": 1})
        self.assertEqual(ai["verdict"], "block")
        self.assertEqual(ai["classes"]["ai_agent"], 3)
        self.assertEqual(rows[0]["ip"], AI_IP)              # most recently active first
        self.assertEqual(by[HUMAN_IP]["verdict"], "review")
        self.assertEqual(by[HUMAN_IP]["bait"], {})

    def test_decisions_newest_first_with_proof(self):
        rows = api.decisions(self.conn)
        self.assertEqual([r["decision"] for r in rows], ["review", "block"])
        blk = rows[1]
        self.assertEqual(blk["id"], self.aid)
        self.assertEqual(blk["session_n"], 1)
        self.assertEqual(blk["selfcheck"]["ok"], 1)
        self.assertEqual(blk["effect"]["commands_after_expiry"], 3)
        self.assertEqual(rows[0]["session_n"], 2)
        self.assertIsNone(rows[0]["selfcheck"])


REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
RESULTS = os.path.join(REPO, "docs", "operator-results.json")


def _numbers(obj):
    if isinstance(obj, bool):
        return
    if isinstance(obj, (int, float)):
        yield float(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _numbers(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from _numbers(v)


@unittest.skipUnless(os.path.isfile(os.path.join(REPO, "docs", "README.md")), "docs/ not shipped to the victim")
class ResultsSummaryTest(unittest.TestCase):
    def test_results_numbers_come_from_file(self):
        import json
        with open(RESULTS, encoding="utf-8") as f:
            source = set(_numbers(json.load(f)))
        summary = api.results_summary(RESULTS)
        missing = [x for x in _numbers(summary) if x not in source]
        self.assertEqual(missing, [])

    def test_results_five_metrics_per_model(self):
        models = api.results_summary(RESULTS)["models"]
        for name in ("decision_tree", "gaussian_nb", "knn", "random_forest", "dummy_prior"):
            for metric in ("accuracy", "precision_macro", "recall_macro", "f1_macro", "roc_auc_ovr_macro"):
                self.assertIn(metric, models[name], (name, metric))

    def test_results_confusion_of_deployed_model(self):
        s = api.results_summary(RESULTS)
        self.assertEqual(s["confusion"]["kind"], s["deployed"]["kind"])
        self.assertEqual(s["confusion"]["labels"], ["script", "human", "ai_agent"])
        self.assertEqual(len(s["confusion"]["matrix"]), 3)

    def test_results_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            api.results_summary(os.path.join(REPO, "nope.json"))

    def test_results_carry_dataset_headline(self):
        # the Overview band needs the dataset size at a glance: groups and feature count
        import json
        with open(RESULTS, encoding="utf-8") as f:
            r = json.load(f)
        s = api.results_summary(RESULTS)
        self.assertEqual(s["n_groups"], r["n_groups"])
        self.assertEqual(s["features"], r["features"])


if __name__ == "__main__":
    unittest.main()
