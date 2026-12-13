"""model_card.py renders docs/model-card.md from docs/operator-results.json: the nine Mitchell et al. sections, every
number copied from the results file (so the card can never drift from them). Standard library only."""
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
import model_card as mc

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(REPO)
RESULTS = os.path.join(REPO, "docs", "operator-results.json")


def _results():
    with open(RESULTS, encoding="utf-8") as f:
        return json.load(f)


@unittest.skipUnless(os.path.isfile(os.path.join(REPO, "docs", "README.md")), "docs/ not shipped to the victim")
class TestModelCard(unittest.TestCase):
    def setUp(self):
        self.res = _results()
        self.md = mc.render(self.res)

    def test_nine_sections_in_order(self):
        heads = [l[3:] for l in self.md.splitlines() if l.startswith("## ")]
        self.assertEqual(heads, list(mc.SECTIONS))

    def test_numbers_come_from_the_results(self):
        d = self.res["deployed"]
        m = self.res["cv"][d["kind"]]
        self.assertIn(f"{m['f1_macro']:.3f}", self.md)
        self.assertIn(f"{self.res['n']} labelled sessions", self.md)
        self.assertIn(d["kind"], self.md)
        self.assertIn(f"threshold {d['threshold']}", self.md)
        human = self.res["policy_replay"]["lab"]["two_key"]["human"]
        self.assertIn(f"{human['k']} of {human['n']}", self.md)

    def test_every_limit_is_listed(self):
        for lim in self.res["limits"]:
            self.assertIn(lim, self.md)

    def test_committed_card_is_current(self):
        with open(os.path.join(REPO, "docs", "model-card.md"), encoding="utf-8") as f:
            self.assertEqual(f.read(), self.md, "docs/model-card.md is stale: run python victim/model_card.py")

    def test_works_without_optional_parts(self):
        res = dict(self.res)
        for k in ("calibration", "external", "held_out_framework"):
            res.pop(k, None)
        res["deployed"] = dict(res["deployed"], threshold=None)
        md = mc.render(res)
        self.assertIn("never blocks on the model alone", md)
        self.assertNotIn("None", md)

    def test_main_writes_file(self):
        tmp = tempfile.mkdtemp()
        try:
            out = os.path.join(tmp, "card.md")
            mc.main(["--results", RESULTS, "--out", out])
            with open(out, encoding="utf-8") as f:
                self.assertEqual(f.read(), self.md)
        finally:
            shutil.rmtree(tmp)


if __name__ == "__main__":
    unittest.main()
