"""docs/code-tour.md maps what is on screen to the code behind it. Every link must resolve, and a link to a line
(#L<n>) must land on the definition of the symbol named in the link text (`decide` -> def/class decide)."""

import os
import re
import unittest

HERE = os.path.dirname(__file__)
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
TOUR = os.path.join(REPO, "docs", "code-tour.md")
LINK = re.compile(r"\[([^\]]+)\]\(([^)#\s]+)(?:#L(\d+))?\)")


@unittest.skipUnless(os.path.isfile(os.path.join(REPO, "docs", "README.md")), "docs/ not shipped to the victim")
class CodeTourTest(unittest.TestCase):
    def test_code_tour_links_resolve(self):
        with open(TOUR, encoding="utf-8") as f:
            text = f.read()
        links = LINK.findall(text)
        self.assertGreaterEqual(len(links), 12)
        for label, target, line in links:
            if target.startswith("http"):
                continue
            path = os.path.normpath(os.path.join(os.path.dirname(TOUR), target))
            self.assertTrue(os.path.exists(path), target)
            if not line:
                continue
            with open(path, encoding="utf-8") as f:
                lines = f.read().split("\n")
            n = int(line)
            self.assertLessEqual(n, len(lines), (target, n))
            symbol = re.search(r"`([\w.]+)`", label)
            self.assertIsNotNone(symbol, f"line link without a `symbol`: {label}")
            name = symbol.group(1).split(".")[-1]
            self.assertRegex(lines[n - 1], rf"^\s*(def|class)\s+{re.escape(name)}\b", (target, n, label))


if __name__ == "__main__":
    unittest.main()
