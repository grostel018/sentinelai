import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
from envload import load_env


class EnvLoadTest(unittest.TestCase):
    def setUp(self):
        self.saved = os.environ.pop("SENTINEL_TEST_KEY", None)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, ".env")

    def tearDown(self):
        os.environ.pop("SENTINEL_TEST_KEY", None)
        if self.saved is not None:
            os.environ["SENTINEL_TEST_KEY"] = self.saved

    def write(self, text):
        with open(self.path, "w", encoding="utf-8") as f:
            f.write(text)

    def test_missing_file_is_ok(self):
        self.assertFalse(load_env(os.path.join(self.tmp.name, "nope")))

    def test_loads_key_and_strips_quotes(self):
        self.write('SENTINEL_TEST_KEY="sk-or-abc"\n')
        self.assertTrue(load_env(self.path))
        self.assertEqual(os.environ["SENTINEL_TEST_KEY"], "sk-or-abc")

    def test_comments_and_blanks_ignored(self):
        self.write("# a comment\n\nSENTINEL_TEST_KEY=plain\n")
        load_env(self.path)
        self.assertEqual(os.environ["SENTINEL_TEST_KEY"], "plain")

    def test_real_environment_wins(self):
        os.environ["SENTINEL_TEST_KEY"] = "from-env"
        self.write("SENTINEL_TEST_KEY=from-file\n")
        load_env(self.path)
        self.assertEqual(os.environ["SENTINEL_TEST_KEY"], "from-env")


if __name__ == "__main__":
    unittest.main()
