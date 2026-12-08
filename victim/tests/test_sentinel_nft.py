import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
import sentinel_nft as nft


class FakeNft:
    """Stands in for subprocess.run; records every nft call."""

    def __init__(self, replies=None):
        self.calls = []
        self.replies = replies or {}

    def __call__(self, argv, input=None, capture_output=None, text=None):
        self.calls.append((argv, input))
        key = " ".join(argv[1:3])
        rc, out, err = self.replies.get(key, (0, "", ""))
        return subprocess.CompletedProcess(argv, rc, out, err)


class NftTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.wl = os.path.join(self.tmp.name, "whitelist")
        with open(self.wl, "w") as f:
            f.write("# lab\n192.168.56.1\n192.168.56.10  # victim\n10.9.0.0/24\n")

    def tearDown(self):
        self.tmp.cleanup()

    def call(self, argv, fake=None):
        fake = fake or FakeNft()
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = nft.main(argv, run=fake, whitelist_path=self.wl)
        return rc, json.loads(buf.getvalue()), fake

    def test_block_adds_element_with_timeout(self):
        rc, out, fake = self.call(["block", "192.168.56.20", "--ttl", "120"])
        self.assertEqual((rc, out["ok"], out["ttl"]), (0, True, 120))
        added = [a for a, _ in fake.calls if "add" in a][0]
        self.assertEqual(added, [nft.NFT, "add", "element", "inet", "sentinel", "blocklist",
                                 "{ 192.168.56.20 timeout 120s }"])

    def test_default_ttl(self):
        _, out, _ = self.call(["block", "203.0.113.7"])
        self.assertEqual(out["ttl"], nft.DEFAULT_TTL)

    def test_whitelisted_address_and_range_are_never_blocked(self):
        for ip in ("192.168.56.1", "192.168.56.10", "10.9.0.77"):
            rc, out, fake = self.call(["block", ip])
            self.assertEqual((rc, out["error"]), (2, "refused"), ip)
            self.assertEqual(fake.calls, [], ip)           # nft was never even called

    def test_invalid_and_dangerous_ip_values_are_refused(self):
        bad = ["abc", "1.2.3", "1.2.3.4/24", "::1", "2001:db8::1", "127.0.0.1", "0.0.0.0",
               "224.0.0.1", "255.255.255.255", "1.2.3.4; reboot", "1.2.3.4 } ; flush ruleset ; {",
               "$(id)", "", " 1.2.3.4"]
        for ip in bad:
            rc, out, fake = self.call(["block", ip])
            self.assertEqual(rc, 2, repr(ip))
            self.assertEqual(fake.calls, [], repr(ip))

    def test_ttl_limits(self):
        for ttl in ("0", "9", "3601", "-5", "999999"):
            rc, _, fake = self.call(["block", "203.0.113.7", "--ttl", ttl])
            self.assertEqual(rc, 2, ttl)
            self.assertEqual(fake.calls, [], ttl)
        for ttl in ("10", "3600"):
            self.assertEqual(self.call(["block", "203.0.113.7", "--ttl", ttl])[0], 0, ttl)

    def test_missing_whitelist_refuses_to_block(self):
        os.remove(self.wl)
        rc, out, fake = self.call(["block", "203.0.113.7"])
        self.assertEqual((rc, out["error"], fake.calls), (2, "refused", []))

    def test_repeated_block_deletes_first_to_refresh_timer(self):
        _, _, fake = self.call(["block", "203.0.113.7"])
        verbs = [a[1] for a, _ in fake.calls]
        self.assertEqual(verbs, ["delete", "add"])

    # Block 8 (U1): a block also closes the blocked address's open sessions, so a frozen session cannot resume
    SS_OUT = ("State Recv-Q Send-Q Local Address:Port Peer Address:Port\n"
              "ESTAB 0      0      192.168.56.10:22   192.168.56.24:41234\n")

    def test_block_kill_runs_ss_for_ip_only(self):
        fake = FakeNft({"-K -t": (0, self.SS_OUT, "")})
        rc, out, fake = self.call(["block", "192.168.56.24", "--ttl", "120", "--kill"], fake)
        self.assertEqual(rc, 0)
        self.assertEqual(fake.calls[-1][0], ["/usr/bin/ss", "-K", "-t", "-n", "dst", "192.168.56.24"])
        self.assertTrue(any("add" in a for a, _ in fake.calls[:-1]))      # the set element is added first
        self.assertEqual((out["ok"], out["killed"]), (True, 1))
        self.assertNotIn("kill_error", out)

    def test_block_kill_counts_zero_when_nothing_open(self):
        fake = FakeNft({"-K -t": (0, "State Recv-Q Send-Q Local Address:Port Peer Address:Port\n", "")})
        _, out, _ = self.call(["block", "192.168.56.24", "--kill"], fake)
        self.assertEqual(out["killed"], 0)

    def test_block_without_kill_never_runs_ss(self):
        _, out, fake = self.call(["block", "192.168.56.24", "--ttl", "120"])
        self.assertFalse(any(a[0] == nft.SS for a, _ in fake.calls))
        self.assertNotIn("killed", out)

    def test_whitelisted_ip_never_killed(self):
        rc, out, fake = self.call(["block", "192.168.56.1", "--kill"])
        self.assertEqual((rc, out["error"], fake.calls), (2, "refused", []))

    def test_kill_failure_keeps_block(self):
        fake = FakeNft({"-K -t": (1, "", "Operation not supported")})
        rc, out, _ = self.call(["block", "192.168.56.24", "--kill"], fake)
        self.assertEqual((rc, out["ok"], out["killed"]), (0, True, 0))
        self.assertIn("Operation not supported", out["kill_error"])

    def test_kill_missing_ss_keeps_block(self):
        def run(argv, input=None, capture_output=None, text=None):
            if argv[0] == nft.SS:
                raise FileNotFoundError("ss")
            return subprocess.CompletedProcess(argv, 0, "", "")
        rc, out, _ = self.call(["block", "192.168.56.24", "--kill"], run)
        self.assertEqual((rc, out["ok"], out["killed"]), (0, True, 0))
        self.assertIn("ss", out["kill_error"])

    def test_unblock_reports_whether_it_was_blocked(self):
        _, out, _ = self.call(["unblock", "203.0.113.7"])
        self.assertTrue(out["was_blocked"])
        fake = FakeNft({"delete element": (1, "", "Error: Could not process rule: No such file or directory")})
        rc, out, _ = self.call(["unblock", "203.0.113.7"], fake)
        self.assertEqual((rc, out["was_blocked"]), (0, False))

    def test_unblock_validates_ip(self):
        self.assertEqual(self.call(["unblock", "not-an-ip"])[0], 2)

    def test_nft_failure_is_reported(self):
        fake = FakeNft({"add element": (1, "", "Error: No such file or directory")})
        rc, out, _ = self.call(["block", "203.0.113.7"], fake)
        self.assertEqual((rc, out["error"]), (3, "nft"))

    def test_setup_sends_ruleset_on_stdin(self):
        rc, _, fake = self.call(["setup"])
        argv, stdin = fake.calls[0]
        self.assertEqual((rc, argv), (0, [nft.NFT, "-f", "-"]))
        self.assertIn("flags timeout", stdin)
        self.assertIn("ip saddr @blocklist drop", stdin)

    def test_list_parses_both_element_shapes(self):
        sample = {"nftables": [{"metainfo": {}}, {"set": {"name": "blocklist", "elem": [
            {"elem": {"val": "203.0.113.7", "timeout": 600, "expires": 590}}, "198.51.100.9"]}}]}
        fake = FakeNft({"-j list": (0, json.dumps(sample), "")})
        rc, out, _ = self.call(["list"], fake)
        self.assertEqual(out["blocked"], [{"ip": "203.0.113.7", "expires_in": 590, "ttl": 600},
                                          {"ip": "198.51.100.9", "expires_in": None, "ttl": None}])

    def test_list_of_empty_set(self):
        fake = FakeNft({"-j list": (0, json.dumps({"nftables": [{"set": {"name": "blocklist"}}]}), "")})
        self.assertEqual(self.call(["list"], fake)[1]["blocked"], [])

    def test_no_shell_is_ever_used(self):
        _, _, fake = self.call(["block", "203.0.113.7"])
        for argv, _ in fake.calls:
            self.assertIsInstance(argv, list)


if __name__ == "__main__":
    unittest.main()
