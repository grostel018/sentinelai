"""Block 8 T7: deploy/lab_clock.py sets the victim's clock from the desktop (it has no internet NTP), then Kali
re-syncs from the victim. The step is relative to the victim's own clock, so ssh login time does not matter."""

import os
import socket
import struct
import subprocess
import sys
import threading
import unittest
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "deploy"))

import lab_clock  # noqa: E402


class LabClockTest(unittest.TestCase):
    def test_step_cmd_subtracts_skew(self):
        cmd = lab_clock.step_cmd(-11438.32)
        self.assertIn("time.time() - -11438.320", cmd)
        self.assertTrue(cmd.startswith("sudo -n python3 -c"))

    def test_main_steps_victim_then_resyncs_kali(self):
        state = {"skew": -3.5}
        calls = []

        def probe():
            return state["skew"]

        def fake_run(cmd, **kw):
            calls.append(cmd)
            if "python3 -c" in cmd[-1]:
                state["skew"] = 0.02
            return subprocess.CompletedProcess(cmd, 0, "", "")

        rc = lab_clock.main([], run=fake_run, probe=probe, sleep=lambda s: None, host=lambda: None)
        self.assertEqual(rc, 0)
        remote = [c[-1] for c in calls]
        self.assertTrue(any("python3 -c" in r and "- -3.500" in r for r in remote))
        self.assertIn("sudo -n systemctl restart systemd-timesyncd", remote[-1])

    def test_main_leaves_a_good_clock_alone(self):
        calls = []
        fake_run = lambda cmd, **kw: calls.append(cmd) or subprocess.CompletedProcess(cmd, 0, "", "")
        self.assertEqual(lab_clock.main([], run=fake_run, probe=lambda: 0.05, sleep=lambda s: None, host=lambda: 0.1), 0)
        self.assertFalse(any("python3 -c" in c[-1] for c in calls))

    def test_skew_from_exchange_uses_the_short_round_trip(self):
        # login took seconds, but only the ready -> time exchange is timed: t_send 100.0, reply 100.2, remote 97.6
        self.assertAlmostEqual(lab_clock.skew_from_exchange(100.0, 97.6, 100.2), -2.5)


    def test_a_wrong_desktop_clock_stops_before_touching_the_lab(self):
        calls = []
        fake_run = lambda cmd, **kw: calls.append(cmd) or subprocess.CompletedProcess(cmd, 0, "", "")
        probe = lambda: self.fail("the victim must not be probed")
        self.assertEqual(lab_clock.main([], run=fake_run, probe=probe, sleep=lambda s: None, host=lambda: 5.56), 1)
        self.assertEqual(calls, [])

    def test_force_goes_on_with_a_wrong_desktop_clock(self):
        fake_run = lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", "")
        self.assertEqual(lab_clock.main(["--force"], run=fake_run, probe=lambda: 0.0, sleep=lambda s: None,
                                        host=lambda: 5.56), 0)

    def test_host_offset_reads_an_ntp_reply(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(srv.close)
        srv.bind(("127.0.0.1", 0))
        srv.settimeout(5)

        def serve():
            _, addr = srv.recvfrom(512)
            srv.sendto(b"\x1c\x02" + 38 * b"\0" + struct.pack("!II", lab_clock.NTP_EPOCH + 1005, 2**31), addr)

        th = threading.Thread(target=serve)
        th.start()
        with mock.patch.object(lab_clock.socket, "socket", lambda *a: _Redirect(srv.getsockname())):
            off = lab_clock.host_offset(servers=("x",), clock=lambda: 1000.0)
        th.join()
        self.assertAlmostEqual(off, 5.5)

    def test_host_offset_is_none_offline(self):
        with mock.patch.object(lab_clock.socket, "socket", side_effect=OSError):
            self.assertIsNone(lab_clock.host_offset())


class _Redirect(socket.socket):
    """A UDP socket that sends to the test server whatever address it is given."""

    def __init__(self, addr):
        super().__init__(socket.AF_INET, socket.SOCK_DGRAM)
        self.addr = addr

    def sendto(self, data, _):
        return super().sendto(data, self.addr)


if __name__ == "__main__":
    unittest.main()
