#!/usr/bin/env python3
"""Lab check (run on the desktop): is the lab ready for a live run? One line per check, exit 1 on any FAIL.

    bash deploy/lab-check.sh        (env VICTIM, KALI, VBOXMANAGE override the defaults below)

Checks: both VMs running, SSH to the victim and Kali, clock skew (victim vs desktop, Kali vs victim),
firewall helper and nft table, capture wrapper/sshd drop-in = repo, ~/sentinelai deployed from HEAD,
sentinel status (info only), free disk on the victim. Standard library only.
"""
import collections
import hashlib
import json
import os
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VICTIM = os.environ.get("VICTIM", "kali@192.168.56.10")
KALI = os.environ.get("KALI", "kali@192.168.56.20")
VBOXMANAGE = os.environ.get("VBOXMANAGE", r"D:\oracle virtualbox\VBoxManage.exe")
VM_NAMES = ("Rostelserver", "kali-linux-2026.2-virtualbox-amd64")
SSH_OPTS = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
            "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2"]
TIMEOUT = 15

Check = collections.namedtuple("Check", "name ok detail")


def vms_check(runningvms_output, names=VM_NAMES):
    missing = [n for n in names if f'"{n}"' not in runningvms_output]
    if missing:
        return Check("vms", False, "not running: " + ", ".join(missing))
    return Check("vms", True, "running: " + ", ".join(names))


def skew_check(name, t_before, t_remote, t_after, limit=1.0, fix=""):
    skew = t_remote - (t_before + t_after) / 2
    detail = f"skew {skew:+.2f} s (limit {limit:.1f})"
    if abs(skew) > limit:
        return Check(name, False, detail + (f"; fix: {fix}" if fix else ""))
    return Check(name, True, detail)


def nft_check(sentinel_running, tables_output):
    if "table inet sentinel" in tables_output:
        return Check("nft_table", True, "table inet sentinel present")
    if not sentinel_running:
        return Check("nft_table", True, "absent (created when sentinel starts)")
    return Check("nft_table", False, "sentinel runs but table inet sentinel is missing")


def helper_check(returncode, stdout, stderr):
    """sentinel-nft answers in JSON whenever sudo -n let it run; `list` fails only for a missing table."""
    if returncode == 0:
        return Check("nft_helper", True, "sentinel-nft runs via sudo -n")
    try:
        answer = json.loads(stdout)
    except ValueError:
        answer = None
    if isinstance(answer, dict) and "No such file or directory" in answer.get("detail", ""):
        return Check("nft_helper", True, "sentinel-nft runs via sudo -n (table not set up yet)")
    first = (stderr.strip() or stdout.strip() or "no output").splitlines()[0]
    return Check("nft_helper", False,
                 f"sudo -n sentinel-nft failed ({first}): sudo bash ~/sentinelai/deploy/install-enforcer.sh")


CAPTURE_FIX = "sudo bash ~/sentinelai/deploy/install-capture.sh install"
DEPLOY_FIX = "bash deploy/deploy-victim.sh"


def md5_check(name, local_md5, remote_md5, fix=CAPTURE_FIX):
    if local_md5 == remote_md5:
        return Check(name, True, f"md5 {local_md5[:8]} = repo")
    return Check(name, False, f"installed md5 {remote_md5[:8]} != repo {local_md5[:8]}: {fix}")


def diag_destroy_check(count_text):
    """Block 8: a block closes open sessions with ss -K, which needs CONFIG_INET_DIAG_DESTROY=y in the kernel."""
    if int(count_text.strip()) >= 1:
        return Check("inet_diag_destroy", True, "kernel can close sockets (ss -K)")
    return Check("inet_diag_destroy", False, "CONFIG_INET_DIAG_DESTROY is not set: a block would only freeze "
                                             "open sessions (they resume at expiry)")


def deployed_check(deployed_text, head):
    fields = dict(line.split("=", 1) for line in deployed_text.splitlines() if "=" in line)
    commit = fields.get("commit", "")
    if not commit:
        return Check("deployed", False, "no ~/sentinelai/DEPLOYED.txt: run bash deploy/deploy-victim.sh")
    if commit != head:
        return Check("deployed", False,
                     f"victim at {commit[:7]}, desktop at {head[:7]}: run bash deploy/deploy-victim.sh")
    if fields.get("dirty") == "yes":
        return Check("deployed", False, f"{commit[:7]} deployed from a dirty tree: commit, then redeploy")
    return Check("deployed", True, f"{commit[:7]} deployed {fields.get('deployed_at', '?')}")


def disk_check(free_bytes, min_bytes=1_000_000_000):
    detail = f"{free_bytes / 1e9:.1f} GB free on / (min {min_bytes / 1e9:.1f})"
    return Check("disk_victim", free_bytes >= min_bytes, detail)


def format_line(c):
    tag = {True: "OK  ", False: "FAIL", None: "INFO"}[c.ok]
    return f"{tag} {c.name:<13} {c.detail}"


def _md5_file(path):
    with open(path, "rb") as f:
        return hashlib.md5(f.read()).hexdigest()


class _Runner:
    """Runs commands; remembers a host whose SSH failed or hung so its later checks fail at once."""

    def __init__(self, run):
        self.run = run
        self.down = {}

    def local(self, cmd):
        try:
            return self.run(cmd, capture_output=True, text=True, timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(cmd, 255, "", f"timed out after {TIMEOUT} s")
        except OSError as e:
            return subprocess.CompletedProcess(cmd, 1, "", str(e))

    def ssh(self, host, command):
        if host in self.down:
            return None
        r = self.local(["ssh", *SSH_OPTS, host, command])
        if r.returncode == 255:
            self.down[host] = (r.stderr.strip().splitlines() or ["no output"])[0]
            return None
        return r

    def failed(self, name, host):
        return Check(name, False, f"ssh failed: {self.down.get(host, '?')}")


def _safe(name, fn):
    """One check; unexpected remote output becomes a FAIL line instead of crashing the whole report."""
    try:
        return fn()
    except (ValueError, TypeError, IndexError, KeyError) as e:
        return Check(name, False, f"unexpected output: {e}")


def _clock(runner, host):
    t0 = time.time()
    r = runner.ssh(host, "date +%s.%N")
    t1 = time.time()
    if r is None:
        return None
    if r.returncode != 0:
        raise ValueError(f"date failed: {r.stderr.strip()[:60]}")
    return t0, float(r.stdout.strip()), t1


def run_checks(run=subprocess.run):
    x = _Runner(run)
    checks = [_safe("vms", lambda: vms_check(x.local([VBOXMANAGE, "list", "runningvms"]).stdout))]

    for name, host in (("ssh_victim", VICTIM), ("ssh_kali", KALI)):
        r = x.ssh(host, "true")
        checks.append(x.failed(name, host) if r is None else Check(name, r.returncode == 0, host))

    times = {}

    def clock_victim():
        times["victim"] = _clock(x, VICTIM)
        if times["victim"] is None:
            return x.failed("clock_victim", VICTIM)
        return skew_check("clock_victim", *times["victim"], fix=f"ssh {VICTIM} sudo chronyc makestep")

    def clock_kali():
        kali_t = _clock(x, KALI)
        victim_t = times.get("victim")
        if kali_t is None or victim_t is None:
            return x.failed("clock_kali", KALI if kali_t is None else VICTIM)
        victim_skew = victim_t[1] - (victim_t[0] + victim_t[2]) / 2
        mid = (kali_t[0] + kali_t[2]) / 2
        # Kali's offset from the victim = Kali's skew vs the desktop minus the victim's skew vs the desktop.
        return skew_check("clock_kali", mid, kali_t[1] - victim_skew, mid,
                          fix=f"ssh {KALI} sudo systemctl restart systemd-timesyncd")

    checks.append(_safe("clock_victim", clock_victim))
    checks.append(_safe("clock_kali", clock_kali))

    def nft_helper():
        r = x.ssh(VICTIM, "sudo -n /usr/local/sbin/sentinel-nft list")
        return x.failed("nft_helper", VICTIM) if r is None else helper_check(r.returncode, r.stdout, r.stderr)

    checks.append(_safe("nft_helper", nft_helper))

    status = x.ssh(VICTIM, "bash ~/sentinelai/deploy/sentinelctl.sh status")

    def nft_table():
        tables = x.ssh(VICTIM, "sudo -n nft list tables")
        if status is None or tables is None:
            return x.failed("nft_table", VICTIM)
        return nft_check("sentinel running" in status.stdout, tables.stdout)

    checks.append(_safe("nft_table", nft_table))

    def md5(name, local, remote, fix=CAPTURE_FIX):
        r = x.ssh(VICTIM, f"md5sum {remote}")
        if r is None:
            return x.failed(name, VICTIM)
        return md5_check(name, _md5_file(os.path.join(REPO, local)),
                         r.stdout.split()[0] if r.returncode == 0 else "missing", fix)

    checks.append(_safe("capture", lambda: md5("capture", "victim/session_capture/record-shell",
                                               "/usr/local/bin/skynet-record-shell")))
    checks.append(_safe("capture_conf", lambda: md5("capture_conf", "victim/session_capture/sshd-skynet.conf",
                                                    "/etc/ssh/sshd_config.d/50-skynet.conf")))
    checks.append(_safe("nft_helper_md5", lambda: md5("nft_helper_md5", "victim/sentinel_nft.py",
                                                      "/usr/local/sbin/sentinel-nft", DEPLOY_FIX)))

    def diag_destroy():
        r = x.ssh(VICTIM, "grep -c '^CONFIG_INET_DIAG_DESTROY=y' /boot/config-$(uname -r)")
        return x.failed("inet_diag_destroy", VICTIM) if r is None else diag_destroy_check(r.stdout or "0")

    checks.append(_safe("inet_diag_destroy", diag_destroy))

    def deployed():
        r = x.ssh(VICTIM, "cat ~/sentinelai/DEPLOYED.txt")
        head = x.local(["git", "-C", REPO, "rev-parse", "HEAD"]).stdout.strip()
        if r is None:
            return x.failed("deployed", VICTIM)
        return deployed_check(r.stdout if r.returncode == 0 else "", head)

    checks.append(_safe("deployed", deployed))
    checks.append(x.failed("sentinel", VICTIM) if status is None else
                  Check("sentinel", None, status.stdout.strip().replace("\n", ", ")))

    def disk():
        r = x.ssh(VICTIM, "df -B1 --output=avail / | tail -1")
        if r is None:
            return x.failed("disk_victim", VICTIM)
        if r.returncode != 0:
            raise ValueError(f"df failed: {r.stderr.strip()[:60]}")
        return disk_check(int(r.stdout.strip()))

    checks.append(_safe("disk_victim", disk))
    return checks


def main(argv=None, run=subprocess.run):
    checks = run_checks(run)
    for c in checks:
        print(format_line(c))
    return 1 if any(c.ok is False for c in checks) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
