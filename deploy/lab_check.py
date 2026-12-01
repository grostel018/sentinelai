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
SSH_OPTS = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=5"]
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


def md5_check(name, local_md5, remote_md5):
    if local_md5 == remote_md5:
        return Check(name, True, f"md5 {local_md5[:8]} = repo")
    return Check(name, False, f"installed md5 {remote_md5[:8]} != repo {local_md5[:8]}: "
                              "sudo bash ~/sentinelai/deploy/install-capture.sh install")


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
    """Runs commands; remembers a host whose SSH failed so its later checks fail at once."""

    def __init__(self, run):
        self.run = run
        self.down = {}

    def local(self, cmd):
        try:
            return self.run(cmd, capture_output=True, text=True, timeout=TIMEOUT)
        except (OSError, subprocess.TimeoutExpired) as e:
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


def _clock(runner, host):
    t0 = time.time()
    r = runner.ssh(host, "date +%s.%N")
    t1 = time.time()
    if r is None or r.returncode != 0:
        return None
    return t0, float(r.stdout.strip()), t1


def run_checks(run=subprocess.run):
    x = _Runner(run)
    checks = [vms_check(x.local([VBOXMANAGE, "list", "runningvms"]).stdout)]

    for name, host in (("ssh_victim", VICTIM), ("ssh_kali", KALI)):
        r = x.ssh(host, "true")
        checks.append(x.failed(name, host) if r is None else Check(name, r.returncode == 0, host))

    victim_t = _clock(x, VICTIM)
    if victim_t is None:
        checks.append(x.failed("clock_victim", VICTIM))
    else:
        checks.append(skew_check("clock_victim", *victim_t, fix=f"ssh {VICTIM} sudo chronyc makestep"))
    kali_t = _clock(x, KALI)
    if kali_t is None or victim_t is None:
        checks.append(x.failed("clock_kali", KALI if kali_t is None else VICTIM))
    else:
        victim_skew = victim_t[1] - (victim_t[0] + victim_t[2]) / 2
        mid = (kali_t[0] + kali_t[2]) / 2
        # Kali's offset from the victim = Kali's skew vs the desktop minus the victim's skew vs the desktop.
        checks.append(skew_check("clock_kali", mid, kali_t[1] - victim_skew, mid,
                                 fix=f"ssh {KALI} sudo systemctl restart systemd-timesyncd"))

    r = x.ssh(VICTIM, "sudo -n /usr/local/sbin/sentinel-nft list")
    checks.append(x.failed("nft_helper", VICTIM) if r is None else
                  helper_check(r.returncode, r.stdout, r.stderr))

    status = x.ssh(VICTIM, "bash ~/sentinelai/deploy/sentinelctl.sh status")
    tables = x.ssh(VICTIM, "sudo -n nft list tables")
    if status is None or tables is None:
        checks.append(x.failed("nft_table", VICTIM))
    else:
        checks.append(nft_check("sentinel running" in status.stdout, tables.stdout))

    for name, local, remote in (
            ("capture", "victim/session_capture/record-shell", "/usr/local/bin/skynet-record-shell"),
            ("capture_conf", "victim/session_capture/sshd-skynet.conf", "/etc/ssh/sshd_config.d/50-skynet.conf")):
        r = x.ssh(VICTIM, f"md5sum {remote}")
        if r is None:
            checks.append(x.failed(name, VICTIM))
        else:
            checks.append(md5_check(name, _md5_file(os.path.join(REPO, local)),
                                    r.stdout.split()[0] if r.returncode == 0 else "missing"))

    r = x.ssh(VICTIM, "cat ~/sentinelai/DEPLOYED.txt")
    head = x.local(["git", "-C", REPO, "rev-parse", "HEAD"]).stdout.strip()
    checks.append(x.failed("deployed", VICTIM) if r is None else
                  deployed_check(r.stdout if r.returncode == 0 else "", head))

    checks.append(x.failed("sentinel", VICTIM) if status is None else
                  Check("sentinel", None, status.stdout.strip().replace("\n", ", ")))

    r = x.ssh(VICTIM, "df -B1 --output=avail / | tail -1")
    checks.append(x.failed("disk_victim", VICTIM) if r is None else disk_check(int(r.stdout.strip() or 0)))
    return checks


def main(argv=None, run=subprocess.run):
    checks = run_checks(run)
    for c in checks:
        print(format_line(c))
    return 1 if any(c.ok is False for c in checks) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
