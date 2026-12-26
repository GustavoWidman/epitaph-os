# The hardening that nixpkgs gives the services is in force for the programs
# that handle the mail.
export PYTHONPATH=/etc/mail-tests PYTHONDONTWRITEBYTECODE=1 PATH=/run/wrappers/bin:$PATH:/run/current-system/sw/bin
exec python3 - <<'PY'
import os
import pwd
import subprocess
from mail import *

ready()
# So that each of them has done something.
with smtp(THIRD, name="mx.third.test") as client:
    client.send_message(message("dora@third.test", "alice@one.test", "sandbox"))
received("alice@one.test", "sandbox")


def said(*command):
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


def looks(pid):
    """What /proc says of the process, and where root may write as it sees the machine."""
    lines = open(f"/proc/{pid}/status").read().splitlines()
    status = {name: rest.split() for name, _, rest in (line.partition(":") for line in lines)}
    kinds = ["cgroup", "ipc", "mnt", "net", "pid", "user", "uts"]
    own = [kind for kind in kinds if os.readlink(f"/proc/{pid}/ns/{kind}") != os.readlink(f"/proc/1/ns/{kind}")]
    script = """for at in /etc /usr /nix/store /var/lib /home /root /tmp /sys/fs/cgroup /proc/sys/kernel; do
        case $at in
            /proc/*) [ -e $at/hostname ] || continue; [ -w $at/hostname ] && echo $at; continue;;
        esac
        [ -d $at ] || continue
        touch $at/.written 2> /dev/null && rm $at/.written && echo $at
    done
    for device in kmsg vda; do [ -e /dev/$device ] && echo /dev/$device; done
    [ -e /tmp/outside ] && echo /tmp/outside; true"""
    return {
        "no new privileges": status["NoNewPrivs"][0] == "1",
        "filter": status["Seccomp"][0] == "2",
        "bounds": int(status["CapBnd"][0], 16),
        "has": int(status["CapEff"][0], 16),
        "own": " ".join(own),
        "writes": " ".join(said("nsenter", "--mount", "--target", str(pid), "sh", "-c", script).split()),
    }


open("/tmp/outside", "w").close()
ALL = int(next(line.split()[1] for line in open("/proc/1/status") if line.startswith("CapBnd")), 16)
BIND = 1 << 10
DOVECOT = sum(1 << bit for bit in [0, 1, 3, 5, 6, 7, 10, 18, 24])
POSTFIX = ALL & ~sum(1 << bit for bit in [12, 16, 17, 21, 22, 27])
wanted = {
    "rspamd": (True, True, 0, 0, "mnt uts", "/tmp"),
    "redis-rspamd": (True, True, 0, 0, "mnt user uts", "/tmp"),
    "adguardhome": (True, True, BIND, BIND, "mnt uts", "/tmp"),
    # It keeps no more than it needs of what it is given.
    "dovecot": (False, True, DOVECOT, DOVECOT & ~(1 << 3 | 1 << 24), "mnt uts", "/var/lib /home /root /tmp"),
    "postfix": (False, True, POSTFIX, POSTFIX, "mnt", "/var/lib /home /root /tmp"),
}
wrong = []
for unit, want in wanted.items():
    pid = said("systemctl", "show", "-P", "MainPID", f"{unit}.service").strip()
    got = looks(pid)
    print(unit, got)
    for (what, has), should in zip(got.items(), want):
        if has != should:
            wrong.append(f"{unit}, {what}: {has}, not {should}")
os.remove("/tmp/outside")

client = imap("alice@one.test")
# Those that read what a stranger sent are not root, and have nothing of it.
for name, user in [("smtpd", "postfix"), ("cleanup", "postfix"), ("qmgr", "postfix"), ("rspamd", "rspamd"), ("imap-login", "dovenull"), ("imap", "vmail")]:
    pids = said("pgrep", "-x", name).split()
    own = set()
    for pid in pids:
        lines = open(f"/proc/{pid}/status").read().splitlines()
        status = {key: rest.split() for key, _, rest in (line.partition(":") for line in lines)}
        own.add((pwd.getpwuid(int(status["Uid"][1])).pw_name, int(status["CapEff"][0], 16)))
    print(name, own)
    if own != {(user, 0)}:
        wrong.append(f"{name}: {own}")
# The second server's sees its queue alone.
inside = {os.readlink(f"/proc/{pid}/root") for pid in said("pgrep", "-x", "smtpd").split()}
print("smtpd in", inside)
if "/var/lib/postfix-two/queue" not in inside:
    wrong.append(f"smtpd is in {inside}")
assert not wrong, "; ".join(wrong)
PY
