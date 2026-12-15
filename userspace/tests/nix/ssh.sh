# OpenSSH's sshd, its privilege separation and seccomp sandbox on, and ssh
# over 127.0.0.1: an ordinary user logs in with an Ed25519 key, runs a
# command, copies a file, and works in a shell on a pseudo-terminal. Another
# key is refused.
PATH=/nix/profile/bin:/bin:/sbin
exec 2>&1
dir=/tmp/ssh
mkdir -p $dir /var/empty /run /home/user/.ssh
trap 'kill $(cat $dir/pid) 2>/dev/null; rm -rf $dir /home/user' EXIT
fail() { echo "--- sshd:"; tail -n 30 $dir/log; echo "$*"; exit 1; }

for key in host user other; do
    ssh-keygen -q -t ed25519 -N '' -C $key -f $dir/$key || fail "ssh-keygen failed"
done
cp $dir/user.pub /home/user/.ssh/authorized_keys
chown -R user:user /home/user
chmod 755 /home/user
chmod 700 /home/user/.ssh
echo "[127.0.0.1]:2222 $(cat $dir/host.pub)" > $dir/known_hosts
cat > $dir/sshd_config <<CONFIG
ListenAddress 127.0.0.1:2222
HostKey $dir/host
PidFile $dir/pid
LogLevel DEBUG1
PasswordAuthentication no
KbdInteractiveAuthentication no
PerSourcePenalties no
Subsystem sftp internal-sftp
CONFIG
cat > $dir/config <<CONFIG
Host server
    HostName 127.0.0.1
    Port 2222
    User user
    IdentitiesOnly yes
    IdentityFile $dir/user
    UserKnownHostsFile $dir/known_hosts
    StrictHostKeyChecking yes
    BatchMode yes
    LogLevel ERROR
CONFIG
/nix/profile/bin/sshd -f $dir/sshd_config -E $dir/log > /dev/null 2>&1 ||
    fail "sshd did not start"
# It leaves for the background before it listens, and has a pid file after.
tries=0
until [ -s $dir/pid ]; do
    [ $((tries += 1)) -le 200 ] || fail "sshd does not listen"
    sleep 0.05
done

out=$(ssh -F $dir/config server 'id -u; id -g; id -G; echo $HOME; tty; exit 7')
status=$?
[ "$status" = 7 ] || fail "the command's status is $status: $out"
[ "$out" = "1000
1000
1000
/home/user
not a tty" ] || fail "the command printed '$out'"

# Timed like `nix::bench`.
runs=3
start=$(date +%s%N)
for _ in $(seq $runs); do ssh -F $dir/config server true || fail "a login failed"; done
ms=$(( ($(date +%s%N) - start) / runs / 1000000 ))
echo "bench ssh_localhost_true $ms ms" 2>/dev/null > /dev/console

sed "s|$dir/user$|$dir/other|" $dir/config > $dir/other_config
out=$(ssh -F $dir/other_config server true 2>&1)
[ $? = 255 ] || fail "another key was let in"
case $out in
    *"Permission denied (publickey)"*) ;;
    *) fail "another key was answered '$out'" ;;
esac

head -c 300000 /dev/urandom > $dir/sent
scp -q -F $dir/config $dir/sent server:received || fail "scp failed"
cmp $dir/sent /home/user/received || fail "scp copied something else"
out=$(stat -c '%u %g' /home/user/received)
[ "$out" = "1000 1000" ] || fail "scp made a file of $out"

# Types into `ssh -t` from a terminal of its own, and reads the screen.
cat > $dir/session.py <<'PROGRAM'
import fcntl, os, pty, re, select, struct, sys, termios, time

def set_size(fd, rows, columns):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("4H", rows, columns, 0, 0))

pid, terminal = pty.fork()
if pid == 0:
    set_size(0, 33, 99)
    os.execvp("ssh", ["ssh", "-F", sys.argv[1], "-t", "server"])
screen = ""

def expect(pattern, what):
    """Waits for `pattern` past what matched last, and returns the match."""
    global screen
    deadline = time.monotonic() + 6
    while not (found := re.search(pattern, screen, re.M)):
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([terminal], [], [], left)[0]:
            sys.exit(f"no {what} in {screen!r}")
        try:
            screen += os.read(terminal, 4096).decode(errors="replace")
        except OSError:
            sys.exit(f"the session ended before {what}: {screen!r}")
    screen = screen[found.end():]
    return found

def run(line, pattern, what):
    os.write(terminal, line.encode() + b"\n")
    return expect(pattern, what)

def key(byte, pattern, what):
    time.sleep(0.1)
    os.write(terminal, byte)
    expect(pattern, what)

expect(r"\$ $", "prompt")
run("PS1='ready> '", r"^ready> $", "prompt of its own")
run("tty", r"^/dev/pts/\d+\r\nready> $", "tty")
run("stty size", r"^33 99\r\nready> $", "size")
set_size(terminal, 40, 120)
for _ in range(100):
    if run("stty size", r"^(\d+ \d+)\r\nready> $", "new size")[1] == "40 120":
        break
else:
    sys.exit("the window kept its size")
run("ls -l $(tty)", r"^crw--w---- +1 user +tty +136, .*\r\nready> $", "terminal of the user's")

# ^C ends a sleep and leaves the shell; ^Z stops one, and fg goes on with it.
run("echo asleep; sleep 100", r"^asleep\r\n", "sleep")
key(b"\x03", r"ready> $", "prompt after ^C")
run("echo status $?", r"^status 130\r\nready> $", "status of the sleep")
run("echo asleep; sleep 100", r"^asleep\r\n", "sleep")
key(b"\x1a", r"Stopped[^\0]*ready> $", "stopped sleep")
run("fg", r"^sleep 100\r\n", "sleep again")
key(b"\x03", r"ready> $", "prompt after fg")

os.write(terminal, b"exit 5\n")
try:
    while os.read(terminal, 4096):
        pass
except OSError:
    pass
status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
if status != 5:
    sys.exit(f"the session's status is {status}")
PROGRAM
out=$(python3 $dir/session.py $dir/config) || fail "$out"

# The process that talks to a client before it has logged in is an
# unprivileged user's, in an empty root, under a seccomp filter.
sleep 5 | nc 127.0.0.1 2222 > /dev/null &
for _ in $(seq 100); do
    usleep 20000
    auth=$(pidof sshd-auth) || continue
    confined="$(readlink /proc/$auth/root) $(awk '
        /^(Uid|CapPrm|Seccomp):/ { $1 = ""; printf "%s", $0 }' /proc/$auth/status)"
    [ "$confined" = "/var/empty  74 74 74 74 0000000000000000 2" ] && exit 0
done
fail "sshd-auth runs with '$confined'"
