# What a service, a user service and a login have of the limits that no unit
# names, and that `Default*=` of system.conf replaces, with either manager.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
units=/run/systemd/system
conf=/run/systemd/system.conf.d
fail() {
    echo "$*"
    exit 1
}
same() { [ "$2" = "$3" ] || fail "$1: '$2' is not '$3'"; }
# The soft and the hard value of a limit in a copy of /proc/PID/limits.
limit() { sed -n "s/^Max $1  *\([^ ]*\)  *\([^ ]*\).*/\1 \2/p"; }
value() { systemctl show "$1" -p "$2" --value; }
manager() { systemctl show -p "$1" --value; }
start() {
    systemctl restart limits.service && return
    journalctl -b -u limits.service -o cat -n 10
    fail "limits.service did not start"
}
of() { limit "$1" < /run/limits-test; }
unit() {
    printf '[Service]\nType=oneshot\nExecStart=/bin/sh -c "/run/current-system/sw/bin/cat /proc/self/limits > /run/limits-test"\n%b' \
        "${1:-}" > $units/limits.service
    systemctl daemon-reload
}
# The tests that follow find visitor without a session and a manager of its own.
leave() {
    loginctl disable-linger visitor || true
    loginctl terminate-user visitor 2> /dev/null || true
    for _ in $(seq 100); do
        [ -e /run/user/1000 ] || return 0
        sleep 0.1
    done
    fail "visitor is still there"
}
trap 'rm -rf $units/limits.service $conf/90-limits.conf /run/limits-test
    systemctl daemon-reload
    leave' EXIT
mkdir -p $units $conf

unit
start
same "open files" "$(of 'open files')" "1024 524288"
same "locked memory" "$(of 'locked memory')" "8388608 8388608"
same "core files" "$(of 'core file size')" "unlimited unlimited"
same LimitNOFILE "$(value limits.service LimitNOFILE)" 524288
same LimitNOFILESoft "$(value limits.service LimitNOFILESoft)" 1024
same LimitMEMLOCK "$(value limits.service LimitMEMLOCK)" 8388608
same LimitCORE "$(value limits.service LimitCORE)" infinity
same DefaultLimitNOFILE "$(manager DefaultLimitNOFILE)" 524288
same DefaultLimitNOFILESoft "$(manager DefaultLimitNOFILESoft)" 1024

said=$(systemd-run -q --pipe --wait cat /proc/self/limits)
same "systemd-run" "$(echo "$said" | limit 'open files')" "1024 524288"
said=$(systemd-run -q --pipe --wait -p LimitNOFILE=3000:4000 cat /proc/self/limits)
same "systemd-run -p" "$(echo "$said" | limit 'open files')" "3000 4000"

# A drop-in of system.conf counts after daemon-reload, and a unit's own
# setting counts over it.
printf '[Manager]\nDefaultLimitNOFILE=5000:6000\nDefaultLimitCORE=0\nDefaultTimeoutStopSec=17s\nDefaultTasksMax=77\n' \
    > $conf/90-limits.conf
unit
start
same "drop-in" "$(of 'open files')" "5000 6000"
same "drop-in cores" "$(of 'core file size')" "0 0"
same TimeoutStopUSec "$(value limits.service TimeoutStopUSec)" 17s
same TasksMax "$(value limits.service TasksMax)" 77
same DefaultLimitNOFILE "$(manager DefaultLimitNOFILE)" 6000
unit 'LimitNOFILE=2000\nTimeoutStopSec=3s\n'
start
same "own limit" "$(of 'open files')" "2000 2000"
same "own time" "$(value limits.service TimeoutStopUSec)" 3s
rm $conf/90-limits.conf
unit
start
same "drop-in gone" "$(of 'open files')" "1024 524288"
same "drop-in gone" "$(value limits.service TimeoutStopUSec)" "1min 30s"

# A login by sshd.
[ -e /tmp/key ] || ssh-keygen -q -t ed25519 -N '' -f /tmp/key
home=/home/visitor
mkdir -p $home/.ssh
cp /tmp/key.pub $home/.ssh/authorized_keys
chown -R visitor $home/.ssh
said=$(ssh -i /tmp/key -o BatchMode=yes -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
    visitor@127.0.0.1 cat /proc/self/limits)
same "login, open files" "$(echo "$said" | limit 'open files')" "1024 524288"
same "login, locked memory" "$(echo "$said" | limit 'locked memory')" "8388608 8388608"

# A service of a user's manager, which takes its defaults from its own limits.
loginctl enable-linger visitor
visitor() {
    setpriv --reuid visitor --regid users --clear-groups \
        env XDG_RUNTIME_DIR=/run/user/1000 "$@"
}
for _ in $(seq 100); do
    [ "$(value user@1000.service ActiveState)" = active ] && break
    sleep 0.1
done
visitor systemctl --user is-system-running --wait || true
same "user@ LimitNOFILE" "$(value user@1000.service LimitNOFILE)" 524288
said=$(visitor systemd-run --user -q --pipe --wait cat /proc/self/limits)
same "user service, open files" "$(echo "$said" | limit 'open files')" "1024 524288"
same "user service, locked memory" "$(echo "$said" | limit 'locked memory')" "8388608 8388608"
