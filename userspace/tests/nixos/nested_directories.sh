# A service gets a directory two levels below one of its user's, each time it
# starts, and keeps what is in it when it gets a user of its own and when it
# loses that one. The directory between the two is root's.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
unit=/run/systemd/system/nested.service
fail() {
    echo "$*"
    journalctl -u nested.service -o cat -n 20 --no-pager
    exit 1
}
same() { [ "$2" = "$3" ] || fail "$1: '$2' is not '$3'"; }
trap 'systemctl stop nested.service || true
    rm -rf $unit /run/nested /var/lib/nested /var/lib/private/nested
    systemctl daemon-reload' EXIT
service() {
    cat > $unit <<UNIT
[Unit]
StartLimitIntervalSec=0
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/run/current-system/sw/bin/bash -c 'echo it >> /var/lib/nested/b/c/file'
$1
UNIT
    systemctl daemon-reload
}
start() { systemctl start nested.service || fail "$1: it did not start"; }
owners() {
    for path; do stat -c '%n %U' "$path"; done
}
lines() { wc -l < /var/lib/nested/b/c/file; }

service 'User=nobody
RuntimeDirectory=nested nested/b/c
StateDirectory=nested nested/b/c'
for round in 1 2 3; do
    start "round $round"
    for root in /run /var/lib; do
        same "the owners in round $round" \
            "$(owners $root/nested $root/nested/b $root/nested/b/c)" \
            "$root/nested nobody
$root/nested/b root
$root/nested/b/c nobody"
    done
    systemctl stop nested.service
    [ ! -e /run/nested ] || fail "the runtime directory is still there"
    same "what is in the state" "$(lines)" "$round"
done

service 'DynamicUser=yes
StateDirectory=nested/b/c'
start "with a user of its own"
same "where the state is" "$(readlink /var/lib/nested/b/c)" ../../private/nested/b/c
same "what is in it" "$(lines)" 4
systemctl stop nested.service

service 'User=nobody
StateDirectory=nested/b/c'
start "with a user that stays"
[ ! -L /var/lib/nested/b/c ] || fail "the state is still the dynamic user's"
same "what is in it in the end" "$(lines)" 5
same "whose it is" "$(owners /var/lib/nested/b/c/file)" "/var/lib/nested/b/c/file nobody"
