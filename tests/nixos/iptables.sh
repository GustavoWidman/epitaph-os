# Run once from firewall-start before it hooks INPUT, then as a guest test.
exec 2>&1
set -eu
PATH=$PATH:/run/current-system/sw/bin
fail() { echo "$*"; exit 1; }
unshare --net sleep 1000 &
peer=$!
trap 'kill "$peer"; ip link del wire 2>/dev/null || true' EXIT
until [ "$(readlink /proc/$peer/ns/net)" != "$(readlink /proc/self/ns/net)" ]; do
    sleep 0.02
done
over="nsenter --net --target $peer"
# udevd gives a link that has a random address a permanent one, at some time
# after it appears, and the peer would go on sending to the address it knows.
ip link add wire address 02:00:00:00:00:01 type veth peer name eth0 netns "$peer"
ip address add 10.92.0.1/24 dev wire
ip -6 address add 2001:db8:92::1/64 dev wire nodad
ip link set wire up
$over ip address add 10.92.0.2/24 dev eth0
$over ip -6 address add 2001:db8:92::2/64 dev eth0 nodad
$over ip link set eth0 up

# Connections that must work get long enough for an emulated machine.
connect() { timeout "${limit:-30}" ${3:-} bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null; }
closed() {
    nft list table inet epitaph-fallback | grep -q 'hook input .*policy drop'
    connect 127.0.0.1 9123 || fail "listener not ready"
    ! limit=0.3 connect 10.92.0.1 9123 "$over" || fail "fallback exposed listener"
}
stopped() {
    test "$(systemctl show -P ActiveState firewall)" = inactive
    ! nft list table inet epitaph-fallback 2>/dev/null || fail "fallback survived stop"
    connect 10.92.0.1 9125 "$over" || fail "stop left a port blocked"
}
open() {
    systemctl is-active firewall
    ! nft list table inet epitaph-fallback 2>/dev/null || fail "fallback still installed"
    connect 10.92.0.1 9123 "$over" || fail "source and interface exception failed"
    connect 2001:db8:92::1 9124 "$over" || fail "IPv6 set exception failed"
    ! limit=0.3 connect 10.92.0.1 9125 "$over" || fail "closed port exposed"
}

if [ "${1:-}" = early ]; then
    closed
    exit 0
fi
test -e /run/early-checked || { journalctl -u firewall --no-pager; exit 1; }
grep -q 'hook input .*policy drop' /run/activation-firewall
system=/run/current-system
grep -q '^barriers=systemd$' "$system/epitaph-manager"
grep -E '^firewall[[:space:]]+service.*iptables' "$system/epitaph-activation-report"
grep -F "$(readlink -f "$system/epitaph-firewall/nft") " "$system/epitaph-prefetch"
grep -F "$(readlink -f "$system/sw/bin/iptables") " "$system/epitaph-prefetch"
test ! -e "$system/etc/systemd/system/nftables.service"
test ! -e "$system/epitaph-firewall/ruleset.nft"
test ! -e "$system/epitaph-firewall/deletions.nft"
test ! -e /run/nftables/deletions.nft
! systemctl is-active nftables || fail "nftables active"
open
visitor="setpriv --reuid visitor --regid users --clear-groups"
connect 127.0.0.1 9125 "$visitor"
# A reset returns immediately with an error. A silent drop times out.
if connect 127.0.0.1 9123 "$visitor"; then
    fail "owner rule missed"
else
    test "$?" = 1 || fail "owner rule did not reject immediately"
fi
grep -qx 'X-ReloadIfChanged=true' "$system/etc/systemd/system/firewall.service"
systemctl daemon-reload
touch /run/check-reload
systemctl reload firewall
open
touch /run/fail-firewall
! systemctl reload firewall || fail "bad reload succeeded"
closed
rm /run/check-reload
systemctl stop firewall
stopped
! systemctl start firewall || fail "bad start succeeded"
systemctl is-failed firewall
closed
# A skipped retry must preserve the protection left by a failed start.
systemctl reset-failed firewall
dropin=/run/systemd/system/firewall.service.d
mkdir -p "$dropin"
printf '[Unit]\nConditionPathExists=!/run/fail-firewall\n' > "$dropin/test.conf"
systemctl daemon-reload
systemctl start firewall
test "$(systemctl show -P ActiveState firewall)" = inactive
closed
rm "$dropin/test.conf"
systemctl daemon-reload
rm /run/fail-firewall
systemctl start firewall
open
systemctl stop firewall
stopped
systemctl start firewall
open
