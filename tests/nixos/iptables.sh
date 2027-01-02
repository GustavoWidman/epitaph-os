# The firewall of iptables with rules of its own, as its service starts it at
# boot, reloads it, stops it and starts it again.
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
stopped() {
    test "$(systemctl show -P ActiveState firewall)" = inactive
    connect 10.92.0.1 9125 "$over" || fail "stop left a port blocked"
}
open() {
    systemctl is-active firewall
    connect 10.92.0.1 9123 "$over" || fail "source and interface exception failed"
    connect 2001:db8:92::1 9124 "$over" || fail "IPv6 set exception failed"
    ! limit=0.3 connect 10.92.0.1 9125 "$over" || fail "closed port exposed"
}

open
visitor="setpriv --reuid visitor --regid users --clear-groups"
connect 127.0.0.1 9125 "$visitor"
# A reset returns immediately with an error. A silent drop times out.
if connect 127.0.0.1 9123 "$visitor"; then
    fail "owner rule missed"
else
    test "$?" = 1 || fail "owner rule did not reject immediately"
fi
systemctl reload firewall
open
systemctl stop firewall
stopped
systemctl start firewall
open
