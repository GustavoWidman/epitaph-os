# `networking.wireguard.interfaces`: the units of an interface and of its peer
# set it up with its routes, and take it down again. The peer is a network
# namespace at the end of a wire.
exec 2>&1
set -eu
PATH=$PATH:/run/current-system/sw/bin
fail() { echo "$*"; exit 1; }
unshare --net sleep 1000 &
other=$!
trap 'systemctl stop wireguard-wg0.service || true
    kill $other; ip link delete wire 2> /dev/null || true' EXIT
until [ "$(readlink /proc/$other/ns/net)" != "$(readlink /proc/self/ns/net)" ]; do
    sleep 0.05
done
over="nsenter --net --target $other"
ip link add wire type veth peer name eth0 netns $other
udevadm settle
ip address add 10.91.0.1/24 dev wire
ip link set wire up
$over ip address add 10.91.0.2/24 dev eth0
$over ip link set eth0 up
$over ip link add wg0 type wireguard
echo "oKfMTWA4CGWuwQAufj3newozFdB99CpO+bASfWeruX8=" > /tmp/wireguard-key
$over wg set wg0 listen-port 51820 private-key /tmp/wireguard-key \
    peer "V5c1XCz1hyV1zo2fu5WJCd+APC/2G44qaoszeDV4r0Q=" allowed-ips 10.90.0.1/32
$over ip address add 10.90.0.2/24 dev wg0
$over ip address add 10.92.0.1/16 dev wg0
$over ip link set wg0 up

systemctl start wireguard-wg0.target
for unit in wireguard-wg0 wireguard-wg0-peer-other; do
    systemctl is-active $unit.service || fail "$unit: $(systemctl status $unit.service)"
done
ping -c 1 -W 8 10.90.0.2 || fail "no answer: $(wg)"
[ "$(ip route get 10.92.0.1 | grep -o 'dev [a-z0-9]*')" = "dev wg0" ] \
    || fail "the route: $(ip route)"
ping -c 1 -W 8 10.92.0.1 || fail "no answer by the route: $(wg)"
systemctl stop wireguard-wg0-peer-other.service
[ -z "$(wg show wg0 peers)" ] || fail "the peer stayed: $(wg)"
systemctl stop wireguard-wg0.service
if ip link show wg0 2> /dev/null; then fail "the interface stayed"; fi
