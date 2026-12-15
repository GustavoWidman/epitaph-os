# iproute2: a router with two bridges, each with a host and one of them in a
# VLAN, rules that choose between tables, and a TCP stream through all of it.
. /libexec/store/setup.sh
mkdir -p /var/run
all="router left right"
trap 'for name in $all; do ip netns delete $name 2>/dev/null || true; done' EXIT

for name in $all; do
    ip netns add $name
    ip -n $name link set lo up
done
router="ip -n router"
host() {
    local name=$1 bridge=$2 net=$3
    $router link add $bridge type bridge forward_delay 0
    $router link add port-$name type veth peer name eth0 netns $name
    $router link set port-$name master $bridge up
    $router address add $net.1/24 dev $bridge
    $router link set $bridge up
    ip -n $name address add $net.2/24 dev eth0
    ip -n $name link set eth0 up
    ip -n $name route add default via $net.1
}
host left br0 10.78.1
host right br1 10.78.2

ip netns exec left ping -c 1 -W 5 10.78.1.1 > /dev/null || fail "no answer from the bridge"
if ip netns exec left ping -c 1 -W 1 10.78.2.2 > /dev/null; then
    fail "forwarded without being told to"
fi
ip netns exec router sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
ip netns exec left ping -c 1 -W 5 10.78.2.2 > /dev/null || fail "no answer across the router"

left=$(ip -n left -br link show eth0 | tr -s ' ' | cut -d ' ' -f 3)
bridge -n router fdb show br br0 dynamic | grep -q "^$left dev port-left" \
    || fail "not learned: $(bridge -n router fdb show br br0)"
is "bridge link" "$(bridge -n router link show dev port-left | grep -o 'master.*')" \
    "master br0 state forwarding priority 32 cost 2 "
$router -d link show br0 | grep -q "bridge forward_delay 0 .* vlan_filtering 0" \
    || fail "details: $($router -d link show br0)"

# The right host moves to VLAN 7, whose end at the router is an interface on
# the bridge.
$router link set br1 type bridge vlan_filtering 1
bridge -n router vlan add dev port-right vid 7 pvid untagged
bridge -n router vlan add dev br1 vid 7 self
$router link add link br1 name br1.7 type vlan id 7
$router address delete 10.78.2.1/24 dev br1
$router address add 10.78.2.1/24 dev br1.7
$router link set br1.7 up
is "bridge vlan" "$(bridge -n router vlan show dev port-right | tail -n +2 | tr -s '\t ' ' ')" \
    "port-right 1 Egress Untagged
 7 PVID Egress Untagged"
ip netns exec left ping -c 1 -W 5 10.78.2.2 > /dev/null || fail "no answer across the VLAN"

# A rule sends what comes from the left to a table without a way to the right.
$router route add prohibit default table 78
$router rule add from 10.78.1.0/24 iif br0 lookup 78 priority 100
is "ip rule" "$($router rule)" "0:	from all lookup local
100:	from 10.78.1.0/24 iif br0 lookup 78
32766:	from all lookup main
32767:	from all lookup default"
is "ip route" "$($router route get 10.78.2.2 from 10.78.1.2 iif br0 2>&1 | head -n 1)" \
    "RTNETLINK answers: Permission denied"
if ip netns exec left ping -c 1 -W 1 10.78.2.2 > /dev/null; then
    fail "the rule chose nothing"
fi
$router route replace 10.78.2.0/24 dev br1.7 table 78
is "ip route" "$($router route show table 78)" "prohibit default 
10.78.2.0/24 dev br1.7 scope link "

stream left right 10.78.2.2 store_forwarded
stream left right 10.78.2.2 store_forwarded_back --reverse
ip netns exec router grep -q . /proc/net/snmp
$router -s link show br1.7 | grep -q "TX:" || fail "no counters"
