# A wire from a port of a bridge to an interface of the same namespace.
# The packet arrives twice, so it comes to IP prerouting twice, with the
# mark of the first time.
. /libexec/store/setup.sh
. /libexec/store/bridge.sh
ip -n fabric link add port-wire type veth peer name far
ip -n fabric link set port-wire master br0 up
ip -n fabric address add 10.85.0.1/24 dev far
ip -n fabric link set far up
ip -n west address add 10.85.0.2/24 dev eth0
mac=$($fabric cat /sys/class/net/far/address)
ip -n west neigh replace 10.85.0.1 lladdr "$mac" dev eth0 nud permanent
$fabric sh -c 'echo 1 > /proc/sys/net/bridge/bridge-nf-call-iptables'
$fabric iptables -t raw -A PREROUTING -i br0 -d 10.85.0.1 -p icmp -j MARK --set-mark 7
$fabric iptables -t raw -A PREROUTING -i far -d 10.85.0.1 -p icmp -m mark --mark 7 -j ACCEPT
$west ping -c 1 -W 2 10.85.0.1 >/dev/null || fail "nothing came over the wire"
counts=$($fabric iptables -t raw -nvxL PREROUTING | awk '/icmp/ {print $1}')
is "prerouting of the bridge and of the far end" "$counts" "1
1"
