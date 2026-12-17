# Two hosts joined by a bridge in a third namespace.
mkdir -p /var/run
cd $(mktemp -d)
trap 'for name in fabric west east; do ip netns delete $name 2>/dev/null || true; done' EXIT
for name in fabric west east; do
    ip netns add $name
    ip -n $name link set lo up
done
fabric="ip netns exec fabric"
west="ip netns exec west"
ip -n fabric link add br0 type bridge
ip -n fabric address add 10.84.0.1/24 dev br0
ip -n fabric link set br0 up
attach() {
    ip -n fabric link add port-$1 type veth peer name eth0 netns $1
    ip -n fabric link set port-$1 master ${3:-br0} up
    ip -n $1 address add ${4:-10.84.0}.$2/24 dev eth0
    ip -n $1 link set eth0 up
}
attach west 2
attach east 3
crosses() { $west ping -c 1 -W 1 10.84.0.3 >/dev/null; }
crosses || fail "no way across the bridge"

