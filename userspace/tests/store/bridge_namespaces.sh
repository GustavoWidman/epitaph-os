# IP prerouting on a bridge is local to its namespace. Traffic passed
# to another namespace must still reach that namespace's prerouting.
. /libexec/store/setup.sh
mkdir -p /var/run
cleanup() {
    for name in lower upper peer; do
        ip netns delete "$name" 2>/dev/null || true
    done
}
trap cleanup EXIT
for kind in veth macvlan vlan ipvlan; do
    for name in lower upper peer; do
        ip netns add "$name"
        ip -n "$name" link set lo up
    done
    ip -n lower link add br0 type bridge
    ip -n lower link set br0 up promisc on
    ip -n peer link add wire type veth peer name port netns lower
    ip -n lower link set port master br0 up
    remote=wire
    case "$kind" in
        veth)
            ip -n lower link add exit0 type veth peer name station
            ip -n lower link set exit0 master br0 up
            ;;
        macvlan) ip -n lower link add link br0 name station type macvlan mode bridge ;;
        vlan)
            ip -n lower link add link br0 name station type vlan id 42
            ip -n peer link set wire up
            ip -n peer link add link wire name tagged type vlan id 42
            remote=tagged
            ;;
        ipvlan)
            if ! message=$(ip -n lower link add link br0 name station type ipvlan mode l2 2>&1); then
                case "$(uname -r) $message" in
                    *epitaph*"Unknown device type"*|*epitaph*"Operation not supported"*)
                        echo "ipvlan unavailable"
                        cleanup
                        continue
                        ;;
                    *) fail "cannot create ipvlan: $message" ;;
                esac
            fi
            ;;
    esac
    ip -n lower link set station netns upper
    ip -n peer address add 10.85.0.1/24 dev "$remote"
    ip -n peer link set "$remote" up
    ip -n upper address add 10.85.0.2/24 dev station
    ip -n upper link set station up
    ip netns exec lower sh -c 'cd /proc/sys/net/bridge
        echo 1 > bridge-nf-call-iptables
        echo 1 > bridge-nf-filter-vlan-tagged'
    for name in lower upper; do
        rules="ip netns exec $name nft"
        $rules add table ip test
        $rules 'add chain ip test arrivals { type filter hook prerouting priority -300; }'
        $rules add rule ip test arrivals ip daddr 10.85.0.2 counter
    done
    ip netns exec peer ping -c 1 -W 2 10.85.0.2 >/dev/null || fail "$kind failed to cross"
    for name in lower upper; do
        ip netns exec "$name" nft list chain ip test arrivals | grep -q 'packets 1 ' \
            || fail "$kind missed prerouting in $name"
    done
    cleanup
done
