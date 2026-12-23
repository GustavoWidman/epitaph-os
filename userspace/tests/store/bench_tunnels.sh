# Tunnels beside the wire they go over, and how long it takes to add many.
. /libexec/store/setup.sh
mkdir -p /var/run
cd $(mktemp -d)
trap 'for name in near far many; do ip netns delete $name 2>/dev/null || true; done' EXIT
for name in near far many; do
    ip netns add $name
    ip -n $name link set lo up
done
near="ip netns exec near"
ip -n near link add eth0 type veth peer name eth0 netns far

# add <name> <type> <more...>
add() {
    local name=$1 kind=$2
    shift 2
    ip -n near link add $name type $kind local 10.86.0.2 remote 10.86.0.3 "$@"
    ip -n far link add $name type $kind local 10.86.0.3 remote 10.86.0.2 "$@"
}
# up <name> <network>
up() {
    ip -n near address add $2.2/24 dev $1
    ip -n far address add $2.3/24 dev $1
    ip -n near link set $1 up
    ip -n far link set $1 up
}
up eth0 10.86.0
add ipip ipip
up ipip 10.87.0
add gretap gretap
up gretap 10.88.0
ip -n near fou add port 5555 ipproto 47
ip -n far fou add port 5555 ipproto 47
add fou gre key 5 encap fou encap-sport auto encap-dport 5555
up fou 10.89.0

received() { ip netns exec far cat /sys/class/net/$1/statistics/rx_packets; }
# small <interface> <address>: datagrams of 64 bytes that arrive in a second.
small() {
    local before start elapsed count
    ip netns exec far iperf3 --server --one-off --daemon --bind $2
    listens far yes
    before=$(received $1)
    start=$(date +%s%N)
    $near iperf3 -c $2 -u -b 0 -l 64 -t 2 > result || fail "$(cat result)"
    elapsed=$(($(date +%s%N) - start))
    count=$(($(received $1) - before))
    [ "$count" -gt 0 ] || fail "$1: no packets received"
    echo "bench tunnels_small_$1 $((count * 1000000000 / elapsed)) packets/s" > /dev/console
    listens far ""
}
for pair in eth0:10.86.0.3 ipip:10.87.0.3 gretap:10.88.0.3 fou:10.89.0.3; do
    $near ping -c 1 -W 2 ${pair#*:} > /dev/null || fail "no answer through ${pair%:*}"
    stream near far ${pair#*:} tunnels_stream_${pair%:*}
    small ${pair%:*} ${pair#*:}
done

# Each to an end of its own, in one batch.
for count in 1000 4000; do
    for i in $(seq $count); do
        echo "link add t$i type ipip local 10.86.0.2 remote 10.$((90 + i / 62500)).$((i / 250 % 250)).$((i % 250 + 1))"
    done > batch
    start=$(date +%s%N)
    ip -n many -batch batch || fail "$count tunnels"
    echo "bench tunnels_add_$count $((($(date +%s%N) - start) / 1000)) us" > /dev/console
    ip netns delete many
    ip netns add many
    ip -n many link set lo up
done
