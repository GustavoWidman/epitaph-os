# Measure the delay that a ping sees alongside a bulk TCP sender.
. /libexec/store/setup.sh
mkdir -p /var/run
trap 'ip link del bulk 2>/dev/null || true; ip netns delete sink 2>/dev/null || true' EXIT
ip netns add sink
ip -n sink link set lo up
ip link add bulk type veth peer name drain netns sink
ip addr add 10.85.0.1/24 dev bulk
ip link set bulk up
ip -n sink addr add 10.85.0.2/24 dev drain
ip -n sink link set drain up
ping -c 1 -W 2 10.85.0.2 >/dev/null
tc qdisc add dev bulk root handle 1: tbf rate 20mbit burst 64kb latency 250ms
for leaf in pfifo fq_codel; do
    tc qdisc replace dev bulk parent 1:1 "$leaf" limit 256
    ip netns exec sink iperf3 --server --one-off --bind 10.85.0.2 > /tmp/qdisc-receiver 2>&1 &
    receiver=$!
    listens sink yes
    iperf3 --client 10.85.0.2 --time 2 --format m > /tmp/qdisc-rate &
    sender=$!
    sleep 0.3
    ping -i 0.1 -c 10 -W 2 10.85.0.2 > /tmp/qdisc-ping || fail "$(cat /tmp/qdisc-ping)"
    wait "$sender" || fail "$(cat /tmp/qdisc-rate)"
    wait "$receiver" || fail "$(cat /tmp/qdisc-receiver)"
    delay=$(sed -n 's|.* = [0-9.]*/\([0-9.]*\)/.*|\1|p' /tmp/qdisc-ping)
    [ -n "$delay" ] || fail "$(cat /tmp/qdisc-ping)"
    echo "bench tbf_${leaf}_ping $delay ms" > /dev/console
    cat /tmp/qdisc-rate > /dev/console
    stats=$(tc -s qdisc show dev bulk)
    echo "$stats" > /dev/console
    is "busy queues" "$(echo "$stats" | grep -c 'Sent [1-9][0-9]* bytes [1-9]')" 2
    echo "$stats" | grep -q 'overlimits [1-9]'
done
