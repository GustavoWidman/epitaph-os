# Exercise iproute2's parsers of the options, classes and statistics.
. /libexec/store/setup.sh
trap 'ip link del qa 2>/dev/null || true' EXIT
ip link add qa type veth peer name qb
ip link set qa up
ip link set qb up
ip link set qa txqueuelen 321
ip -o link show qa | grep -q 'qdisc noqueue .*qlen 321' || fail "$(ip link show qa)"
show() {
    result=$(tc -s qdisc show dev qa)
    echo "$result" > /dev/console
    echo "$result" | grep -q "qdisc $1" || fail "$result"
    echo "$result" | grep -q 'Sent .* bytes .* pkt' || fail "$result"
}
for spec in 'pfifo limit 127' 'bfifo limit 30000' 'codel limit 200 target 3ms interval 90ms ecn' \
    'fq_codel limit 500 flows 128 quantum 1200 memory_limit 1mb noecn' \
    'fq limit 987 flow_limit 123 maxrate 4mbit horizon 1s horizon_cap' 'prio bands 3'; do
    tc qdisc replace dev qa root handle 1: $spec
    show "${spec%% *} 1: root"
    ip -o link show qa | grep -q "qdisc ${spec%% *} " || fail "$(ip link show qa)"
    case "$spec" in
        pfifo*) echo "$result" | grep -q 'limit 127p' ;;
        codel*) echo "$result" | grep -q 'target 3ms interval 90ms ecn' ;;
        fq_codel*) echo "$result" | grep -q 'limit 500p flows 128 quantum 1200' ;;
        fq\ *) echo "$result" | grep -q 'limit 987p flow_limit 123p' ;;
        prio*) is bands "$(tc class show dev qa | grep -c 'class prio')" 3 ;;
    esac
    tc qdisc del dev qa root
done
tc qdisc add dev qa root handle 1: tbf rate 20mbit burst 32kb latency 200ms
tc qdisc replace dev qa parent 1:1 handle 2: fq_codel
show 'fq_codel 2: parent 1:1'
tc -s class show dev qa | grep -q 'class tbf 1:1'
tc qdisc del dev qa root
tc qdisc show dev qa | grep -q 'qdisc noqueue'
