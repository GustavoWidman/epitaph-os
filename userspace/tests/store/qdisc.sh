# Exercise iproute2's parsers of the options, classes and statistics.
. /libexec/store/setup.sh
trap 'ip link del qa 2>/dev/null || true' EXIT
check_setting() {
    file=/proc/sys/net/core/$1
    saved=$(cat "$file")
    echo "$2" > "$file"
    actual=$(cat "$file")
    echo "$saved" > "$file"
    is "$1" "$actual" "$2"
}
check_setting default_qdisc fq_codel
check_setting netdev_max_backlog 1234
check_setting dev_weight 96
ip link add qa type veth peer name qb
# Keep IPv6 address probes out of the measured backlog.
echo 1 > /proc/sys/net/ipv6/conf/qa/disable_ipv6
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
        bfifo*) echo "$result" | grep -q 'limit 30000b' ;;
        pfifo*) echo "$result" | grep -q 'limit 127p' ;;
        codel*) echo "$result" | grep -q 'target 3ms interval 90ms ecn' ;;
        fq_codel*) echo "$result" | grep -q 'limit 500p flows 128 quantum 1200' ;;
        fq\ *) echo "$result" | grep -q 'limit 987p flow_limit 123p' ;;
        prio*)
            is bands "$(tc class show dev qa | grep -c 'class prio')" 3
            tc qdisc add dev qa parent 1:2 handle 2: pfifo limit 30
            show 'pfifo 2: parent 1:2 limit 30p'
            tc qdisc del dev qa parent 1:2
            ;;
    esac
    tc qdisc del dev qa root
done
tc qdisc add dev qa root handle 1: tbf rate 20mbit burst 32kb latency 200ms
tc qdisc replace dev qa parent 1:1 handle 2: fq_codel
show 'fq_codel 2: parent 1:1'
tc -s class show dev qa | grep -q 'class tbf 1:1'
tc qdisc del dev qa root
tc qdisc show dev qa | grep -q 'qdisc noqueue'

# A partial update keeps every option it omits, including on replace.
tc qdisc add dev qa root handle 1: fq limit 333 flow_limit 71
tc qdisc change dev qa root handle 1: fq limit 222
show 'fq 1: root .*limit 222p flow_limit 71p'
tc qdisc replace dev qa root handle 1: fq flow_limit 29
show 'fq 1: root .*limit 222p flow_limit 29p'
tc qdisc del dev qa root

# One packet consumes the burst. The next seven wait long enough to
# inspect their queue through both changes. No ARP traffic shares it.
ip addr add 198.18.0.1/24 dev qa
ip neigh add 198.18.0.2 lladdr 02:00:00:00:00:42 nud permanent dev qa
tc qdisc add dev qa root handle 1: tbf rate 800bit burst 1600b limit 32000
tc qdisc add dev qa parent 1:1 handle 2: codel limit 10 target 8ms interval 200ms
bash -c 'exec 3>/dev/udp/198.18.0.2/8000; for i in {1..8}; do printf "%1200s" "$i" >&3; done'
backlog() {
    show "codel 2: parent 1:1 .*limit ${1}p .*target 8ms interval 200ms"
    leaf=$(echo "$result" | sed -n '/^qdisc codel /,/backlog/p')
    # Linux charges the head reserved by tbf to this child at peek.
    sent=$(echo "$leaf" | sed -n 's/^ Sent \([1-9][0-9]* bytes [1-9][0-9]* pkt\).*/\1/p')
    [ -n "$sent" ] || fail "$leaf"
    is "child sent" "$sent" "${saved_sent:=$sent}"
    echo "$leaf" | grep -q "backlog .* ${2}p " || fail "$leaf"
}
backlog 10 7
tc qdisc change dev qa parent 1:1 handle 2: codel limit 5
backlog 5 5
tc qdisc replace dev qa parent 1:1 handle 2: codel limit 3
backlog 3 3
tc qdisc del dev qa root

# SET supplies both a queue mapping and a class ID. Without the
# priority override, the default map would send this packet to 1:2.
tc qdisc add dev qa root handle 1: prio
tc qdisc add dev qa parent 1:1 handle 2: pfifo
ipset create qa-priority hash:ip skbinfo
ipset add qa-priority 198.18.0.2 skbprio 1:1 skbqueue 0
mapping() {
    iptables -t mangle "$1" POSTROUTING -o qa -j SET --map-set qa-priority dst --map-prio --map-queue
}
mapping -A
trap 'mapping -D; ipset destroy qa-priority; ip link del qa' EXIT
bash -c 'echo test >/dev/udp/198.18.0.2/8000'
show 'pfifo 2: parent 1:1'
echo "$result" | grep -A 1 '^qdisc pfifo 2:' | grep -q 'Sent [1-9][0-9]* bytes 1 pkt' || fail "$result"
