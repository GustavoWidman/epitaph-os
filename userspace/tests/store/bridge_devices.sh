# Tracking in the bridge alone and device chains on either side of it.
. /libexec/store/setup.sh
. /libexec/store/bridge.sh
$fabric sh -c 'echo 0 > /proc/sys/net/bridge/bridge-nf-call-iptables'
$fabric nft add table bridge stateful
$fabric nft 'add chain bridge stateful across { type filter hook forward priority 0; }'
$fabric nft 'add rule bridge stateful across ip protocol icmp ct state established counter accept'
$fabric nft 'add rule bridge stateful across ip protocol icmp ct state new counter accept'
$fabric nft 'add rule bridge stateful across ip protocol icmp drop'
$west ping -c 1 -W 2 -s 3000 10.84.0.3 >/dev/null || fail "fragmented echo"
is "assembled request and reply" "$($fabric nft list chain bridge stateful across | grep -c 'packets 1 ')" 2

# Whoever listens hears at once of connections that only the bridge sees, and
# not up to a second later. A busy machine may need more than one try.
$fabric timeout 60 conntrack -E -e NEW -p icmp > heard 2> /dev/null &
until grep -q NEW heard; do
    crosses || fail "an echo is lost"
    sleep 0.05
done
hears_at_once() {
    local before n
    sleep 1.5
    before=$(grep -c NEW heard)
    for n in $(seq 6); do
        crosses || fail "an echo is lost"
        sleep 0.2
        [ $(($(grep -c NEW heard) - before)) -ge "$n" ] || return 1
    done
}
hears_at_once || hears_at_once || hears_at_once || fail "a new connection is told late"
kill $!
$fabric nft flush ruleset

$fabric nft add table netdev ports
$fabric nft 'add chain netdev ports out { type filter hook egress devices = { "port-east", "unused" } priority 0; }'
$fabric nft add rule netdev ports out ip daddr 10.84.0.3 drop
! crosses || fail "egress let a ping through"
$fabric nft flush ruleset
$fabric nft add table inet arrivals
$fabric nft 'add chain inet arrivals in { type filter hook ingress device "port-w*" priority 0; }'
$fabric nft add rule inet arrivals in ip daddr 10.84.0.3 drop
! crosses || fail "inet ingress missed a matching port"
ip -n fabric link set port-west down
ip -n fabric link set port-west name entry
ip -n fabric link set entry up
crosses || fail "ingress still matched after a rename"
$fabric nft flush ruleset

# A duplicate arrives even if the original is dropped. A forward
# consumes the original before a later drop.
$fabric nft add table netdev ports
$fabric nft 'add chain netdev ports in { type filter hook ingress device "entry" priority 0; }'
for action in dup fwd; do
    $fabric nft flush chain netdev ports in
    $fabric nft "add rule netdev ports in ip daddr 10.84.0.3 $action to \"port-east\""
    $fabric nft add rule netdev ports in ip daddr 10.84.0.3 counter drop
    crosses || fail "$action did not deliver"
    case "$action" in dup) count=1 ;; fwd) count=0 ;; esac
    $fabric nft list chain netdev ports in | grep -q "packets $count " || fail "$action verdict"
done
$fabric nft flush ruleset

ip -n west address add fd84::2/64 dev eth0 nodad
ip -n east address add fd84::3/64 dev eth0 nodad
crosses6() { $west ping -6 -c 1 -W 2 fd84::3 >/dev/null; }
crosses6 || fail "no IPv6 connectivity"
$fabric sh -c 'echo 1 > /proc/sys/net/bridge/bridge-nf-call-ip6tables'
$fabric ip6tables -A FORWARD -i br0 -o br0 -d fd84::3 -j DROP
! crosses6 || fail "ip6tables let an echo through"
