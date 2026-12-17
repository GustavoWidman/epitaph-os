# Count frames received on the far end of a veth pair during a UDP stream.
. /libexec/store/setup.sh
. /libexec/store/bridge.sh

received() { ip netns exec east cat /sys/class/net/eth0/statistics/rx_packets; }
rate() {
    local before start elapsed count
    ip netns exec east iperf3 --server --one-off --daemon --bind 10.84.0.3
    listens east yes
    before=$(received)
    start=$(date +%s%N)
    $west iperf3 -c 10.84.0.3 -u -b 0 -l 64 -t 1 > result || fail "$(cat result)"
    elapsed=$(($(date +%s%N) - start))
    count=$(($(received) - before))
    [ "$count" -gt 0 ] || fail "no packets received"
    echo "bench bridge_$1 $((count * 1000000000 / elapsed)) packets/s" > /dev/console
    listens east ""
}

# A comparison kernel without bridge hooks can run the first case.
setting=/proc/sys/net/bridge/bridge-nf-call-iptables
if $fabric test -e "$setting"; then
    $fabric sh -c "echo 0 > $setting"
fi
rate plain
$fabric test -e "$setting" || exit 0
$fabric sh -c "echo 1 > $setting"
for i in $(seq 10); do
    $fabric iptables -A FORWARD -i br0 -o br0 -d 192.0.2.$i -j DROP
done
rate iptables
$fabric nft flush ruleset
$fabric sh -c "echo 0 > $setting"
$fabric nft add table bridge links
$fabric nft 'add chain bridge links forward { type filter hook forward priority filter; }'
for i in $(seq 10); do
    $fabric nft add rule bridge links forward ip daddr 192.0.2.$i drop
done
rate nftables
