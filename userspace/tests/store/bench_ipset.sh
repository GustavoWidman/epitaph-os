# Count the packets that passed a set lookup during a UDP stream, and
# time the insertion of the first 100000 addresses from a file in tmpfs.
. /libexec/store/setup.sh
mkdir -p /var/run
dir=$(mktemp -d)
trap 'ip netns delete rates; rm -rf "$dir"' EXIT
ip netns add rates
ip -n rates link set lo up
run="ip netns exec rates"
$run ipset create hosts hash:ip hashsize 1048576 maxelem 1100000
seq 1 100000 | awk '{ printf "add hosts 127.%d.%d.%d\n", $1 / 65536, $1 / 256 % 256, $1 % 256 }' > "$dir/hosts"
start=$(date +%s%N)
$run ipset restore < "$dir/hosts"
echo "bench ipset_restore_100k $((($(date +%s%N) - start) / 1000)) us" > /dev/console
$run iptables -A OUTPUT -p udp -m set --match-set hosts src -j ACCEPT

rate() {
    local packets start elapsed
    is "entries" "$($run ipset list hosts -t | sed -n 's/^Number of entries: //p')" "$1"
    $run iptables -Z OUTPUT
    $run iperf3 --server --one-off --daemon --bind 127.0.0.1
    listens rates yes
    start=$(date +%s%N)
    $run iperf3 -c 127.0.0.1 -u -b 0 -l 64 -t 1 > "$dir/log" || fail "$(cat "$dir/log")"
    elapsed=$(($(date +%s%N) - start))
    packets=$($run iptables -nvxL OUTPUT | awk '/match-set hosts/ {print $1}')
    [ "${packets:-0}" -gt 0 ] || fail "no packets matched"
    echo "bench ipset_$1 $((packets * 1000000000 / elapsed)) packets/s" > /dev/console
    listens rates ""
}
rate 100000
$run ipset add hosts 127.1.134.161-127.15.66.64
rate 1000000
