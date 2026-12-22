# iptables -j CT: zones that keep connections with the same addresses apart,
# and which changes of a connection are told.
. /libexec/store/setup.sh
mkdir -p /var/run
cd $(mktemp -d)
all="router one two server"
trap 'pkill iperf3 || true; pkill bash || true
for name in $all; do ip netns delete $name 2>/dev/null || true; done' EXIT
for name in $all; do
    ip netns add $name
    ip -n $name link set lo up
done
router="ip netns exec router"
$router sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
# host <name> <net>: a host with the address 2 of a network of its own.
host() {
    ip -n router link add to-$1 type veth peer name eth0 netns $1
    ip -n router address add $2.1/24 dev to-$1
    ip -n router link set to-$1 up
    ip -n $1 address add $2.2/24 dev eth0
    ip -n $1 link set eth0 up
}
host server 10.2.0
$router iptables -t nat -A POSTROUTING -o to-server -j MASQUERADE
$router iptables -t mangle -A PREROUTING -i to-server -j CONNMARK --restore-mark
# Both clients have the same address and the same port. The interface says
# whose a question is, and the mark of the connection whose an answer.
number=0
for client in one two; do
    number=$((number + 1))
    host $client 10.1.0
    ip -n $client route add default via 10.1.0.1
    ip netns exec $client sh -c 'echo 40000 40000 > /proc/sys/net/ipv4/ip_local_port_range'
    ip -n router route add 10.1.0.0/24 dev to-$client table $((100 + number))
    ip -n router rule add fwmark $number table $((100 + number))
    $router iptables -t raw -A PREROUTING -i to-$client -j CT --zone-orig $number
    $router iptables -t mangle -A PREROUTING -i to-$client -j CONNMARK --set-mark $number
done
ip netns exec server iperf3 --server --daemon
listens server yes
for client in one two; do
    ip netns exec $client bash -c 'exec 3<>/dev/tcp/10.2.0.2/5201 && touch '$client' && sleep 20' &
done
for i in $(seq 100); do
    [ ! -e one ] || [ ! -e two ] || break
    sleep 0.1
done
$router cat /proc/net/nf_conntrack > list
[ -e one ] && [ -e two ] || fail "a client is not connected: $(cat list)"
for number in 1 2; do
    want="src=10.1.0.2 dst=10.2.0.2 sport=40000 dport=5201 zone-orig=$number src=10.2.0.2 dst=10.2.0.1 sport=5201 "
    is "connections of zone $number" "$(grep -c "$want" list)" 1
    listed=$($router conntrack -L -p tcp 2> /dev/null | grep -c " zone-orig=$number ")
    is "conntrack -L of zone $number" "$listed" 1
done
is "connections in one zone" "$(grep -c " zone=" list || true)" 0
is "ports of the router" "$(sed 's/.* dport=\([0-9]*\) .*/\1/' list | sort -u | wc -l)" 2

# A zone of both directions, by its number and by the mark of the packet.
ip netns add local
all="$all local"
in="ip netns exec local"
ip -n local link set lo up
rule() { $in iptables -t raw -A OUTPUT -p udp --dport "$@"; }
send() { $in bash -c "echo >/dev/udp/127.0.0.1/$1"; }
rule 9 -j CT --zone 7
rule 10 -j MARK --set-mark 5
rule 10 -j CT --zone mark
send 9
send 10
for pair in "9 7" "10 5"; do
    set -- $pair
    is "the zone of port $1" "$($in grep -c "dport=$1 .* zone=$2 " /proc/net/nf_conntrack)" 1
done
is "connections of zone 7" "$($in conntrack -L --zone 7 2> /dev/null | grep -c dport=9)" 1

# Only the end is told of one connection, and all of another. Unless events are
# on for good, Linux forgets which ones a rule names that comes before the first
# listener.
$in sh -c 'echo 1 > /proc/sys/net/netfilter/nf_conntrack_events'
rule 11 -j CT --ctevents destroy
$in timeout 10 conntrack -E -p udp > heard 2> /dev/null &
until grep -q "NEW.* dport=12 " heard; do
    send 11
    send 12
    sleep 0.05
done
$in conntrack -D -p udp --orig-port-dst 11 > /dev/null 2>&1 || fail "conntrack -D"
for i in $(seq 50); do
    ! grep -q "DESTROY.* dport=11 " heard || break
    sleep 0.1
done
grep -q "DESTROY.* dport=11 " heard || fail "nothing tells of the end: $(cat heard)"
! grep "NEW.* dport=11 " heard || fail "a beginning that no one was to hear of"

# The same by nft, for both directions and for one.
rules="table inet zones {
	chain out {
		type filter hook output priority raw; policy accept;
		udp dport 13 ct zone set 8
		udp dport 14 ct original zone set 9
		udp dport 15 notrack ct zone set 10
	}
}"
echo "$rules" | $in nft -f - || fail "nft does not set zones"
is "the rules" "$($in nft list table inet zones)" "$rules"
for port in 13 14 15; do send $port; done
for pair in "13 .* zone=8" "14 zone-orig=9" "15 .* zone=10"; do
    found=$($in grep -c "sport=[0-9]* dport=$pair " /proc/net/nf_conntrack || true)
    is "connections to port $pair" "$found" 1
done
