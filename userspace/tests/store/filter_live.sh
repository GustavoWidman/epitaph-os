# nft: chains and counters that only the elements of a map with timeouts name,
# and what rules see of the socket that a packet comes from.
. /libexec/store/setup.sh
mkdir -p /var/run
cd $(mktemp -d)
ip netns add live
trap 'pkill iperf3 || true; ip netns delete live' EXIT
in="ip netns exec live"
ip -n live link set lo up

$in nft -f - <<'RULES'
table ip t {
	counter one { }
	chain target { }
	map jumps { type ipv4_addr : verdict; flags timeout; }
	map counts { type ipv4_addr : counter; flags timeout; }
}
RULES
before=$($in nft -s list ruleset)
# busy <what> <rules>: the batch has to fail for something in use.
busy() {
    ! echo "$2" | $in nft -f - 2> said || fail "$1 went away"
    grep -q "Device or resource busy" said || fail "$1: $(cat said)"
    is "the ruleset after $1" "$($in nft -s list ruleset)" "$before"
}
busy "a chain that a new element jumps to" "add element ip t jumps { 10.0.0.1 : jump target }
delete chain ip t target"
busy "a counter that a new element names" 'add element ip t counts { 10.0.0.1 : "one" }
delete counter ip t one'

$in nft add element ip t jumps '{ 10.0.0.1 : jump target }'
$in nft add element ip t counts '{ 10.0.0.1 : "one" }'
before=$($in nft -s list ruleset)
busy "a chain that an element jumps to" "delete chain ip t target"
busy "a counter that an element names" "delete counter ip t one"
$in nft -f - <<'RULES' || fail "what only deleted elements name is in use"
delete element ip t jumps { 10.0.0.1 : jump target }
delete chain ip t target
delete element ip t counts { 10.0.0.1 : "one" }
delete counter ip t one
RULES
case $($in nft list table ip t) in
*target* | *one*) fail "a deleted chain or counter stayed" ;;
esac
$in nft delete table ip t

# The client is bound to one address, the server to all of them, and both to
# the same machine: on the way out only the sender counts. A reset can be of the
# machine, which has no address: the server is not there yet, or says more than
# one thing to a client that hung up.
$in iperf3 --server --daemon --port 80
$in nft -f - <<'RULES'
table ip s {
	counter client { }
	counter client_wild { }
	counter server { }
	counter server_wild { }
	counter handshake { }
	counter marked { }
	counter unmarked { }
	chain output {
		type filter hook output priority 0;
		tcp dport 80 socket wildcard 0 counter name client
		tcp dport 80 tcp flags & rst == 0 socket wildcard 1 counter name client_wild
		tcp sport 80 tcp flags & (syn | ack) == ack socket wildcard 0 counter name server
		tcp sport 80 tcp flags & rst == 0 socket wildcard 1 counter name server_wild
		tcp flags & (syn | ack) == (syn | ack) socket mark 0 counter name handshake
		icmp type echo-request socket mark 7 counter name marked
		icmp type echo-request socket mark 0 counter name unmarked
	}
}
RULES
i=0
until $in bash -c 'exec 3<>/dev/tcp/127.0.0.1/80 && echo x >&3 && sleep 0.2' 2> /dev/null; do
    i=$((i + 1))
    [ $i -lt 50 ] || fail "no way to the server"
    sleep 0.1
done
packets() { $in nft list counter ip s $1 | sed -n 's/.*packets \([0-9]*\).*/\1/p'; }
[ $(packets client) -ge 3 ] || fail "the client's packets were not its own: $(packets client)"
is "the client's as of a wildcard socket" "$(packets client_wild)" 0
[ $(packets server) -ge 1 ] || fail "the server's packets were not its own"
is "the server's as of a wildcard socket" "$(packets server_wild)" 0
is "the mark of a handshake" "$(packets handshake)" 0
$in ping -c 1 -W 5 127.0.0.1 > /dev/null || fail "ping"
is "a ping without a mark" "$(packets unmarked) $(packets marked)" "1 0"
if $in ping -m 7 -c 1 -W 5 127.0.0.1 > /dev/null 2>&1; then
    is "a ping with a mark" "$(packets unmarked) $(packets marked)" "1 1"
else
    echo "this ping sets no mark"
fi
$in nft delete table ip s

# What the machine sends by itself does not count as of the socket that it goes
# to. Its ICMP messages, and its resets over IPv4, are of sockets of its own,
# without an address or a mark; its resets over IPv6 are of none.
kinds="reset4 reset6 error4 error6 reply4"
for kind in $kinds; do
    $in nft -f - <<RULES
table inet k {
	counter $kind { }
	counter ${kind}_wild { }
	counter ${kind}_bound { }
	counter ${kind}_unmarked { }
	chain $kind {
		counter name $kind
		socket wildcard 1 counter name ${kind}_wild
		socket wildcard 0 counter name ${kind}_bound
		socket mark 0 counter name ${kind}_unmarked
	}
}
RULES
done
$in nft -f - <<'RULES'
table inet k {
	chain output {
		type filter hook output priority 0;
		meta nfproto ipv4 tcp sport 82 tcp flags & rst == rst jump reset4
		meta nfproto ipv6 tcp sport 82 tcp flags & rst == rst jump reset6
		icmp type destination-unreachable jump error4
		icmpv6 type destination-unreachable jump error6
		icmp type echo-reply jump reply4
	}
}
RULES
for address in 127.0.0.1 ::1; do
    ! $in bash -c "exec 3<>/dev/tcp/$address/82" 2> /dev/null || fail "a server at port 82"
    $in bash -c "echo x > /dev/udp/$address/83" || fail "a datagram to $address"
done
$in ping -c 1 -W 5 127.0.0.1 > /dev/null || fail "ping"
packets() { $in nft list counter inet k $1 | sed -n 's/.*packets \([0-9]*\).*/\1/p'; }
seen=
for kind in $kinds; do
    seen="$seen$kind $(packets $kind) $(packets ${kind}_wild) $(packets ${kind}_bound) $(packets ${kind}_unmarked), "
done
is "what the machine sends, bound to no address, to one, without a mark" "$seen" \
    "reset4 1 1 0 1, reset6 1 0 0 0, error4 1 1 0 1, error6 1 1 0 1, reply4 1 1 0 1, "
