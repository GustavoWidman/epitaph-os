# nft, iptables and conntrack: a router between two hosts that lets some of
# what crosses it through, translates addresses and tells of its connections.
. /libexec/store/setup.sh
mkdir -p /var/run
cd $(mktemp -d)
all="router left right"
trap 'pkill iperf3 || true
for name in $all; do ip netns delete $name 2>/dev/null || true; done' EXIT

for name in $all; do
    ip netns add $name
    ip -n $name link set lo up
done
host() {
    local name=$1 net=$2
    ip -n router link add to-$name type veth peer name eth0 netns $name
    ip -n router address add $net.1/24 dev to-$name
    ip -n router link set to-$name up
    ip -n $name address add $net.2/24 dev eth0
    ip -n $name link set eth0 up
}
host left 10.83.1
host right 10.83.2
ip -n left route add default via 10.83.1.1
router="ip netns exec router"
left="ip netns exec left"
$router sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
ip netns exec right iperf3 --server --daemon --port 80
$router iperf3 --server --daemon --port 22
# connects <address> <port>: whether the left host reaches it.
connects() { timeout ${limit:-10} $left bash -c "exec 3<>/dev/tcp/$1/$2" 2> said; }

# The right host knows no way back, so only what is masqueraded is answered.
cat > rules <<'RULES'
table inet filter {
	counter crossed {
	}

	set open {
		type inet_service
		elements = { 22, 80, 443 }
	}

	map ports {
		type inet_service : ipv4_addr . inet_service
		elements = { 8080 : 10.83.2.2 . 80 }
	}

	chain input {
		type filter hook input priority filter; policy drop;
		ct state vmap { invalid : drop, established : accept, related : accept }
		tcp dport @open accept
		icmp type echo-request limit rate 10/second burst 5 packets accept
	}

	chain forward {
		type filter hook forward priority filter; policy drop;
		ct state vmap { invalid : drop, established : accept, related : accept }
		tcp dport 25 reject with tcp reset
		tcp dport 26 reject with icmpx admin-prohibited
		iifname "to-left" ether saddr != 00:00:00:00:00:00 ip daddr 10.83.2.0/24 counter name "crossed" accept
	}

	chain decided {
		udp dport 53 queue to 7
		udp dport 54 queue flags bypass,fanout to 0-3
		queue flags bypass to numgen inc mod 4
	}

	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		dnat ip to tcp dport map @ports
	}

	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr 10.83.1.0/24 oifname "to-right" masquerade
	}
}
RULES
$router nft -f rules
is "nft list ruleset" "$($router nft -s list ruleset)" "$(cat rules)"
$left ping -c 1 -W 5 10.83.2.2 > /dev/null || fail "nothing crosses"
connects 10.83.2.2 80 || fail "no way to a port beyond: $(cat said)"
connects 10.83.1.1 22 || fail "no way to the open port: $(cat said)"
connects 10.83.1.1 8080 || fail "no way to the published port: $(cat said)"
! limit=0.5 connects 10.83.1.1 23 || fail "a way to a closed port"
! connects 10.83.2.2 25 || fail "a way to a rejected port"
grep -q "Connection refused" said || fail "a reset gave: $(cat said)"
! connects 10.83.2.2 26 || fail "a way to a prohibited port"
grep -q "No route to host" said || fail "a prohibition gave: $(cat said)"
# Two connections and a ping began, each with one packet that counts here.
is "the counter" "$($router nft list counter inet filter crossed | grep -o 'packets [0-9]*')" \
    "packets 3"
! $router nft add rule inet filter input jump nowhere 2> said || fail "a jump to nowhere"
grep -q "No such file or directory" said || fail "nft said: $(cat said)"

# What a program changes others hear of, and a batch that fails changes nothing.
$router timeout 10 nft monitor > heard &
monitor=$!
until grep -q "element.*{ 993 }" heard; do
    $router nft add element inet filter open '{ 993 }'
    $router nft delete element inet filter open '{ 993 }'
    sleep 0.1
done
kill $monitor
! $router nft -f - 2> /dev/null <<'RULES' || fail "half a batch"
add element inet filter open { 994 }
add element inet filter closed { 995 }
RULES
! $router nft get element inet filter open '{ 994 }' 2> /dev/null || fail "half of it stayed"

# conntrack: the connections, by both their addresses.
listed=$($router conntrack -L -p tcp --orig-port-dst 8080 2> /dev/null | tr -s ' ')
case $listed in
*"src=10.83.1.2 dst=10.83.1.1 "*" dport=8080 src=10.83.2.2 dst=10.83.2.1 sport=80 "*) ;;
*) fail "conntrack -L gave: $listed" ;;
esac
is "its count" "$($router conntrack -C)" "$($router conntrack -L 2> /dev/null | wc -l)"
$router conntrack -D -p icmp > /dev/null 2>&1 || fail "conntrack -D"
! $router grep icmp /proc/net/nf_conntrack || fail "a deleted connection stayed"
$router conntrack -F 2> /dev/null
$router timeout 60 conntrack -E -p icmp > heard 2> /dev/null &
monitor=$!
until grep -q "NEW.*src=10.83.1.2 dst=10.83.2.2 type=8 .*UNREPLIED" heard; do
    $left ping -c 1 -W 1 10.83.2.2 > /dev/null
done
told_at_once $left ping -c 1 -W 5 10.83.2.2
kill $monitor

# The rules apart from address translation, then all of them.
ip -n right route add default via 10.83.2.1
$router nft flush chain inet filter postrouting
stream left right 10.83.2.2 store_filtered
$router nft add rule inet filter postrouting masquerade
stream left right 10.83.2.2 store_masqueraded
$router nft flush ruleset
is "an empty ruleset" "$($router nft list ruleset)" ""

# Before it leaves, a packet that crosses is still known by the interface it
# came by. One of the router itself came by none, which is no group either.
$router sh -c 'echo 1 > /proc/sys/net/ipv6/conf/all/forwarding'
for name in left right; do
    net=fd83:$([ $name = left ] && echo 1 || echo 2)
    ip -n router address add $net::1/64 dev to-$name nodad
    ip -n $name address add $net::2/64 dev eth0 nodad
    ip -n $name route add default via $net::1
done
ip -n router link set to-left group 7
$router ipset create came hash:net,iface
$router ipset add came 10.83.1.0/24,to-left
$router iptables -t mangle -A POSTROUTING -p icmp -m set --match-set came src,src
$router nft -f - <<'RULES'
table inet leaving {
	chain look {
		iifname "to-left" iif "to-left" iifgroup 7 iiftype ether oifname "to-right" counter comment "crossed"
		iifname != "to-left" iif != "to-left" oifname "to-right" counter comment "own"
		iifgroup != 7 counter comment "grouped"
	}

	chain postrouting {
		type filter hook postrouting priority srcnat; policy accept;
		icmp type echo-request jump look
		icmpv6 type echo-request jump look
	}
}
RULES
for run in "$left" "$router"; do
    for to in 10.83.2.2 fd83:2::2; do
        $run ping -c 1 -W 5 $to > /dev/null || fail "no answer from $to"
    done
done
is "what leaves" "$($router nft list chain inet leaving look \
    | sed -n 's/.*packets \([0-9]*\) .*comment \(.*\)/\2 \1/p' | paste -sd ' ')" \
    '"crossed" 2 "own" 2 "grouped" 0'
is "what leaves by a set" "$($router iptables -t mangle -L POSTROUTING -vnx \
    | awk '/match-set came/ { print $1 }')" 1
$router iptables -t mangle -F POSTROUTING
$router ipset destroy came
$router nft delete table inet leaving
ip -n router link set to-left group default

# A blocklist, which goes to the kernel as one message of megabytes.
{
    echo "table ip blocklist { set blocked { type ipv4_addr; size 60000; elements = {"
    seq 0 49999 | awk '{ printf "10.%d.%d.%d,\n", $1 / 65536, $1 / 256 % 256, $1 % 256 }'
    printf "}\n}\n}\n"
} | $router nft -f -
$router nft get element ip blocklist blocked '{ 10.0.195.79 }' > /dev/null || fail "an element is missing"
! $router nft get element ip blocklist blocked '{ 10.0.195.80 }' 2> /dev/null || fail "an element is too many"
$router nft delete table ip blocklist

# iptables, whose matches and targets are extensions of their own.
cat > rules <<'RULES'
*mangle
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
-A PREROUTING -m rpfilter --validmark --invert -j DROP
-A FORWARD -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
COMMIT
*filter
:INPUT ACCEPT [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:user - [0:0]
-A FORWARD -j user
-A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A FORWARD -p tcp -m multiport --dports 25,26 -m comment --comment "no mail" -j REJECT --reject-with tcp-reset
-A FORWARD -i to-left -m mark --mark 0x40000/0xff0000 -j ACCEPT
-A user -i to-left -j MARK --set-xmark 0x40000/0xff0000
-A user -j RETURN
COMMIT
*nat
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
-A PREROUTING -p tcp -m addrtype --dst-type LOCAL -m tcp --dport 8080 -j DNAT --to-destination 10.83.2.2:80
-A PREROUTING -p tcp -m tcp --dport 8022 -j REDIRECT --to-ports 22
-A POSTROUTING -s 10.83.1.0/24 ! -o to-left -j MASQUERADE
COMMIT
RULES
ip -n right route delete default
$router iptables-restore < rules
is "iptables-save" "$($router iptables-save | grep -v '^#' | sed 's/\[.*\]/[0:0]/')" "$(cat rules)"
connects 10.83.2.2 80 || fail "iptables: no way to a port beyond: $(cat said)"
connects 10.83.1.1 8080 || fail "iptables: no way to the published port: $(cat said)"
connects 10.83.1.1 8022 || fail "iptables: no way to the redirected port: $(cat said)"
! connects 10.83.2.2 26 || fail "iptables: a way to a rejected port"
$router iptables -t nat -C POSTROUTING -s 10.83.1.0/24 ! -o to-left -j MASQUERADE \
    || fail "iptables -C does not find a rule"
$router iptables -t nat -F PREROUTING
! connects 10.83.1.1 8080 || fail "iptables: the published port stayed"

# Rules keep the index across a swap. The target records the hosts that
# reached an open port, and the match blocks a second connection from them.
$router ipset create blocked hash:ip,port counters comment
$router ipset create pending hash:ip,port counters comment
$router ipset add pending 10.83.1.2,6:80 comment source
$router ipset save pending > saved
$router ipset destroy pending
$router ipset restore < saved
is "ipset save after restore" "$($router ipset save pending)" "$(cat saved)"
$router iptables -I FORWARD -p tcp -m set --match-set blocked src,dst -j REJECT --reject-with tcp-reset
connects 10.83.2.2 80 || fail "an empty set matched"
$router ipset swap blocked pending
! connects 10.83.2.2 80 || fail "a swapped entry did not match"
$router ipset list blocked | grep -Eq '^10.83.1.2,6:80 packets [1-9].*comment "source"' || fail "ipset counters"
! $router ipset destroy blocked 2> said || fail "destroyed the set of a rule"
grep -q "in use" said || fail "ipset destroy gave: $(cat said)"
$router iptables -D FORWARD 1
$router ipset destroy blocked
$router ipset create seen hash:ip timeout 60
$router iptables -I FORWARD -i to-left -j SET --add-set seen src --timeout 1 --exist
connects 10.83.2.2 80 || fail "SET stopped a packet"
$router ipset test seen 10.83.1.2 || fail "SET missed the sender"
! $left ipset list seen 2> /dev/null || fail "a set crossed namespaces"
# A late segment of the connection would renew the entry. With the rule gone
# nothing renews it, and a second is its whole life.
$router iptables -D FORWARD 1
sleep 1.5
! $router ipset test seen 10.83.1.2 2> /dev/null || fail "an entry outlived its timeout"
$router ipset destroy

# ipset's own cases are lines of the expected status and a command.
while read -r expected command; do
    status=0
    $router $command > said 2>&1 || status=$?
    is "$command ($(cat said))" "$status" "$expected"
done < /libexec/store/ipset-tests

# An ordered union, ports, networks and masks in both address families.
$router ipset restore <<'SETS'
create ports bitmap:port range 1-1024
add ports 80-82
create tuple hash:ip,port,ip
add tuple 10.83.1.2,6:80,10.83.2.2
create second hash:ip,port,net family inet6
add second 2001:db8::1,6:80,2001:db8:1::/64
create networks hash:net,port
add networks 10.83.0.0/16,6:80
add networks 10.83.1.0/24,6:80 nomatch
create devices hash:net,iface
add devices 10.83.1.0/24,to- wildcard
create masked hash:ip family inet6 netmask 64 bucketsize 8
add masked 2001:db8::1
create macs hash:mac
add macs 02:00:00:00:00:01
create pairs bitmap:ip,mac range 10.83.1.0/24
add pairs 10.83.1.2,02:00:00:00:00:01
create union list:set
add union networks
add union tuple before networks
SETS
$router ipset test union tuple before networks
$router ipset test ports 81
$router ipset test second 2001:db8::1,6:80,2001:db8:1::4
$router ipset test masked 2001:db8::5
$router ipset test devices 10.83.1.2,to-left
$router ipset test pairs 10.83.1.2,02:00:00:00:00:01
$router ipset test macs 02:00:00:00:00:01
! $router ipset test networks 10.83.1.2,6:80 2> /dev/null || fail "ignored nomatch"
$router ipset test networks 10.83.2.2,6:80
$router iptables -I FORWARD -p tcp -m set --match-set union src,dst,dst -j REJECT --reject-with tcp-reset
! connects 10.83.2.2 80 || fail "tuple in list:set missed a connection"
$router ipset del union tuple
connects 10.83.2.2 80 || fail "nomatch in list:set stopped a connection"
$router iptables -D FORWARD 1
$router ipset flush union
$router ipset destroy

# A mark from an entry can be used in a later rule.
$router ipset create marks hash:ip skbinfo
$router ipset add marks 10.83.1.2 skbmark 0x42/0xff skbprio 1:2 skbqueue 0
$router iptables -t mangle -I FORWARD -j SET --map-set marks src --map-mark
$router iptables -I FORWARD -p tcp -m mark --mark 0x42/0xff -j REJECT --reject-with tcp-reset
! connects 10.83.2.2 80 || fail "SET did not apply the mark"
$router iptables -t mangle -D FORWARD 1
$router iptables -D FORWARD 1
$router ipset destroy

# The line number in a failed restore identifies the bad entry of a batch.
if $router ipset restore 2> said <<'SETS'
create lines hash:ip
add lines 192.0.2.1
add lines 192.0.2.2
add lines 192.0.2.1
add lines 192.0.2.3
SETS
then
    fail "ipset restore accepted a duplicate"
fi
grep -q 'Error in line 4:' said || fail "ipset restore gave: $(cat said)"
$router ipset test lines 192.0.2.2
! $router ipset test lines 192.0.2.3 2> /dev/null || fail "restore continued past a failure"
! $router setpriv --bounding-set=-net_admin ipset list 2> said || fail "listed sets without CAP_NET_ADMIN"
grep -q 'Operation not permitted' said || fail "unprivileged ipset gave: $(cat said)"
$router ipset destroy
