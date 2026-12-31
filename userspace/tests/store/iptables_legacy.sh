# iptables-legacy: the same router as in `store::filter`, whose tables come and
# go through the options of `ip_tables` and not as rules of nftables.
. /libexec/store/setup.sh
case $(uname -r) in
*epitaph*) ;;
*)
    echo "the tests' Linux has no ip_tables"
    exit 77
    ;;
esac
mkdir -p /run /var/run
cd $(mktemp -d)
all="router left right"
trap 'pkill iperf3 || true
for name in $all; do ip netns delete $name 2>/dev/null || true; done' EXIT

for name in $all; do
    ip netns add $name
    ip -n $name link set lo up
done
for at in left.1 right.2; do
    name=${at%.*} net=${at#*.}
    ip -n router link add to-$name type veth peer name eth0 netns $name
    ip -n router address add 10.83.$net.1/24 dev to-$name
    ip -n router address add fd83:$net::1/64 dev to-$name nodad
    ip -n router link set to-$name up
    ip -n $name address add 10.83.$net.2/24 dev eth0
    ip -n $name address add fd83:$net::2/64 dev eth0 nodad
    ip -n $name link set eth0 up
    ip -n $name route add default via fd83:$net::1
done
ip -n left route add default via 10.83.1.1
router="ip netns exec router"
left="ip netns exec left"
$router sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward
echo 1 > /proc/sys/net/ipv6/conf/all/forwarding'
ip netns exec right iperf3 --server --daemon --port 80
$router iperf3 --server --daemon --port 22
connects() { timeout ${limit:-10} $left bash -c "exec 3<>/dev/tcp/$1/$2" 2> said; }
names() { $router cat /proc/net/ip${1-}_tables_names | paste -sd ' '; }

# The right host knows no way back, so only what is masqueraded is answered.
is "the tables of a new network" "$(names)" ""
cat > rules <<'RULES'
*nat
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
-A PREROUTING -p tcp -m addrtype --dst-type LOCAL -m tcp --dport 8080 -j DNAT --to-destination 10.83.2.2:80
-A PREROUTING -p tcp -m tcp --dport 8022 -j REDIRECT --to-ports 22
-A POSTROUTING -s 10.83.1.0/24 ! -o to-left -j MASQUERADE
COMMIT
*filter
:INPUT ACCEPT [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:late - [0:0]
:user - [0:0]
-A FORWARD -j user
-A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A FORWARD -p tcp -m multiport --dports 25,26 -m comment --comment "no mail" -j REJECT --reject-with tcp-reset
-A FORWARD -i to-left -m mark --mark 0x40000/0xff0000 -g late
-A FORWARD -j REJECT --reject-with icmp-port-unreachable
-A late -p tcp -j ACCEPT
-A user -i to-left -j MARK --set-xmark 0x40000/0xff0000
-A user -j RETURN
COMMIT
*mangle
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
-A PREROUTING -m rpfilter --validmark --invert -j DROP
-A FORWARD -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
COMMIT
RULES
$router iptables-legacy-restore < rules
is "the tables" "$(names)" "mangle filter nat"
is "the tables of IPv6" "$(names 6)" ""
saved() { $router iptables-legacy-save "$@" | grep -v '^#'; }
# Which prints the newest table first.
in_order() { sed 's/\[.*\]/[0:0]/' | sed 's/^COMMIT$/&\n/' | awk -v RS= '{ all[NR] = $0 }
    END { for (at = NR; at; at--) print all[at] }'; }
is "iptables-legacy-save" "$(saved | in_order)" "$(cat rules)"
connects 10.83.2.2 80 || fail "no way to a port beyond: $(cat said)"
connects 10.83.1.1 8080 || fail "no way to the published port: $(cat said)"
connects 10.83.1.1 8022 || fail "no way to the redirected port: $(cat said)"
! connects 10.83.2.2 25 || fail "a way to a rejected port"
grep -q "Connection refused" said || fail "a reset gave: $(cat said)"
# Behind the goto the policy decides, so no error comes back.
! $left ping -c 1 -W 0.5 10.83.2.2 > said || fail "a way around the policy"
! grep -q Unreachable said || fail "the chain behind a goto went on: $(cat said)"

# One rule at a time, with the counters of the others as they are.
crossed() { $router iptables-legacy -t nat -L POSTROUTING -vnx | awk '/MASQUERADE/ { print $1 }'; }
before=$(crossed)
[ "$before" -ge 2 ] || fail "MASQUERADE counted $before connections"
$router iptables-legacy -t nat -A POSTROUTING -p udp -j ACCEPT
is "a counter beside a new rule" "$(crossed)" "$before"
$router iptables-legacy -t nat -C POSTROUTING -p udp -j ACCEPT || fail "-C does not find a rule"
$router iptables-legacy -t nat -D POSTROUTING -p udp -j ACCEPT
! $router iptables-legacy -t nat -C POSTROUTING -p udp -j ACCEPT 2> /dev/null || fail "a deleted rule"
saved -c > counted
$router iptables-legacy-restore -c < counted
grep -v "FORWARD\|MARK\|user" counted > some
saved -c | grep -v "FORWARD\|MARK\|user" | diff some - || fail "counters that came back are others"
$router iptables-legacy -t nat -Z POSTROUTING
is "a counter set to zero" "$(crossed)" 0

# What cannot be a table, and who may not change one.
$router iptables-legacy -N one
$router iptables-legacy -N other
$router iptables-legacy -A FORWARD -j one
$router iptables-legacy -A one -j other
! $router iptables-legacy -A other -j one 2> said || fail "a loop"
grep -q "Too many levels of symbolic links" said || fail "a loop gave: $(cat said)"
! $router iptables-legacy -t nat -A PREROUTING -j DROPS 2> said || fail "a jump to nowhere"
! $router setpriv --bounding-set=-net_admin iptables-legacy -L 2> said || fail "listed without CAP_NET_ADMIN"
unshare -Urn iptables-legacy -A INPUT -j DROP || fail "root of a user namespace has no tables"
is "the rules of others" "$($left iptables-legacy -S FORWARD)" "-P FORWARD ACCEPT"

# Both kinds of rules at once. The tables of nftables do not show the others,
# and what either drops is dropped.
is "nft list ruleset" "$($router nft list ruleset)" ""
$router nft -f - <<'RULES'
table ip beside {
	chain prerouting {
		type nat hook prerouting priority dstnat - 1; policy accept;
		tcp dport 8081 dnat to 10.83.2.2:80
		tcp dport 8080 dnat to 10.83.2.2:81
	}

	chain forward {
		type filter hook forward priority filter; policy accept;
		tcp dport 80 meta mark 0x50000 drop
	}
}
RULES
connects 10.83.1.1 8081 || fail "no way to the port that nft published: $(cat said)"
! connects 10.83.1.1 8080 || fail "iptables decided before nft"
$router iptables-legacy -t mangle -A FORWARD -j MARK --set-mark 0x50000
! limit=0.5 connects 10.83.1.1 8081 || fail "nft does not see the mark of mangle"
$router iptables-legacy -t mangle -D FORWARD -j MARK --set-mark 0x50000
$router nft delete table ip beside
connects 10.83.1.1 8080 || fail "the published port went with nft's: $(cat said)"

# IPv6, with a match and a target of its own.
$router ip6tables-legacy-restore <<'RULES'
*filter
:INPUT ACCEPT [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
-A FORWARD -p ipv6-icmp -m icmp6 --icmpv6-type 128 -m limit --limit 1/hour --limit-burst 2 -j ACCEPT
-A FORWARD -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A FORWARD -p tcp -j REJECT --reject-with icmp6-adm-prohibited
COMMIT
RULES
is "the tables of IPv6" "$(names 6)" "filter"
$left ping -c 2 -i 0.2 -W 5 fd83:2::2 > /dev/null || fail "no answer by IPv6"
! connects fd83:2::2 80 || fail "a way by IPv6"
grep -q "Permission denied" said || fail "a prohibition gave: $(cat said)"

# Tables come and go while packets run through them.
$left iperf3 --client 10.83.2.2 --port 80 --time 3 > stream &
stream=$!
for n in $(seq 20); do
    $router iptables-legacy-restore < rules
    $router iptables-legacy -I FORWARD -p udp --dport $n -j DROP
done
wait $stream || fail "a stream ended: $(cat stream)"
