# Two hosts joined by a bridge in a third namespace.
. /libexec/store/setup.sh
mkdir -p /var/run
cd $(mktemp -d)
trap 'for name in fabric west east; do ip netns delete $name 2>/dev/null || true; done' EXIT
for name in fabric west east; do
    ip netns add $name
    ip -n $name link set lo up
done
fabric="ip netns exec fabric"
west="ip netns exec west"
ip -n fabric link add br0 type bridge
ip -n fabric address add 10.84.0.1/24 dev br0
ip -n fabric link set br0 up
attach() {
    ip -n fabric link add port-$1 type veth peer name eth0 netns $1
    ip -n fabric link set port-$1 master br0 up
    ip -n $1 address add 10.84.0.$2/24 dev eth0
    ip -n $1 link set eth0 up
}
attach west 2
attach east 3
crosses() { $west ping -c 1 -W 1 10.84.0.3 >/dev/null; }
crosses || fail "no way across the bridge"

cat > rules <<'RULES'
table bridge guard {
	chain forward {
		type filter hook forward priority filter; policy accept;
		iifname "port-west" meta ibrname "br0" oifname "port-east" ip daddr 10.84.0.3 counter drop
	}
}
RULES
$fabric nft -f rules
is "bridge listing" "$($fabric nft -s list ruleset)" "$(cat rules)"
! crosses || fail "bridge forward let a ping through"
$fabric nft list chain bridge guard forward | grep -q 'packets 1 ' || fail "no bridge count"
$fabric nft flush ruleset
crosses || fail "bridge rule survived a flush"

$fabric nft add table netdev ports
$fabric nft 'add chain netdev ports in { type filter hook ingress device "port-west" priority 0; }'
$fabric nft add rule netdev ports in ip daddr 10.84.0.3 drop
! crosses || fail "ingress let a ping through"
$fabric nft flush ruleset
crosses || fail "ingress rule survived a flush"

$fabric nft add table arp hosts
$fabric nft 'add chain arp hosts in { type filter hook input priority 0; }'
$fabric nft add rule arp hosts in arp operation request counter drop
! $west ping -c 1 -W 1 10.84.0.1 >/dev/null || fail "ARP request got through"
$fabric nft list chain arp hosts in | grep -Eq 'packets [1-9]' || fail "no ARP count"
$fabric nft flush ruleset
$west ping -c 1 -W 5 10.84.0.1 >/dev/null || fail "no way to the bridge"

# The namespace switch and the per-bridge switch each suffice.
call_tables() { $fabric sh -c "echo $1 > /proc/sys/net/bridge/bridge-nf-call-iptables"; }
call_tables 0
$fabric iptables -A FORWARD -i br0 -o br0 -j DROP
crosses || fail "forwarding went through iptables with both switches off"
call_tables 1
! crosses || fail "iptables did not isolate the ports"
call_tables 0
ip -n fabric link set br0 type bridge nf_call_iptables 1
is "bridge setting" "$($fabric cat /sys/class/net/br0/bridge/nf_call_iptables)" 1
! crosses || fail "the bridge switch did not isolate the ports"
$fabric iptables -F FORWARD
call_tables 1
crosses || fail "nothing crosses after deleting the isolation rule"

# A locally delivered request only comes to IP prerouting once.
$fabric iptables -t raw -A PREROUTING -i br0 -d 10.84.0.1 -p icmp -j ACCEPT
$west ping -c 1 -W 2 10.84.0.1 >/dev/null || fail "local delivery"
is "prerouting count" "$($fabric iptables -t raw -nvxL PREROUTING | awk '/ACCEPT.*icmp/ {print $1}')" 1

# A destination behind the same bridge needs another MAC, and the reply
# must come from the address the sender chose.
$fabric sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
ip -n fabric neigh flush dev br0
$fabric iptables -t nat -A PREROUTING -i br0 -d 10.84.0.1 -p icmp -j DNAT --to-destination 10.84.0.3
$fabric iptables -A FORWARD -s 10.84.0.3 -d 10.84.0.2 -m conntrack --ctstate ESTABLISHED -j ACCEPT
$west ping -c 1 -W 2 10.84.0.1 > reply || fail "no reply through DNAT"
grep -q 'bytes from 10.84.0.1' reply || fail "wrong source on reply"
is "tracked replies" "$($fabric iptables -nvxL FORWARD | awk '/ESTABLISHED/ {print $1}')" 1
# A second namespace must not observe changes to the first one's switches.
$west sh -c 'echo 0 > /proc/sys/net/bridge/bridge-nf-call-iptables'
is "namespace setting" "$($fabric cat /proc/sys/net/bridge/bridge-nf-call-iptables)" 1
case "$(uname -r)" in
    *epitaph*) modprobe br_netfilter ;;
esac

# The physical ports distinguish two members of the same logical link.
$fabric iptables -F FORWARD
$fabric iptables -A FORWARD -m physdev --physdev-in port-w+ --physdev-out port-east --physdev-is-bridged -j ACCEPT
$fabric iptables -A FORWARD -m physdev --physdev-is-in --physdev-is-out ! --physdev-in port-west -j ACCEPT
$fabric iptables -A FORWARD -j DROP
crosses || fail "physdev missed a direction"
is "physdev counters" "$($fabric iptables -nvxL FORWARD | awk '/physdev/ {print $1}')" "1
1"
$fabric iptables -F FORWARD
$fabric ipset create ports hash:net,iface
$fabric ipset add ports 10.84.0.0/24,physdev:port-west
$fabric ipset test ports 10.84.0.2,physdev:port-west
! $fabric ipset test ports 10.84.0.2,port-west 2>/dev/null || fail "physical and logical keys collided"
$fabric ipset save ports | grep -q 'physdev:port-west' || fail "missing physical key"
