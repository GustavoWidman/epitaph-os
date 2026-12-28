# Which rules iptables, ebtables and arptables take: what each match and target
# asks of the table, the hooks and the protocol of its rule.
. /libexec/store/setup.sh

mkdir -p /var/run
ip netns add rules
trap 'ip netns delete rules' EXIT
in="ip netns exec rules"
$in ipset create marks hash:ip skbinfo
wrong=0
# expect <status> <error> <command...>
expect() {
    local want=$1 error=$2 status=0 said
    shift 2
    said=$($in "$@" 2>&1) || status=$?
    case "$status $said" in
        "$want "*"$error"*) ;;
        *) echo "$*: status $status, not $want $error: $said"; wrong=1 ;;
    esac
}
takes() { expect 0 "" "$@"; }
# Linux answers EINVAL to what an extension refuses.
refuses() { expect 4 "Invalid argument" "$@"; }

# REJECT: tables called filter, three hooks, and resets of TCP only.
takes iptables -A INPUT -j REJECT
takes iptables -A OUTPUT -p tcp -j REJECT --reject-with tcp-reset
refuses iptables -A OUTPUT -j REJECT --reject-with tcp-reset
refuses iptables -A OUTPUT -p udp -j REJECT --reject-with tcp-reset
takes ip6tables -A INPUT -p tcp -j REJECT --reject-with tcp-reset
refuses ip6tables -A INPUT -j REJECT --reject-with tcp-reset
refuses ip6tables -t mangle -A INPUT -p udp -j REJECT
refuses iptables -t nat -A PREROUTING -j REJECT

# TCPMSS: TCP, and the path MTU once the route is known.
refuses iptables -t mangle -A FORWARD -j TCPMSS --clamp-mss-to-pmtu
refuses iptables -t mangle -A FORWARD -p udp -j TCPMSS --set-mss 1000
takes iptables -t mangle -A FORWARD -p tcp -j TCPMSS --clamp-mss-to-pmtu
takes iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
refuses iptables -t mangle -A INPUT -p tcp -j TCPMSS --clamp-mss-to-pmtu
takes iptables -t mangle -A INPUT -p tcp -j TCPMSS --set-mss 1000

# addrtype: limits to an interface that there is.
refuses iptables -A OUTPUT -m addrtype --limit-iface-in --dst-type LOCAL -j ACCEPT
takes iptables -A INPUT -m addrtype --limit-iface-in --dst-type LOCAL -j ACCEPT
refuses iptables -A INPUT -m addrtype --limit-iface-out --dst-type LOCAL
takes iptables -A OUTPUT -m addrtype --limit-iface-out --dst-type LOCAL
refuses ip6tables -A INPUT -m addrtype --dst-type MULTICAST --limit-iface-out

# Matches of some hooks.
takes iptables -A INPUT -m mac --mac-source 02:00:00:00:00:01
refuses iptables -A OUTPUT -m mac --mac-source 02:00:00:00:00:01
takes iptables -A OUTPUT -m owner --uid-owner 0
takes iptables -t mangle -A POSTROUTING -m owner --gid-owner 0
refuses iptables -A INPUT -m owner --uid-owner 0
takes iptables -t mangle -A PREROUTING -m rpfilter
takes iptables -t raw -A PREROUTING -m rpfilter
refuses iptables -A INPUT -m rpfilter
refuses iptables -t mangle -A INPUT -m rpfilter
refuses iptables -A OUTPUT -m physdev --physdev-out port
takes iptables -A FORWARD -m physdev --physdev-out port

# Targets of one table.
takes iptables -t mangle -A POSTROUTING -p udp -j CHECKSUM --checksum-fill
refuses iptables -A INPUT -p udp -j CHECKSUM --checksum-fill
takes iptables -t mangle -A INPUT -j DSCP --set-dscp 63
refuses iptables -A INPUT -j DSCP --set-dscp 1
refuses ip6tables -A INPUT -j TOS --set-tos 1
takes iptables -t raw -A PREROUTING -j CT --notrack
takes iptables -t raw -A OUTPUT -j NOTRACK
refuses iptables -A INPUT -j CT --notrack
takes iptables -t raw -A PREROUTING -j CT --zone 7
takes iptables -t raw -A OUTPUT -j CT --zone-orig mark --ctevents new,destroy
takes ip6tables -t raw -A PREROUTING -j CT --zone-reply 7
expect 4 "No such file or directory" iptables -t raw -A OUTPUT -p tcp -j CT --helper nothing
expect 4 "No such file or directory" iptables -t raw -A OUTPUT -p tcp -j CT --timeout nothing
refuses iptables -t mangle -A PREROUTING -j NOTRACK
takes iptables -t nat -A PREROUTING -p tcp -j DNAT --to-destination 192.0.2.1
takes iptables -t nat -A POSTROUTING -j MASQUERADE
takes iptables -t nat -A INPUT -j SNAT --to-source 192.0.2.1
takes iptables -t nat -A OUTPUT -p tcp -j REDIRECT --to-ports 80
takes ip6tables -t nat -A POSTROUTING -j MASQUERADE
takes iptables -t nat -A PREROUTING -j NETMAP --to 192.0.2.0/24
refuses iptables -t nat -A PREROUTING -j MASQUERADE
refuses iptables -t nat -A POSTROUTING -p tcp -j DNAT --to-destination 192.0.2.1
refuses iptables -t nat -A PREROUTING -j SNAT --to-source 192.0.2.1
refuses iptables -t nat -A INPUT -p tcp -j REDIRECT --to-ports 80
refuses iptables -A INPUT -p tcp -j DNAT --to-destination 192.0.2.1
refuses iptables -t mangle -A POSTROUTING -j MASQUERADE

# NFQUEUE in any table, for packets that a program decides about.
takes iptables -A FORWARD -j NFQUEUE
takes iptables -t mangle -A POSTROUTING -j NFQUEUE --queue-num 5 --queue-bypass
takes ip6tables -t raw -A PREROUTING -j NFQUEUE --queue-balance 0:3 --queue-cpu-fanout --queue-bypass
takes iptables -t nat -A OUTPUT -j NFQUEUE --queue-balance 65533:65534
queued=$($in iptables -S FORWARD; $in iptables -t mangle -S POSTROUTING; $in ip6tables -t raw -S PREROUTING)
is "the rules with NFQUEUE" "$(echo "$queued" | grep NFQUEUE)" \
    "-A FORWARD -j NFQUEUE --queue-num 0
-A POSTROUTING -j NFQUEUE --queue-num 5 --queue-bypass
-A PREROUTING -j NFQUEUE --queue-balance 0:3 --queue-bypass --queue-cpu-fanout"

# Maps of a set, in mangle, and priorities only on the way out.
refuses iptables -A FORWARD -j SET --map-set marks src --map-mark
takes iptables -t mangle -A INPUT -j SET --map-set marks src --map-mark
takes iptables -t mangle -A OUTPUT -j SET --map-set marks src --map-prio
refuses iptables -t mangle -A INPUT -j SET --map-set marks src --map-prio

# A chain has the hooks of every chain that jumps to it.
for table in filter mangle nat; do
    $in iptables -t $table -F
    $in iptables -t $table -N other
done
takes iptables -t mangle -A other -p tcp -j TCPMSS --clamp-mss-to-pmtu
takes iptables -t mangle -A FORWARD -j other
refuses iptables -t mangle -A INPUT -j other
takes iptables -t nat -A other -j MASQUERADE
takes iptables -t nat -A POSTROUTING -j other
refuses iptables -t nat -A PREROUTING -j other
takes iptables -A other -m addrtype --limit-iface-in --dst-type LOCAL
takes iptables -A INPUT -j other
refuses iptables -A OUTPUT -j other

# ebtables: a test of a protocol's header asks for that protocol.
takes ebtables-nft -A FORWARD -p IPv4 --ip-source 192.0.2.1 -j ACCEPT
takes ebtables-nft -A FORWARD -p ARP --arp-op Request -j ACCEPT
takes ebtables-nft -A FORWARD -p 802_1Q --vlan-id 4 --vlan-prio 7 -j ACCEPT
takes ebtables-nft -t nat -A PREROUTING -j dnat --to-destination 02:00:00:00:00:01
takes ebtables-nft -t nat -A PREROUTING -j redirect
takes ebtables-nft -t nat -A POSTROUTING -j snat --to-source 02:00:00:00:00:01
takes ebtables-nft -t nat -A PREROUTING -p ARP -j arpreply --arpreply-mac 02:00:00:00:00:01
# ebtables has its own words and status for what Linux refuses.
forbids() { expect 4 "" ebtables-nft "$@"; }
forbids -t nat -A POSTROUTING -j dnat --to-destination 02:00:00:00:00:01
forbids -A FORWARD -j dnat --to-destination 02:00:00:00:00:01
forbids -t nat -A OUTPUT -j redirect
forbids -t nat -A PREROUTING -j snat --to-source 02:00:00:00:00:01
forbids -t nat -A PREROUTING -j arpreply --arpreply-mac 02:00:00:00:00:01
takes arptables-nft -A OUTPUT -j mangle --mangle-ip-s 192.0.2.1
takes arptables-nft -A OUTPUT -j MARK --set-mark 7

# A mark saved to a connection comes back from it.
ip netns add marks
trap 'ip netns delete rules; ip netns delete marks' EXIT
in="ip netns exec marks"
$in ip link set lo up
for rule in "MARK --set-mark 0x42" "CONNMARK --save-mark" "MARK --set-mark 7" "CONNMARK --restore-mark"; do
    $in iptables -t mangle -A OUTPUT -j $rule
done
$in iptables -A OUTPUT -m mark --mark 0x42
$in ping -c 1 -W 2 127.0.0.1 >/dev/null
counted=$($in iptables -vnxL OUTPUT | tail -n 1)
set -- $counted
[ "$1" -gt 0 ] || { echo "no packet has the saved mark: $counted"; wrong=1; }

# --suppl-groups counts the supplementary groups of a socket's owner as well.
ip netns add owners
trap 'ip netns delete rules; ip netns delete marks; ip netns delete owners' EXIT
in="ip netns exec owners"
$in ip link set lo up
expected=
# owner <yes|no> <rule...>: a rule of OUTPUT, and whether it is to match.
owner() {
    expected="$expected $1"
    shift
    $in iptables -A OUTPUT "$@"
}
owner no -p udp -m owner --gid-owner 2000
owner yes -p udp -m owner --gid-owner 2000 --suppl-groups
owner yes -p udp -m owner --gid-owner 1500-2500 --suppl-groups
owner yes -p udp -m owner --gid-owner 1000 --suppl-groups
owner no -p udp -m owner --gid-owner 3000 --suppl-groups
owner no -p udp -m owner ! --gid-owner 2000 --suppl-groups
owner yes -p udp -m owner ! --gid-owner 3000 --suppl-groups
owner yes -p udp -m owner --uid-owner 1000 --gid-owner 2000 --suppl-groups
owner no -p udp -m owner --uid-owner 1001 --gid-owner 2000 --suppl-groups
owner no -p tcp --dport 9 -m owner --gid-owner 2000
owner yes -p tcp --dport 9 -m owner --gid-owner 2000 --suppl-groups
# What the kernel itself answers with comes from a socket that nobody opened.
for answer in "icmp --icmp-type echo-reply" "icmp --icmp-type port-unreachable" "tcp --tcp-flags RST RST"; do
    owner yes -p $answer -m owner --socket-exists
    owner no -p $answer -m owner --uid-owner 0-4294967294
    owner yes -p $answer -m owner ! --uid-owner 0
    owner no -p $answer -m owner --gid-owner 0
done
# A user in group 1000, and in group 2000 besides, sends to a closed port.
member() { $in setpriv --reuid=1000 --regid=1000 --groups=2000 bash -c "$1"; }
member 'echo >/dev/udp/127.0.0.1/9'
member 'echo >/dev/tcp/127.0.0.1/9' 2>/dev/null || true
$in ping -c 1 -W 2 127.0.0.1 >/dev/null
matched=$($in iptables -vnxL OUTPUT | tail -n +3 | while read -r packets rest; do
    if [ "$packets" -gt 0 ]; then printf ' yes'; else printf ' no'; fi
done)
[ "$matched" = "$expected" ] || {
    echo "owner rules matched$matched, not$expected"
    $in iptables -vnxL OUTPUT
    wrong=1
}

# A network of a user has owners by the names of that user's namespace, where
# user 1000 is root and nobody else has a name.
inside=$(setpriv --reuid=1000 --regid=1000 --clear-groups unshare --user --map-root-user --net bash -c '
ip link set lo up
for owner in 0 1000; do
    iptables -A OUTPUT -p udp -m owner --uid-owner $owner
    echo "$owner: $?"
done
iptables -A OUTPUT -p udp -m owner --gid-owner 0
echo >/dev/udp/127.0.0.1/9
iptables -vnxL OUTPUT | tail -n +3 | while read -r packets rest; do echo "$packets"; done
' 2>/dev/null) || true
[ "$(echo $inside)" = "0: 0 1000: 4 1 1" ] || {
    echo "owners in a namespace of users: $inside"
    wrong=1
}

[ $wrong = 0 ] || fail "iptables did not do as on Linux"
