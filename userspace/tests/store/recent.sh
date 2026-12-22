# iptables -m recent: addresses that rules remember, and the files that show
# and change them.
. /libexec/store/setup.sh
mkdir -p /var/run
cd $(mktemp -d)
ip netns add seen
trap 'ip netns delete seen' EXIT
in="ip netns exec seen"
lists=/proc/net/xt_recent
$in ip link set lo up
rule() { $in iptables -A INPUT -p udp --dport "$@" || fail "no rule for $*"; }
send() { $in bash -c "echo >/dev/udp/127.0.0.1/$1"; }
# count <rule> <packets>: how many packets a rule of INPUT has matched.
count() {
    set -- "$1" "$2" $($in iptables -vnxL INPUT $1)
    is "rule $1" "$3" "$2"
}
is "lists without rules" "$($in ls $lists)" ""

# A client stays with a server for ten seconds, as kube-proxy has it.
rule 9 -m recent --name client --set
rule 10 -m recent --name client --rcheck --seconds 10 --reap -j ACCEPT
rule 11 -m recent --name rate --set
rule 12 -m recent --name rate --update --seconds 60 --hitcount 3 --rttl -j DROP
is "a rule" "$($in iptables -S INPUT 2)" "-A INPUT -p udp -m udp --dport 10 -m recent --rcheck --seconds 10 --reap --name client --mask 255.255.255.255 --rsource -j ACCEPT"
is "the lists" "$(echo $($in ls $lists))" "client rate"
is "the owner of a list" "$($in stat -c '%a %u %g' $lists/client)" "644 0 0"
send 10
count 2 0
send 9
send 10
count 2 1
$in grep -qx 'src=127.0.0.1 ttl: 64 last_seen: \([0-9]*\) oldest_pkt: 1 \1' $lists/client \
    || fail "the list has: $($in cat $lists/client)"
for i in 1 2 3; do
    send 11
    [ $i = 3 ] || send 12
done
count 4 0
send 12
count 4 1
is "packets of a sender" "$($in grep -c ' oldest_pkt: 4 ' $lists/rate)" 1

# What is written to a list.
write() { $in bash -c "echo '$1' > $lists/client" 2> /dev/null; }
write / || fail "no write empties a list"
is "an empty list" "$($in cat $lists/client)" ""
send 10
count 2 1
write +127.0.0.1 || fail "no write adds an address"
send 10
count 2 2
write -127.0.0.1 || fail "no write removes an address"
send 10
count 2 2
for bad in 127.0.0.1 +127.0.0 "+127.0.0.1 "; do
    ! write "$bad" || fail "a list takes '$bad'"
done
$in bash -c "for i in {1..120}; do echo +192.0.2.\$i > $lists/client; done"
is "a full list" "$($in sort -V $lists/client | sed -n 's/ .*//; 1p; $p; $=')" "src=192.0.2.21
src=192.0.2.120
100"

# IPv6, the destination and a network.
$in ip6tables -A INPUT -p udp --dport 9 -m recent --name six --rdest --mask ffff:: --set
$in ip address add 2001:db8::1/128 dev lo nodad
$in bash -c "echo >/dev/udp/2001:db8::1/9"
$in grep -q '^src=2001:0000:0000:0000:0000:0000:0000:0000 ttl: 64 ' $lists/six \
    || fail "the list of IPv6 has: $($in cat $lists/six)"

# A list goes with the last rule that names it.
rule 13 -m recent --name client --remove
$in iptables -D INPUT 1
$in iptables -D INPUT 1
$in ls $lists/client > /dev/null || fail "the list went before its last rule"
$in iptables -F
is "lists of IPv6 only" "$($in ls $lists)" six

# In the namespace of a user the files still belong to the host's root.
inside=$(setpriv --reuid=1000 --regid=1000 --clear-groups unshare --user --map-root-user --net bash -c '
ip link set lo up
iptables -A INPUT -m recent --name mine --set
echo >/dev/udp/127.0.0.1/9
ls /proc/net/xt_recent
sed "s/ .*//" /proc/net/xt_recent/mine
echo / > /proc/net/xt_recent/mine || echo refused
' 2>/dev/null) || true
is "a user's own list" "$(echo $inside)" "mine src=127.0.0.1 refused"
