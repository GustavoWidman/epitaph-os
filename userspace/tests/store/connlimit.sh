# iptables -m connlimit, and the type of service: -j DSCP and TOS, -m dscp and
# tos.
. /libexec/store/setup.sh
mkdir -p /var/run
ip netns add limits
trap 'ip netns delete limits' EXIT
in="ip netns exec limits"
$in ip link set lo up
# Every packet that is sent begins a connection, which ends in a second.
$in bash -c 'echo 1 > /proc/sys/net/netfilter/nf_conntrack_udp_timeout'
send() { $in bash -c "echo >/dev/udp/$1/$2"; }
# count <tool> <rule> <packets>: how many packets a rule of INPUT has matched.
count() {
    set -- "$1" "$2" "$3" $($in $1 -vnxL INPUT $2)
    is "$1 rule $2" "$4" "$3"
}
rule() { $in iptables -A INPUT -p udp --dport "$@" || fail "no rule for $*"; }

rule 9 -m connlimit --connlimit-above 2 -j DROP
rule 10 -m connlimit --connlimit-upto 1 --connlimit-daddr --connlimit-mask 24
is "a rule" "$($in iptables -S INPUT 1)" "-A INPUT -p udp -m udp --dport 9 -m connlimit --connlimit-above 2 --connlimit-mask 32 --connlimit-saddr -j DROP"
for i in 1 2 3; do send 127.0.0.1 9; done
count iptables 1 1
sleep 3
send 127.0.0.1 9
count iptables 1 1
for to in 127.0.0.1 127.0.0.2 127.0.1.1; do send $to 10; done
count iptables 2 2

$in ip6tables -A INPUT -p udp --dport 9 -m connlimit --connlimit-above 1
for i in 1 2; do send ::1 9; done
count ip6tables 1 1

for tool in iptables ip6tables; do
    $in $tool -F INPUT
    set_() { $in $tool -t mangle -A OUTPUT -p udp --dport "$@" || fail "$tool cannot set $*"; }
    set_ 20 -j DSCP --set-dscp 10
    set_ 21 -j DSCP --set-dscp-class EF
    set_ 22 -j TOS --set-tos 0x5a/0xff
    set_ 22 -j TOS --set-tos 0x0f/0x0c
    for match in "20 -m dscp --dscp 10" "21 -m dscp --dscp-class EF" \
        "22 -m tos --tos 0x5d" "22 -m tos --tos 0x50/0xf0" \
        "20 -m dscp ! --dscp 10" "22 -m tos ! --tos 0x5d"; do
        $in $tool -A INPUT -p udp --dport $match || fail "$tool cannot match $match"
    done
    case $tool in iptables) to=127.0.0.1 ;; *) to=::1 ;; esac
    for port in 20 21 22; do send $to $port; done
    for rule in 1 2 3 4; do count $tool $rule 1; done
    for rule in 5 6; do count $tool $rule 0; done
done
