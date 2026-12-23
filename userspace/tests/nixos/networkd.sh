# systemd-networkd configures the network card by DHCP, and makes a veth
# pair, a bridge on it and a VLAN on the bridge, with static addresses, a
# route and a rule. The other end of the pair answers from a namespace.
# networkctl tells of all of it, and a restart takes no address away.
set -eu
PATH=$PATH:/run/current-system/sw/bin
fail() {
    echo "$*"
    networkctl status --all --no-pager --lines=0 || true
    ip address || true
    journalctl -u systemd-networkd --no-pager -o cat -n 60 || true
    exit 1
}
lib=$(dirname "$(readlink -f "$(command -v networkctl)")")/../lib/systemd
card=$(basename "$(dirname "$(ls -d /sys/class/net/*/device | head -n 1)")")
files=/run/systemd/network

ip netns add nd-peer
over="ip netns exec nd-peer"
cleanup() {
    systemctl stop systemd-networkd.service systemd-networkd.socket \
        systemd-networkd-varlink.socket systemd-networkd-varlink-metrics.socket \
        systemd-networkd-resolve-hook.socket 2>/dev/null || true
    ip netns delete nd-peer 2>/dev/null || true
    for link in ndvlan ndbr nd0; do ip link delete $link 2>/dev/null || true; done
    ip rule delete priority 4242 2>/dev/null || true
    ip address flush dev "$card" || true
    rm -f $files/*-nd-*
}
trap cleanup EXIT

mkdir -p $files
write() { cat > "$files/$1"; }
write 10-nd-card.network <<UNIT
[Match]
Name=$card
[Network]
DHCP=ipv4
IPv6AcceptRA=no
UNIT
write 20-nd-wire.netdev <<'UNIT'
[NetDev]
Name=nd0
Kind=veth
[Peer]
Name=nd1
UNIT
write 20-nd-bridge.netdev <<'UNIT'
[NetDev]
Name=ndbr
Kind=bridge
UNIT
write 20-nd-vlan.netdev <<'UNIT'
[NetDev]
Name=ndvlan
Kind=vlan
[VLAN]
Id=37
UNIT
write 30-nd-wire.network <<'UNIT'
[Match]
Name=nd0
[Network]
Bridge=ndbr
UNIT
write 30-nd-bridge.network <<'UNIT'
[Match]
Name=ndbr
[Network]
VLAN=ndvlan
Address=10.94.0.1/24
Address=fd94::1/64
IPv6AcceptRA=no
[Route]
Destination=10.95.0.0/16
Gateway=10.94.0.2
[RoutingPolicyRule]
From=10.94.0.1
Table=main
Priority=4242
UNIT
write 30-nd-vlan.network <<'UNIT'
[Match]
Name=ndvlan
[Network]
Address=10.94.37.1/24
IPv6AcceptRA=no
UNIT

systemctl start systemd-networkd || fail "systemd-networkd does not start"
# The bridge has a carrier once the other end of the pair is up.
for i in $(seq 100); do
    ip link set nd1 netns nd-peer 2>/dev/null && break
    sleep 0.1
done
$over ip link set lo up
$over ip link set nd1 up || fail "no pair"
$over ip address add 10.94.0.2/24 dev nd1
$over ip address add fd94::2/64 dev nd1 nodad
$over ip link add link nd1 name ndvlan type vlan id 37
$over ip link set ndvlan up
$over ip address add 10.94.37.2/24 dev ndvlan

ready() {
    "$lib/systemd-networkd-wait-online" --timeout=30 \
        -i "$card:routable" -i ndbr:routable -i ndvlan:routable || fail "not online $1"
}
# What the kernel has of the links, without how long it is still valid.
state() {
    for link in "$card" ndbr ndvlan; do
        ip -o address show dev "$link" scope global | sed 's/valid_lft.*//'
        ip route show dev "$link"
        ip -6 route show dev "$link"
    done
    ip rule show priority 4242
}
has() { echo "$1" | grep -qE -- "$2" || fail "no '$2' in: $1"; }
answers() {
    for to in 10.94.0.2 fd94::2 10.94.37.2; do
        said=$(ping -c 1 -W 5 $to 2>&1) || fail "$to does not answer $1: $said"
    done
}

ready "at first"
before=$(state)
echo "$before"
has "$before" "$card +inet 10\.0\.2\.15/24 .*dynamic"
has "$before" 'ndbr +inet 10\.94\.0\.1/24'
has "$before" 'ndbr +inet6 fd94::1/64'
has "$before" 'ndvlan +inet 10\.94\.37\.1/24'
has "$before" '^10\.95\.0\.0/16 via 10\.94\.0\.2 proto static'
has "$before" '^4242:.*from 10\.94\.0\.1 lookup main'
answers "at first"

said=$(networkctl status --no-pager "$card" 2>&1) || fail "networkctl status: $said"
echo "$said"
has "$said" 'State: +routable \(configured\)'
has "$said" 'Address: +10\.0\.2\.15 \(DHCPv4 via 10\.0\.2\.2\)'
said=$(networkctl list --no-pager --no-legend)
echo "$said"
has "$said" ' ndbr +bridge +routable +configured'
has "$said" ' ndvlan +vlan +routable +configured'
has "$said" ' nd0 +ether +enslaved +configured'

# A restart, and what is heard of addresses meanwhile.
heard=$(mktemp)
ip monitor address > "$heard" &
monitor=$!
process=$(systemctl show -P MainPID systemd-networkd)
systemctl restart systemd-networkd || fail "no restart"
[ "$process" != "$(systemctl show -P MainPID systemd-networkd)" ] || fail "the same process"
ready "after a restart"
kill $monitor
after=$(state)
[ "$before" = "$after" ] || fail "a restart left: $after"
! grep Deleted "$heard" || fail "a restart took an address away"
rm "$heard"
answers "after a restart"

# A change of a file, which a reload applies.
sed -i 's/^Address=10.94.37.1/Address=10.94.37.3/' $files/30-nd-vlan.network
networkctl reload || fail "no reload"
for i in $(seq 100); do
    case $(ip -o address show dev ndvlan) in
    *10.94.37.1/*) ;;
    *10.94.37.3/*) exit 0 ;;
    esac
    sleep 0.1
done
fail "a reload changed no address"
