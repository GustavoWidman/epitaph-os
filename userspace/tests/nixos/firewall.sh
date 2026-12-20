# The firewalls of iptables and nftables let
# another machine in at the open ports only. The other machine is a network
# namespace at the end of a wire.
exec 2>&1
set -eu
PATH=$PATH:/run/current-system/sw/bin
fail() { echo "$*"; exit 1; }
unshare --net sleep 1000 &
other=$!
trap 'kill $other; ip link delete wire 2> /dev/null || true' EXIT
until [ "$(readlink /proc/$other/ns/net)" != "$(readlink /proc/self/ns/net)" ]; do
    sleep 0.05
done
over="nsenter --net --target $other"
ip link add wire type veth peer name eth0 netns $other
# udev gives the wire another hardware address, which has to come before
# anyone learns the first.
udevadm settle
ip address add 10.91.0.1/24 dev wire
ip link set wire up
$over ip address add 10.91.0.2/24 dev eth0
$over ip link set eth0 up

# connects <port> <prefix>: whether a connection to a port of this machine
# comes up from where the prefix runs programs.
connects() { timeout ${limit:-10} ${2:-} bash -c "exec 3<>/dev/tcp/10.91.0.1/$1" 2> /dev/null; }
# guards <name>: the firewall, whichever it is, does its work.
guards() {
    connects 22 "$over" || fail "$1: no way to the open port 22"
    connects 80 "$over" || fail "$1: no way to the open port 80"
    connects 8081 || fail "$1: no way to a port from the machine itself"
    ! limit=0.5 connects 8081 "$over" || fail "$1: a way to a closed port"
    $over ping -c 1 -W 2 10.91.0.1 > /dev/null || fail "$1: no answer to a ping"
    ping -c 1 -W 2 10.91.0.2 > /dev/null || fail "$1: the answer to a ping is lost"
}

if [ "${1:-}" = fallback ]; then
    systemctl is-failed nftables
    systemctl is-active systemd-udevd
    nft list table inet epitaph-fallback
    ! nft list table inet conflict 2>/dev/null || fail "partial transaction"
    connects 80 || fail "loopback blocked"
    ping -c 1 -W 2 10.91.0.2 > /dev/null || fail "fallback blocked a reply"
    ! limit=0.5 connects 80 "$over" || fail "fallback exposed port 80"
    ! systemctl start nftables || fail "conflicting rules accepted on retry"
    nft list table inet epitaph-fallback
    # A repaired start should remove the fallback in the same batch.
    rm /etc/test-firewall-conflict.nft
    systemctl start nftables
    ! nft list table inet epitaph-fallback 2>/dev/null || fail "fallback survived repair"
    guards "repaired firewall"
    exit 0
fi

compiled() { [ "$(cat /etc/test-suite)" = nixos ]; }
if compiled; then
    grep -q 'hook input .*policy drop' /run/activation-firewall
    systemctl is-active nftables
    guards "nftables at boot"
    # The first live reload must replace the boot rules and preserve
    # tables owned by other programs.
    nft add table inet unrelated
    nft delete table inet nixos-fw
    systemctl reload nftables
    nft list table inet unrelated
    nft delete table inet unrelated
    guards "nftables after reload"
    systemctl stop nftables
    connects 8081 "$over" || fail "the firewall outlived nftables.service"
    systemctl start firewall
fi
systemctl is-active firewall || { journalctl -u firewall --no-pager; exit 1; }
guards iptables
systemctl stop firewall
connects 8081 "$over" || fail "the firewall outlived its service"

mkdir -p /run/nftables
while read -r program; do
    $program || fail "$program"
done < /etc/firewall-nftables
guards nftables
nft delete table inet nixos-fw
systemctl start firewall
guards "iptables, started again"
if compiled; then
    systemctl stop firewall
    systemctl start nftables
    guards "nftables, started again"
fi
