# The card gets another MAC address while it is up, while it is down, and its
# own again. After each change QEMU's user network answers a ping, which it
# does to the address the last ARP came from, so the card has to receive
# frames to the new one and the neighbors have to be asked for again. A USB
# card of a standard class cannot change while it is up, on Linux either.
set -eu
. /etc/test-net
PATH=/nix/profile/bin:$PATH
[ -d /sys/class/net ] || mount -t sysfs none /sys
dir=/sys/class/net/eth0
fail() { echo "$*" >&2; exit 1; }
has() { [ "$(cat "$dir/address")" = "$1" ] || fail "$2: the address is $(cat "$dir/address"), not $1"; }
answers() { ping -c 3 -W 2 "$host" >/dev/null || fail "$1: no answer from $host"; }
up() {
    ip link set eth0 up
    ip route add default via "$host"
    left=100
    until [ "$(cat "$dir/carrier")" = 1 ]; do
        left=$((left-1))
        [ "$left" -gt 0 ] || fail "no carrier after the card came up"
        sleep 0.05
    done
}

has "$mac" "at first"
[ "$(cat "$dir/addr_assign_type")" = 0 ] || fail "the first address is not the card's own"
answers "at first"
for bad in 01:00:5e:00:00:01 00:00:00:00:00:00; do
    ! ip link set eth0 address "$bad" 2>/dev/null || fail "it took $bad"
done
has "$mac" "after two addresses no card has"

one=02:de:ad:be:ef:01 two=02:de:ad:be:ef:02
case "$(basename "$(readlink "$dir/device/driver")")" in
cdc_ether|rndis_host|cdc_ncm)
    ! ip link set eth0 address "$one" 2>/dev/null || fail "a USB card changed while up"
    has "$mac" "after a refusal"
    answers "after a refusal"
    ;;
*)
    ip link set eth0 address "$one"
    has "$one" "while up"
    answers "while up"
    ;;
esac
ip link set eth0 down
ip link set eth0 address "$two"
up
has "$two" "while down"
answers "while down"
[ "$(cat "$dir/addr_assign_type")" = 3 ] || fail "the address does not count as chosen"
ethtool -P eth0 | grep -qi "$mac" || fail "$(ethtool -P eth0), not $mac"
ip link set eth0 down
ip link set eth0 address "$mac"
up
has "$mac" "at last"
answers "at last"
