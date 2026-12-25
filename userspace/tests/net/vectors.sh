# Four more cards that have fewer interrupt vectors than a driver would like:
# two none, which share an interrupt pin, one a single vector and one two.
# Each has a network of its own, whose gateway answers a ping. The pings of
# all cards at once bring interrupts of one card while others are served, and
# large ones fill several buffers. Each card hears of its cable too, which is
# an interrupt of another kind.
set -eu
. /etc/test-net
[ -d /sys/class/net ] || mount -t sysfs none /sys
fail() { echo "$*" >&2; exit 1; }

# Card $1 has the address after that of the card before it.
name_of() {
    last=$(printf '%02x' $((0x${mac##*:} + $1)))
    for dir in /sys/class/net/*; do
        [ "$(cat "$dir/address")" = "${mac%:*}:$last" ] && basename "$dir" && return
    done
    fail "no card $1"
}
answers() {
    ping -A -c "$2" -s "$3" -W 2 "10.0.$((10 + $1)).2" >"/tmp/ping$1" ||
        fail "card $1: $(tail -n 2 "/tmp/ping$1" | tr '\n' ' ')"
    grep -q " $2 packets received" "/tmp/ping$1" ||
        fail "card $1 lost answers: $(tail -n 2 "/tmp/ping$1" | tr '\n' ' ')"
}
change() {
    echo "net: set_link $2 $1" >/dev/console
    left=80
    while [ "$(cat "/sys/class/net/$4/carrier")" != "$3" ]; do
        left=$((left - 1))
        [ "$left" -gt 0 ] || fail "card $1: no carrier change to $2"
        sleep 0.05
    done
}

for card in 1 2 3 4; do
    name=$(name_of $card)
    ip addr add "10.0.$((10 + card)).15/24" dev "$name"
    ip link set "$name" up
done
for card in 1 2 3 4; do
    answers $card 3 56
done
pids=
for card in 1 2 3 4; do
    answers $card 100 1400 &
    pids="$pids $!"
done
for pid in $pids; do
    wait "$pid"
done
for card in 1 2 3 4; do
    name=$(name_of $card)
    change $card down 0 "$name"
    change $card up 1 "$name"
    answers $card 3 56
    ip link set "$name" down
    ip addr flush dev "$name"
done
