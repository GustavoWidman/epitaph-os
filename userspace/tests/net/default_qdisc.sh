# net.core.default_qdisc says what the queue of a card is as the card first
# comes up. Until then it has none, and a card that comes up again keeps the
# one it has. Two of the cards of the vectors test, which runs later, are
# still down.
set -eu
. /etc/test-net
[ -d /sys/class/net ] || mount -t sysfs none /sys
setting=/proc/sys/net/core/default_qdisc
before=$(cat "$setting")
trap 'echo "$before" >"$setting"' EXIT

# Card $1 has the address after that of the card before it.
name_of() {
    last=$(printf '%02x' $((0x${mac##*:} + $1)))
    for dir in /sys/class/net/*; do
        [ "$(cat "$dir/address")" = "${mac%:*}:$last" ] && basename "$dir" && return
    done
    echo "no card $1" >&2
    exit 1
}
has() {
    link=$(ip link show dev "$1")
    case "$link" in
    *" qdisc $2 "*) ;;
    *) echo "$3: $link" | tr '\n' ' ' >&2; exit 1 ;;
    esac
}

first=$(name_of 1)
second=$(name_of 2)
has "$first" noop "a queue before the card comes up"
echo pfifo >"$setting"
ip link set "$first" up
has "$first" pfifo "not the default queue"
echo bfifo >"$setting"
has "$first" pfifo "another queue as the default changes"
ip link set "$first" down
has "$first" pfifo "another queue as the card goes down"
ip link set "$first" up
has "$first" pfifo "another queue as the card comes up again"
ip link set "$second" up
has "$second" bfifo "not the new default queue"
ip link set "$first" down
ip link set "$second" down
