# Keep the sender active while QEMU disconnects and reconnects the cable.
set -eu
. /etc/test-net
[ -d /sys/class/net ] || mount -t sysfs none /sys
busybox ping -i 0.05 "$host" >/dev/null 2>&1 &
sender=$!
trap 'kill "$sender" 2>/dev/null || true' EXIT
change() {
    echo "net: set_link $1" >/dev/console
    left=80
    while [ "$(cat /sys/class/net/eth0/carrier)" != "$2" ]; do
        left=$((left-1))
        [ "$left" -gt 0 ] || { echo "no carrier change to $1" >&2; exit 1; }
        sleep 0.05
    done
}
change down 0
sleep 0.1
change up 1
busybox ping -i 0.2 -c 5 -W 2 "$host"
