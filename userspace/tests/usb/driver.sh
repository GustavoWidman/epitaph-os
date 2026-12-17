# The Linux CDC driver advertises no private statistics. Check both
# ethtool transports and the standard counters on that driver.
set -eu
PATH=/nix/profile/bin:/bin
dir=/sys/class/net/eth0
driver=$(basename "$(readlink "$dir/device/driver")")
if [ ! -e /proc/modules ] || ethtool -i eth0 | grep -q '^supports-statistics: yes$'; then
    exec /bin/sh /libexec/net/ethtool.sh
fi
check() {
    info=$(ethtool "$@" -i eth0)
    echo "$info" >/dev/console
    echo "$info" | grep -q "^driver: $driver$"
    echo "$info" | grep -q '^supports-statistics: no$'
    ethtool "$@" -k eth0 >/dev/console
    ethtool "$@" eth0 | grep -q 'Link detected: yes'
}
check
check --disable-netlink
[ "$(cat "$dir/statistics/rx_packets")" -gt 0 ]
[ "$(cat "$dir/statistics/tx_packets")" -gt 0 ]
