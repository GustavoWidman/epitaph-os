# Exercise both the default netlink client and the ioctl fallback.
set -eu
PATH=/nix/profile/bin:/bin
[ -d /sys/class/net ] || mount -t sysfs none /sys
dir=/sys/class/net/eth0
driver=$(basename "$(readlink "$dir/device/driver")")
check() {
    info=$(ethtool "$@" -i eth0)
    features=$(ethtool "$@" -k eth0)
    settings=$(ethtool "$@" eth0)
    printf '%s\n' "$info" "$features" "$settings" >/dev/console
    echo "$info" | grep -q "^driver: $driver$"
    echo "$settings" | grep -q 'Link detected: yes'
    case "$driver" in
        igb|e1000e)
            [ "$(cat "$dir/speed")" = 1000 ]
            [ "$(cat "$dir/duplex")" = full ]
            echo "$settings" | grep -q 'Speed: 1000Mb/s'
            echo "$settings" | grep -q 'Duplex: Full'
            echo "$features" | grep -q 'tx-tcp-segmentation: on'
            ;;
    esac
}
check
check --disable-netlink
ethtool -S eth0 >/dev/console
