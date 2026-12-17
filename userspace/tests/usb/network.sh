# Wait for asynchronous enumeration before starting the shared DHCP test.
set -eu
[ -d /sys/class/net ] || mount -t sysfs none /sys
dir=/sys/class/net/eth0
tries=100
until [ -L "$dir/device/driver" ]; do
    # Linux names a locally administered CDC address usb0.
    if [ -e /proc/modules ] && [ -L /sys/class/net/usb0/device/driver ]; then
        ip link set dev usb0 name eth0
        continue
    fi
    tries=$((tries-1))
    [ "$tries" -gt 0 ] || { ip link >&2; dmesg | tail -25 >&2; echo "USB Ethernet did not bind" >&2; exit 1; }
    sleep 0.02
done
case "$(basename "$(readlink "$dir/device/driver")")" in
    cdc_ether) value=1 ;;
    rndis_host) value=2 ;;
    *) exit 1 ;;
esac
[ "$(cat "$dir/device/../bConfigurationValue")" = "$value" ]
grep -q '^INTERFACE=eth0$' "$dir/uevent"
exec /bin/sh /libexec/net/dhcp.sh
