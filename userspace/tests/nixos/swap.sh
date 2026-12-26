# swapDevices supplies both an fstab entry and the service that makes the area.
set -eu
PATH=$PATH:/run/current-system/sw/bin
unit=var-lib-swapfile.swap
area() {
    awk '$1 == "/var/lib/swapfile" && $2 == "file" && $5 == 17 { found=1 } END { exit !found }' /proc/swaps
}
systemctl is-active swap.target
area
test "$(systemctl show -P ActiveState "$unit")" = active
test "$(systemctl show -P What "$unit")" = /var/lib/swapfile
test "$(systemctl show -P Result "$unit")" = success
systemctl stop "$unit"
test "$(systemctl show -P ActiveState "$unit")" = inactive
if grep -q '^/var/lib/swapfile[[:space:]]' /proc/swaps; then exit 1; fi
# Leave the boot state intact for the switch and shutdown tests.
systemctl start "$unit"
area

# With randomEncryption the service puts it on a volume with a key of its own.
volume=/dev/mapper/dev-vda2
unit='dev-mapper-dev\x2dvda2.swap'
used() { grep -q "^$(readlink -f "$volume")[[:space:]]" /proc/swaps; }
told() {
    systemctl status --no-pager mkswap-dev-vda2.service "$unit" || true
    journalctl -b --no-pager -u mkswap-dev-vda2.service -u "$unit" \
        -u 'dev-mapper-dev\x2dvda2.device'
    exit 1
}
test "$(systemctl show -P ActiveState mkswap-dev-vda2.service)" = active || told
test "$(systemctl show -P ActiveState "$unit")" = active || told
used || told
systemctl stop "$unit"
if used; then exit 1; fi
systemctl start "$unit"
used

# A service that makes a device needs udev to listen already, as the kernel
# sends the event once.
if [ "$(cat /proc/1/comm)" != systemd ]; then
    socket=$(systemctl show -P ActiveEnterTimestampMonotonic systemd-udevd-kernel.socket)
    service=$(systemctl show -P InactiveExitTimestampMonotonic mkswap-dev-vda2.service)
    if [ "$socket" -gt "$service" ]; then
        echo "udev's socket opened at $socket, after the start of the service at $service"
        exit 1
    fi
fi
