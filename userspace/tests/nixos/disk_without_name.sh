# Udev that missed the event of a mapped disk takes its link away and calls it
# not ready when it goes through all devices. The filesystem on it is in use.
set -eu
PATH=$PATH:/run/current-system/sw/bin
volume=/dev/mapper/probe
device=dev-mapper-probe.device
check=systemd-fsck@dev-mapper-probe.service
swap='dev-mapper-dev\x2dvda2.swap'
units=/run/systemd/system
# Systemd unmounts it, as the check of the filesystem is bound to the device.
if [ "$(cat /proc/1/comm)" = systemd ]; then exit 0; fi
cryptsetup=$(systemctl cat mkswap-dev-vda2.service | sed -n 's/^ExecStop=\([^ ]*\) .*/\1/p' | head -n 1)
test -x "$cryptsetup"
restore() {
    systemctl stop with-probe.service srv-probe.mount "$check" || true
    udevadm settle
    ! [ -e /sys/block/dm-0 ] || "$cryptsetup" close probe || dmsetup remove probe
    rm -f $units/srv-probe.mount $units/with-probe.service
    systemctl daemon-reload
    udevadm settle
    # It went down with its area.
    systemctl start swap.target
}
trap restore EXIT
state() {
    got=$(systemctl show -P ActiveState "$1")
    if [ "$got" != "$2" ]; then
        echo "$1 is $got, not $2, $3"
        udevadm info /dev/dm-0 || true
        exit 1
    fi
}
stays() {
    sleep 0.5
    for unit in "$device" "$check" srv-probe.mount with-probe.service; do state "$unit" active "$1"; done
    findmnt -n /srv/probe
}

cat > $units/srv-probe.mount <<UNIT
[Unit]
Requires=$check
After=$check
[Mount]
What=$volume
Where=/srv/probe
Type=ext4
UNIT
cat > $units/with-probe.service <<'UNIT'
[Unit]
RequiresMountsFor=/srv/probe
[Service]
ExecStart=/run/current-system/sw/bin/sleep 600
UNIT
systemctl daemon-reload
systemctl stop "$swap" mkswap-dev-vda2.service
udevadm settle
sockets='systemd-udevd-kernel.socket systemd-udevd-control.socket systemd-udevd-varlink.socket'
systemctl stop systemd-udevd.service $sockets
rm -f /run/udev/control
DM_DISABLE_UDEV=1 "$cryptsetup" plainOpen -c aes-xts-plain64 -d /dev/urandom /dev/vda2 probe
mkfs.ext4 -q "$volume"
systemctl start $sockets systemd-udevd.service
udevadm trigger --settle /dev/dm-0
systemctl start with-probe.service
stays "after its start"

udevadm trigger --settle --action=add /dev/dm-0
if [ -e "$volume" ]; then echo "udev kept the link"; exit 1; fi
stays "without its link"
# Udev finds the name again.
udevadm trigger --settle /dev/dm-0
test -e "$volume"
stays "with its link again"

# With nothing on it, it is what udev says.
udevadm trigger --settle --action=add /dev/dm-0
stays "without its link again"
systemctl stop with-probe.service
umount /srv/probe
for _ in $(seq 50); do
    [ "$(systemctl show -P ActiveState "$device")" != inactive ] || break
    sleep 0.1
done
state "$device" inactive "with nothing mounted"
state srv-probe.mount inactive "after umount"
state "$check" inactive "without its device"
