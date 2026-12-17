# udev has gone through every device the kernel told it of, missed and failed
# at none, and has named the disk of the root and the network card.
read -r deadline_ms < /etc/test-deadline-ms
# The initramfs told udev of the disk already. The other devices it hears of
# from this unit.
systemctl start systemd-udev-trigger.service
udevadm wait --settle --timeout=$((deadline_ms / 1250)) /dev/disk/by-label/epitaph-root || {
    udevadm settle --timeout=0 || echo "udev has events to go through"
    udevadm info --query=all --name="$(findmnt -no SOURCE / || echo /dev/vda1)"
    journalctl -u systemd-udevd -u systemd-udev-trigger --no-pager | tail -n 20
    echo "udev has not named the disk of the root"
    exit 1
}
journalctl -u systemd-udevd --no-pager | grep 'Failed to' && exit 1
# The kernel drops events that the socket of udevd has no room for.
while read -r _ family _ groups _ _ _ _ dropped _; do
    [ "$family $groups" = "15 00000001" ] && [ "$dropped" != 0 ] || continue
    echo "udevd missed $dropped events"
    exit 1
done < /proc/net/netlink

root=$(stat -c '%Hd:%Ld' /)
for by in label/epitaph-root uuid partuuid path diskseq; do
    for link in /dev/disk/by-$by /dev/disk/by-$by/*; do
        [ -b "$link" ] && [ "$(stat -Lc '%Hr:%Lr' "$link")" = "$root" ] && continue 2
    done
    echo "nothing in /dev/disk/by-$by is the device $root"
    ls -lR /dev/disk
    exit 1
done

for card in /sys/class/net/*/device; do
    name=$(basename "$(dirname "$card")")
    udevadm info --query=property --path="/sys/class/net/$name" > /tmp/said
    for line in "ID_NET_NAME_PATH=$name" ID_NET_DRIVER=virtio_net ID_BUS=pci; do
        grep -qx "$line" /tmp/said || { cat /tmp/said; echo "no line $line"; exit 1; }
    done
done

# One more event, asked for by writing to the disk's `uevent`.
udevadm trigger --settle --action=change --name-match=/dev/disk/by-label/epitaph-root
