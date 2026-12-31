# File systems that fstab says to make and to grow, on loop disks.
set -eu
PATH=$PATH:/run/current-system/sw/bin

here=/var/tmp/fstab-options
leave() {
    status=$?
    if [ "$status" != 0 ]; then
        journalctl -b --no-pager -n 60 || true
    fi
    systemctl stop made.mount grown.mount fixed.mount 2> /dev/null || true
    umount /etc/fstab 2> /dev/null || true
    for disk in ${empty:-} ${small:-} ${fat:-}; do losetup -d "$disk"; done
    rm -rf "$here"
    systemctl daemon-reload
}
trap leave EXIT
fail() { echo "$*"; exit 1; }
show() { systemctl show -P "$1" -- "$2"; }

mkdir "$here"
truncate -s 64M "$here/empty" "$here/small" "$here/fat"
empty=$(losetup --find --show "$here/empty")
small=$(losetup --find --show "$here/small")
fat=$(losetup --find --show "$here/fat")
mkfs.ext4 -q -b 4096 "$small" 8192
mkfs.vfat "$fat" 32768

{
    cat /etc/fstab
    echo "$empty /made ext4 noauto,x-systemd.makefs 0 2"
    echo "$small /grown ext4 noauto,x-systemd.growfs 0 0"
    echo "$fat /fixed vfat noauto,x-systemd.growfs 0 0"
    echo "$here/small /nowhere ext4 noauto,x-systemd.makefs 0 0"
} > "$here/fstab"
mount --bind "$here/fstab" /etc/fstab
systemctl daemon-reload

# An empty device gets its file system, and one with a file system keeps it.
maker="systemd-makefs@$(systemd-escape --path "$empty").service"
systemctl start made.mount || fail "/made is not mounted"
[ "$(show Result "$maker")" = success ] || fail "$maker failed"
echo kept > /made/file
systemctl stop made.mount "$maker"
systemctl start made.mount
[ "$(show ActiveState "$maker")" = active ] || fail "$maker did not run again"
[ "$(cat /made/file)" = kept ] || fail "/made was made again"

# An ext4 grows while it is mounted. FAT does not, and the journal says so.
finish() {
    while [ "$(show ActiveState "$1")" = activating ]; do sleep 0.1; done
}
systemctl start grown.mount || fail "/grown is not mounted"
grower=systemd-growfs@grown.service
finish "$grower"
[ "$(show Result "$grower")" = success ] || fail "$grower failed"
blocks=$(stat -f -c %b /grown)
[ "$blocks" -gt 8192 ] || fail "/grown has $blocks blocks"
systemctl start fixed.mount || fail "/fixed is not mounted"
grower=systemd-growfs@fixed.service
finish "$grower"
[ "$(show Result "$grower")" = exit-code ] || fail "$grower did not fail"
journalctl -b -o cat -u "$grower" | grep -q 'Failed to resize "/fixed"' ||
    fail "$grower does not say why it failed"
if [ "$(cat /proc/1/comm)" != systemd ]; then
    journalctl -b -o cat | grep -q "cannot format /nowhere" || fail "nothing is said of /nowhere"
fi
