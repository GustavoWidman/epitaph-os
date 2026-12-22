# The check of a file system in fstab before its mount.
set -eu
unit='systemd-fsck@dev-disk-by\x2dlabel-TESTESP.service'
disk=/dev/disk/by-label/TESTESP
show() { systemctl show -P "$1" "$2"; }
fail() { echo "$*"; systemctl status "$unit" || true; exit 1; }

[ "$(show Result "$unit")" = success ] || fail "the check at boot failed"
[ "$(show ActiveState "$unit")" = active ] || fail "nothing checked $disk"
# `systemctl` quotes the words of a list for a shell.
eval "set -- $(show Requires boot.mount)"
printf '%s\n' "$@" | grep -qxF "$unit" || fail "/boot does not require $unit"
checked=$(show ExecMainExitTimestampMonotonic "$unit")
mounted=$(show ActiveEnterTimestampMonotonic boot.mount)
[ "$checked" -le "$mounted" ] || fail "/boot was mounted at $mounted, checked at $checked"

# Bit 0 of byte 0x41 says that a FAT32 volume was not unmounted.
flag() { dd if=$disk bs=1 skip=65 count=1 iflag=nocache status=none | od -An -tu1 | tr -d ' '; }
systemctl stop boot.mount
systemctl stop "$unit"
printf '\001' | dd of=$disk bs=1 seek=65 conv=notrunc,fsync status=none
[ "$(flag)" = 1 ] || fail "the volume is not dirty"
systemctl start "$unit" || fail "the check failed"
[ "$(flag)" = 0 ] || fail "the check left the volume dirty"
systemctl start boot.mount
grep -q ' /boot vfat rw' /proc/mounts || fail "/boot is not mounted"
