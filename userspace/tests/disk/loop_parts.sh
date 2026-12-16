# Partition names, sizes and a rescan after changing the table.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
mountpoint -q /sys || /bin/mount -t sysfs none /sys
image=/tmp/parts.img
truncate -s 32M "$image"
printf 'label: gpt\nstart=2048,size=8192\n' | sfdisk "$image"
loop=$(losetup -fP --show "$image")
part=${loop}p1
[ -b "$part" ]
[ "$(blockdev --getsize64 "$part")" = 4194304 ]
printf hello | dd of="$part" conv=fsync
[ "$(dd if="$image" bs=1 skip=1048576 count=5)" = hello ]
blockdev --rereadpt "$loop"
[ -b "$part" ]
losetup -d "$loop"
[ ! -e "$part" ]
rm "$image"

# The first primary partition of a DOS disk has the same device name.
truncate -s 32M "$image"
printf 'label: dos\nstart=2048,size=8192,type=83\n' | sfdisk "$image"
loop=$(losetup -fP --show "$image")
part=${loop}p1
[ "$(blockdev --getsize64 "$part")" = 4194304 ]
exec 7<"$part"
if blockdev --rereadpt "$loop"; then exit 1; fi
exec 7<&-
blockdev --rereadpt "$loop"
losetup -d "$loop"
[ ! -e "$part" ]
rm "$image"
