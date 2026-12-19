# Mount the same log volume after relinquishing the disposable system disk.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
id=$(tr -d '-' </proc/sys/kernel/random/boot_id)
machine=$(cat /etc/machine-id)
test "$machine" = 4171a4cd908c4112b8033784ff400513
root=/var/log/journal
dir=$root/$machine
journalctl --relinquish-var
mount -t ext4 -L journal "$root"
case " $(cat /proc/cmdline) " in
    *" journal.phase=write "*) phase=write ;;
    *" journal.phase=check "*) phase=check ;;
    *) exit 1 ;;
esac
tag=journal-history
if [ "$phase" = write ]; then
    printf 'early\n' | systemd-cat -t "$tag"
fi
journalctl --flush
printf '%s\n' "$phase-$id" | systemd-cat -t "$tag"
journalctl --sync
journalctl --rotate
test "$(journalctl -D "$dir" -t "$tag" -o cat -b 0 | tail -1)" = "$phase-$id"
if [ "$phase" = write ]; then
    echo "$id" > "$root/boot"
    journalctl -D "$dir" -t "$tag" -o cat -n 1 --show-cursor | sed -n 's/^-- cursor: //p' > "$root/cursor"
    test -s "$root/cursor"
    sha256sum "$dir"/system@*.journal > "$root/digests"
else
    old=$(cat "$root/boot")
    test "$id" != "$old"
    sha256sum -c "$root/digests"
    journalctl --list-boots --no-pager > /tmp/boots
    grep -q "$old" /tmp/boots
    grep -q "$id" /tmp/boots
    test "$(journalctl -b -1 -t "$tag" -o cat)" = "early
write-$old"
    test "$(journalctl -b 0 -t "$tag" -o cat)" = "check-$id"
    test "$(journalctl --after-cursor="$(cat "$root/cursor")" -t "$tag" -o cat)" = "check-$id"
fi
for file in "$dir"/system@*.journal; do journalctl --verify --file="$file"; done
journalctl --relinquish-var
umount "$root"
