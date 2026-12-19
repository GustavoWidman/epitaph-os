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
cut=no
case " $(cat /proc/cmdline) " in
    *" journal.phase=cut "*) phase=write; cut=yes ;;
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
if [ "$cut" = yes ]; then
    state() { journalctl --writer-state; }
    restarted() {
        for i in $(seq 1 150); do
            if [ ! -e "$trigger" ] && state | grep -q 'ready=1 .*exit=-9 storage=persistent'; then
                return
            fi
            sleep 0.02
        done
        state
        exit 1
    }
    for point in append rotate archive copy; do
        if [ "$point" = copy ]; then journalctl --relinquish-var; fi
        echo "$point" | systemd-cat -t checkpoint
        journalctl --sync
        trigger=/run/systemd/journal/cut-$point
        touch "$trigger"
        case $point in
            append) echo tail | systemd-cat -t uncommitted ;;
            rotate) if journalctl --rotate; then exit 1; fi ;;
            # Cross the DATA occupancy limit with distinct messages to
            # rotate while the writer still has a replacement to fill.
            archive) seq 1 3500 | systemd-cat -t uncommitted ;;
            copy) if journalctl --flush; then exit 1; fi ;;
        esac
        restarted
        # Unacknowledged in-flight entries are reported once on recovery.
        journalctl --sync || journalctl --sync
        test "$(journalctl -t checkpoint -o cat | tail -1)" = "$point"
    done
    test -z "$(find "$dir" -name '.copy-*.tmp' -print)"
    test -n "$(find "$dir" -name '*.journal~' -print)"
    for file in "$dir"/*.journal~; do journalctl --file="$file" --verify; done
    sha256sum "$dir"/*.journal~ > "$root/crashed"
    sync
fi
if [ -f "$root/crashed" ]; then
    test "$(journalctl -D "$dir" -t checkpoint -o cat)" = "append
rotate
archive
copy"
    # The writer kills preserve verifiable files. A power cut can
    # additionally tear an ONLINE tail. Check its synced prefix below.
    sha256sum -c "$root/crashed"
fi
for file in "$dir"/system@*.journal; do journalctl --verify --file="$file"; done
if [ "$cut" = yes ]; then
    echo synced | systemd-cat -t durable
    journalctl --sync
    echo 'journal checkpoint ready' >/dev/console
    seq 1 10000 | systemd-cat -t uncommitted
    sleep 5
    exit 1
elif [ -f "$root/crashed" ]; then
    test "$(journalctl -b -1 -t durable -o cat)" = synced
fi
journalctl --relinquish-var
umount "$root"
