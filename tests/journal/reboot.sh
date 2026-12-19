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
case " $(cat /proc/cmdline) " in
    *" journal.idle=1 "*) set -- spare link ;;
    *" journal.overlap=1 "*) set -- append overlap overlap-one ;;
    *) set -- append rotate archive copy ;;
esac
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
    for point in "$@"; do
        if [ "$point" = copy ]; then journalctl --relinquish-var; fi
        case $point in spare|link) journalctl --rotate ;; esac
        case $point in
            overlap|overlap-one)
                echo "$point" | setpriv --reuid 1000 --regid users --clear-groups systemd-cat -t user-checkpoint
                ;;
        esac
        echo "$point" | systemd-cat -t checkpoint
        journalctl --sync
        trigger=/run/systemd/journal/cut-$point
        touch "$trigger"
        case $point in
            append) echo tail | systemd-cat -t uncommitted ;;
            rotate|overlap|overlap-one) if journalctl --rotate; then exit 1; fi ;;
            # Cross the DATA occupancy limit with distinct messages to
            # rotate while the writer still has a replacement to fill.
            archive) seq 1 3500 | systemd-cat -t uncommitted ;;
            # Leave a quiet interval near the DATA limit. Kill the helper
            # after its private file sync, or let the next burst link that
            # inode and kill the writer before the directory sync.
            spare|link)
                # Use the actual table size, since the filesystem space
                # reported for the same disk can differ between kernels.
                bytes=$(od -An -j 112 -N 8 -tu8 "$dir/system.journal")
                limit=$((bytes / 16 * 3 / 4))
                high=$((limit * 9 / 10))
                seq 1 "$high" | systemd-cat -t "idle-$point"
                if [ "$point" = link ]; then
                    journalctl --sync
                    echo "$high" > "$root/linked"
                    sleep 0.05
                    seq "$((high + 1))" "$((limit + 128))" | systemd-cat -t uncommitted
                fi
                ;;
            copy) if journalctl --flush; then exit 1; fi ;;
        esac
        restarted
        case $point in
            overlap|overlap-one)
                test "$(journalctl -D "$dir" -t user-checkpoint -o cat | tail -1)" = "$point"
                ;;
        esac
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
    test "$(journalctl -D "$dir" -t checkpoint -o cat)" = "$(printf '%s\n' "$@")"
    if [ "$1" = spare ]; then
        test "$(journalctl -D "$dir" -t idle-link -o cat)" = "$(seq 1 "$(cat "$root/linked")")"
    fi
    if [ "$2" = overlap ]; then
        test "$(journalctl -D "$dir" -t user-checkpoint -o cat)" = "$(printf '%s\n' overlap overlap-one)"
        for file in "$dir"/user-1000@*.journal; do journalctl --verify --file="$file"; done
    fi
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
