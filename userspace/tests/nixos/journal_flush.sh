# Query the same journal through PATH and directly through the packaged reader.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
reader=/etc/epitaph/journalctl
if [ ! -x "$reader" ]; then reader=$(command -v journalctl); fi
systemctl is-active systemd-journal-flush.service
machine=$(cat /etc/machine-id)
dir=/var/log/journal/$machine
tag=flush-$$
"$reader" --relinquish-var
printf '%s\n' early | systemd-cat -t "$tag"
journalctl --sync
test "$(journalctl -t "$tag" -o cat)" = early
cursor=$("$reader" -t "$tag" -o cat --show-cursor | sed -n 's/^-- cursor: //p')
test -n "$cursor"
journalctl -t "$tag" -o json | grep -Fq "\"__CURSOR\":\"$cursor\""
# Starting the follower with a known record gives an observable ready point.
follow=$(mktemp)
"$reader" -f -n 1 -t "$tag" -o cat > "$follow" &
watcher=$!
trap 'kill "$watcher" 2>/dev/null || true; rm -f "$follow"' EXIT
await_entry() {
    for i in $(seq 1 100); do
        if grep -qx "$1" "$follow"; then return; fi
        kill -0 "$watcher"
        sleep 0.05
    done
    cat "$follow"
    exit 1
}
await_entry early
# An unrelated journal must stay readable without preventing the switch.
runtime=/run/log/journal/$machine
if [ -x /etc/epitaph/journalctl ]; then
    cp "$runtime/system.journal" "$runtime/$tag.journal"
fi
journalctl --flush
if [ -x /etc/epitaph/journalctl ]; then
    journalctl --writer-state | grep -q 'storage=persistent'
    test "$("$reader" --file="$runtime/$tag.journal" -t "$tag" -o cat)" = early
    rm "$runtime/$tag.journal"
fi
"$reader" --flush
printf '%s\n' late | systemd-cat -p warning -t "$tag"
"$reader" --sync
await_entry late
journalctl --rotate
test "$(journalctl -p warning -t "$tag" -o cat)" = late
test "$(journalctl -D "$dir" -o cat -t "$tag")" = "early
late"
test "$("$reader" -b -t "$tag" --after-cursor="$cursor" -o cat)" = late
journalctl --list-boots --no-pager | grep -q "$(tr -d '-' </proc/sys/kernel/random/boot_id)"
journalctl -F SYSLOG_IDENTIFIER | grep -Fxq "$tag"
found=no
for file in "$dir"/system@*.journal; do
    if "$reader" --file="$file" -t "$tag" -o cat | grep -qx late; then
        journalctl --file="$file" --verify
        found=yes
    fi
done
test "$found" = yes
