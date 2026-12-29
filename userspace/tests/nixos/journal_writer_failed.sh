# While the journal writer has failed, journalctl reads the log in memory,
# which has what the files lack.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
if [ "$(cat /proc/1/comm)" = systemd ]; then
    echo "only Epitaph has this journal writer"
    exit 77
fi
mark=/run/systemd/journal/writer-failed
writer() { journalctl --writer-state | sed -n 's/^pid=\([0-9]*\) ready=1 .*/\1/p'; }
back() { [ -n "$(writer)" ] && [ ! -e "$mark" ]; }
await() {
    for i in $(seq 400); do
        if "$@"; then return; fi
        sleep 0.05
    done
    echo "$* never held"
    journalctl --writer-state
    exit 1
}
answer=/tmp/writer-failed-$$
# Each failure doubles the delay before the next writer. What was asked counts
# once it fits in the delay: the mark is still there after the last answer.
judged=
for round in 1 2 3 4 5 6 7 8; do
    await back
    kill -KILL "$(writer)"
    await test -e "$mark"
    tag=failed-$$-$round
    printf '%s\n' said-meanwhile | systemd-cat -t "$tag"
    said=$(journalctl -b -t "$tag" -o cat) || said="journalctl failed with $?"
    refused=0
    journalctl --grep=meanwhile >"$answer" 2>&1 || refused=$?
    files=0
    journalctl --directory=/var/log/journal --list-boots >/dev/null || files=$?
    if [ -e "$mark" ]; then
        judged=yes
        break
    fi
done
if [ -z "$judged" ]; then
    echo "a writer was back before the answers, $round times"
    exit 1
fi
test "$said" = said-meanwhile
test "$refused" != 0
tail -n 1 "$answer" | grep 'epitaph.journal-writer has failed'
tail -n 1 "$answer" | grep -F 'journalctl --directory=/var/log/journal'
# That goes to the packaged reader all the same.
test "$files" = 0
rm "$answer"
# The next writer gets what was kept for it, and the files answer again.
await back
# The first says it once if a record was on its way to the writer that ended.
journalctl --sync || journalctl --sync
test "$(journalctl -b -t "$tag" --grep=meanwhile -o cat)" = said-meanwhile
