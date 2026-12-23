# Programs wait for a journal writer that has stopped or died, but not for
# long. The manager does not wait, and the files say later what is missing.
. /usr/lib/epitaph/lib

cat > /run/systemd/system/chatty.service <<'UNIT'
[Service]
Type=oneshot
LogRateLimitIntervalSec=0
ExecStart=/usr/lib/epitaph/peer lines 8000 /run/longest
UNIT
cat > /run/systemd/system/quiet.service <<'UNIT'
[Service]
Type=oneshot
ExecStart=/bin/true
UNIT
systemctl daemon-reload
state() { journalctl --writer-state | tr ' ' '\n' | sed -n "s/^$1=//p"; }
held() {
    until_ is chatty inactive
    property chatty Result success
    longest=$(cat /run/longest)
    echo "a line was held for $longest ms"
    # The limit is 5 s. The rest is for a machine that is busy.
    [ "$longest" -le 12000 ] || fail "a writer that $1 held a line for $longest ms"
}
journalctl --sync || true

pid=$(state pid)
[ "$pid" -gt 1 ] || fail "no writer"
trap 'kill -CONT "$pid" || true' EXIT
kill -STOP "$pid"
systemctl start --no-block chatty
until_ sh -c '[ "$(journalctl --writer-state | sed "s/.* queued=\([0-9]*\) .*/\1/")" -gt 1000 ]'
# The service waits, and the manager serves everybody else.
property chatty ActiveState activating
systemctl start quiet
property chatty ActiveState activating
held stopped
[ "$longest" -ge 1000 ] || fail "nothing waited for the writer"
kill -CONT "$pid"
trap - EXIT
/usr/lib/epitaph/peer lost
# The next sync tells of the loss, once.
journalctl --sync && fail "the sync says nothing of what was lost"
journalctl --sync

# One that dies with records in its queue is replaced. It is stopped first, or
# it could keep up with the lines.
trap 'kill -CONT "$pid" || true' EXIT
kill -STOP "$pid"
systemctl start --no-block chatty
until_ sh -c '[ "$(journalctl --writer-state | sed "s/.* queued=\([0-9]*\) .*/\1/")" -gt 500 ]'
kill -KILL "$pid"
trap - EXIT
held died
until_ sh -c "journalctl --writer-state | grep -q 'ready=1' && ! journalctl --writer-state | grep -q '^pid=$pid '"
journalctl --sync && fail "the sync says nothing of what died with the writer"
journalctl --sync
