# A writer that cannot make its next file ends, and no record is lost by it.
. /usr/lib/epitaph/lib

state() { journalctl --writer-state | tr ' ' '\n' | sed -n "s/^$1=//p"; }

cat > /run/systemd/system/numbers.service <<'UNIT'
[Service]
Type=oneshot
LogRateLimitIntervalSec=0
SyslogIdentifier=numbers
ExecStart=/bin/seq 2000
UNIT
systemctl daemon-reload
# The first sync tells of what was lost before it.
journalctl --sync || true
lost=$(state lost)
starts=$(state starts)
/usr/lib/epitaph/peer open-files "$(state pid)" 3
journalctl --rotate || true
systemctl start numbers
# One that waits as the writer ends fails with it.
until_ journalctl --sync 2> /dev/null
same "starts of the writer" "$(state starts)" $((starts + 1))
same "lost records" "$(state lost)" "$lost"
journalctl -t numbers -o cat > /run/numbers
seq 2000 | cmp - /run/numbers || fail "the journal has other lines"
