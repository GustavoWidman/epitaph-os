# A sync covers all that a unit wrote before it, by whatever way, be it a
# little at a time or more than the manager holds for the writer.
. /usr/lib/epitaph/lib

cat > /run/systemd/system/sync-burst.service <<'UNIT'
[Service]
Type=oneshot
LogRateLimitIntervalSec=0
ExecStart=/usr/lib/epitaph/peer sync 8 256
ExecStart=/usr/lib/epitaph/peer sync 1 2048
UNIT
systemctl daemon-reload
# The first sync tells of what was lost before it.
journalctl --sync || true
systemctl start sync-burst || {
    journalctl -u sync-burst -o cat | grep -v '^sync-' | cut -c 1-200
    fail "the sync failed or left out a line"
}
