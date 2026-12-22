# The limit of a unit's messages grows with the room that the files have.
. /usr/lib/epitaph/lib

room() { journalctl --writer-state | tr ' ' '\n' | sed -n 's/^room=//p'; }

cat > /run/systemd/system/burst.service <<'UNIT'
[Service]
Type=oneshot
LogRateLimitIntervalSec=30
LogRateLimitBurst=100
SyslogIdentifier=burst
ExecStart=/bin/seq 1000
UNIT
systemctl daemon-reload
# Earlier tests may have left the files no room. What is removed shows after
# a rotation, with the next record.
journalctl --rotate
rm -f /run/log/journal/*/system@*.journal
journalctl --rotate
echo room > /dev/kmsg
journalctl --sync || true
before=$(room)
[ "$before" -ge 2097152 ] || fail "the files have room for $before bytes"
systemctl start burst
journalctl --sync || true
kept=$(journalctl -t burst -o cat | wc -l)
expected() {
    power=0
    left=$1
    while [ "$left" -gt 1 ]; do
        left=$((left / 2))
        power=$((power + 1))
    done
    echo $((100 * (power - 16) / 4))
}
# The room is looked up again every 30 seconds, and so perhaps in between.
[ "$kept" = "$(expected "$before")" ] || same "lines with room for $before bytes" "$kept" "$(expected "$(room)")"
