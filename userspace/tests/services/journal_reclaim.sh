# The journal goes on in a new file after the kernel gave up what it had
# cached, as it does when memory is short.
. /usr/lib/epitaph/lib

writer() { journalctl --writer-state | sed -n 's/^pid=\([0-9]*\) .*/\1/p'; }

cat > /run/systemd/system/after-reclaim.service <<'UNIT'
[Service]
Type=oneshot
ExecStart=/bin/echo still-here
UNIT
systemctl daemon-reload
# The first sync tells of what was lost before it.
journalctl --sync || true
# The first look at an entry in use only marks it.
for _ in 1 2 3; do
    echo 3 > /proc/sys/vm/drop_caches
done
pid=$(writer)
journalctl --rotate
systemctl start after-reclaim
journalctl --sync || fail "the writer lost what came after the rotation"
journalctl -u after-reclaim -o cat | grep -Fqx still-here || fail "the line is gone"
same "writer" "$(writer)" "$pid"
