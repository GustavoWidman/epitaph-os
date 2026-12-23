# The flush oneshot has its own deadline. Only its dependents wait for it.
. /usr/lib/epitaph/lib
unit=systemd-journal-flush.service
systemctl stop "$unit"
mkdir -p /run/systemd/system/"$unit".d
cat > /run/systemd/system/"$unit".d/timeout.conf <<'UNIT'
[Service]
TimeoutStartSec=2s
UNIT
cat > /run/systemd/system/independent.service <<'UNIT'
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/true
UNIT
systemctl daemon-reload
pid=$(journalctl --writer-state | sed -n 's/^pid=\([0-9]*\) .*/\1/p')
[ "$pid" -gt 1 ] || fail "no writer"
trap 'kill -CONT "$pid" || true' EXIT
kill -STOP "$pid"
systemctl start --no-block "$unit"
until_ sh -c 'systemctl show systemd-journal-flush.service -p ActiveState | grep -qx ActiveState=activating'
systemctl start independent.service
property independent.service ActiveState active
systemctl stop independent.service
property independent.service ActiveState inactive
property "$unit" ActiveState activating
until_ sh -c 'systemctl show systemd-journal-flush.service -p Result | grep -qx Result=timeout'
kill -CONT "$pid"
trap - EXIT
# Until the unit is down, a start is part of the one that took too long.
until_ is "$unit" failed
systemctl reset-failed "$unit"
systemctl start "$unit"
property "$unit" ActiveState active
