# A timer starts its service, again and again, however much there is to log.
. /usr/lib/epitaph/lib

systemctl start noise.service || fail "noise.service did not start"
systemctl start tick.timer || fail "tick.timer did not start"
enough() { [ "$(cat /run/ticks 2> /dev/null | wc -l)" -ge 2 ]; }
until_ enough
systemctl stop tick.timer
property tick.timer ActiveState inactive
systemctl stop noise.service

# A deadline relative to boot has the same base after a restart.
cat > /run/systemd/system/fixed.timer <<'UNIT'
[Timer]
Unit=tick.service
OnBootSec=2h
RandomizedDelaySec=1h
FixedRandomDelay=yes
UNIT
systemctl daemon-reload
systemctl start fixed.timer || fail "fixed.timer did not start"
first=$(systemctl show -P NextElapseUSecMonotonic fixed.timer)
[ "$first" -gt 7200000000 ] && [ "$first" -lt 10800000000 ] || fail "no delay: $first"
sleep 1
systemctl restart fixed.timer || fail "fixed.timer did not restart"
property fixed.timer NextElapseUSecMonotonic "$first"
systemctl stop fixed.timer

# A calendar timer whose time passes because the clock is set starts at once.
now=$(date +%s)
cat > /run/systemd/system/noon.timer <<UNIT
[Timer]
Unit=noon.service
OnCalendar=$(date -u -d "@$((now + 43200))" '+%Y-%m-%d %H:%M:%S') UTC
AccuracySec=1ms
UNIT
cat > /run/systemd/system/noon.service <<'UNIT'
[Service]
Type=oneshot
ExecStart=/bin/touch /run/noon
UNIT
systemctl daemon-reload
systemctl start noon.timer || fail "noon.timer did not start"
sleep 1
[ ! -e /run/noon ] || fail "it is not noon yet"
date -s "@$((now + 86400))" > /dev/null || fail "the clock cannot be set"
until_ [ -e /run/noon ]
date -s "@$now" > /dev/null
