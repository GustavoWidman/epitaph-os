# A timer starts its service, again and again, however much there is to log.
. /usr/lib/epitaph/lib

systemctl start noise.service || fail "noise.service did not start"
systemctl start tick.timer || fail "tick.timer did not start"
enough() { [ "$(cat /run/ticks 2> /dev/null | wc -l)" -ge 2 ]; }
until_ enough
systemctl stop tick.timer
property tick.timer ActiveState inactive
systemctl stop noise.service
