# A process that leaves its session and its parent ends with its service.
. /usr/lib/epitaph/lib

systemctl start escape.service
until_ test -s /run/escaped
pid=$(cat /run/escaped)
[ -e "/proc/$pid" ] || fail "the process is gone already"
shown() { systemctl status escape.service | grep -q "$pid sleep 1000"; }
until_ shown
systemctl stop escape.service
[ ! -e "/proc/$pid" ] || fail "the process is still there"
