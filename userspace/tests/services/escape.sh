# A process that leaves its session and its parent ends with its service.
. /usr/lib/epitaph/lib

systemctl start escape.service
until_ test -s /run/escaped
pid=$(cat /run/escaped)
[ -e "/proc/$pid" ] || fail "the process is gone already"
shown() { systemctl status escape.service | grep -q "$pid sleep 1000"; }
until_ shown
systemctl stop escape.service
# A group is empty once its last process ends, a moment before the manager
# collects that.
state=$(sed -n 's/^State:[[:space:]]*//p' "/proc/$pid/status" 2> /dev/null)
case $state in
    "" | Z*) ;;
    *) fail "the process is still there: $state" ;;
esac
