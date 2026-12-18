# The idle service starts before its dependents, but runs its program after them.
. /usr/lib/epitaph/lib

start=$(probe now)
systemctl start idle.target || fail "idle.target did not start"
[ $(($(probe now) - start)) -lt 2000000 ] || fail "idle.target waited for the idle timeout"

until_ test -s /run/idle
ran=$(cat /run/idle)
[ "$ran" -ge "$(systemctl show -P ActiveEnterTimestampMonotonic idle.target)" ] ||
    fail "the idle program ran before its target was up"
[ $((ran - start)) -lt 2000000 ] || fail "the idle program waited for the timeout"
pid=$(cat /run/idle-pid)
[ "$pid" -gt 1 ] || fail "the waiting service had no main process"
property idle.service ExecMainPID "$pid"
