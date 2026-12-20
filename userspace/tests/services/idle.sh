# An ordered dependent can see the idle program's PID and wait for its output.
. /usr/lib/epitaph/lib

start=$(probe now)
systemctl start idle.target || fail "idle.target did not start"
[ $(($(probe now) - start)) -lt 2000000 ] || fail "idle.target waited for the idle timeout"

ran=$(cat /run/idle)
[ $((ran - start)) -lt 2000000 ] || fail "the idle program waited for the timeout"
pid=$(cat /run/idle-main)
[ "$pid" -gt 1 ] || fail "the idle service had no main process"
same "MainPID seen by idle-after" "$(cat /run/idle-pid)" "$pid"
property idle.service ExecMainPID "$pid"
property idle.service Type idle
touch /run/idle-release
until_ is idle.service inactive
property idle.service Result success
