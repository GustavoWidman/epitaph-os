# The child a daemon names in its PID file reports its exit to the manager.
. /usr/lib/epitaph/lib

systemctl start forking.service || fail "the service did not start"
property forking.service MainPID "$(cat /run/forking.pid)"
systemctl stop forking.service || fail "the service did not stop"
property forking.service Result success

# The file may come late, and name another process before the first ends.
main() {
    systemctl show -P MainPID forking-late.service
}
is_next() {
    [ "$(main)" = "$next" ]
}
systemctl start forking-late.service || fail "the late service did not start"
first=$(cat /run/forking-late.pid)
next=$(cat /run/forking-next.pid)
same "the main process" "$(main)" "$first"
echo "$next" > /run/forking-late.pid
kill "$first"
until_ is_next
property forking-late.service ActiveState active
systemctl stop forking-late.service || fail "the late service did not stop"
property forking-late.service Result success
[ -e /run/forking-late.pid ] && fail "its PID file is still there"
true
