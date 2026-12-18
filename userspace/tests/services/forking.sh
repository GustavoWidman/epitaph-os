# The child a daemon names in its PID file reports its exit to the manager.
. /usr/lib/epitaph/lib

systemctl start forking.service || fail "the service did not start"
property forking.service MainPID "$(cat /run/forking.pid)"
systemctl stop forking.service || fail "the service did not stop"
property forking.service Result success
