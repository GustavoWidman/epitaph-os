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

# Without a PID file it is the only process that was left, if there is one.
printf '%s\n' '[Service]' 'Type=forking' \
    'ExecStart=/bin/sh -c "for i in 1 $MORE; do sleep 1000 & done; echo $$! > /run/guessed"' \
    > /run/systemd/system/guessed.service
systemctl daemon-reload
systemctl start guessed.service || fail "the service without a PID file did not start"
property guessed.service MainPID "$(cat /run/guessed)"
kill -9 "$(cat /run/guessed)"
until_ is guessed.service failed
property guessed.service Result signal
mkdir -p /run/systemd/system/guessed.service.d
printf '%s\n' '[Service]' 'Environment=MORE=2' > /run/systemd/system/guessed.service.d/two.conf
systemctl daemon-reload
systemctl start guessed.service || fail "the service with two processes did not start"
property guessed.service MainPID 0
systemctl stop guessed.service
