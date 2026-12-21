# A service gets no process of another unit for its main one, and a PID file
# that is no file does not hold the manager up.
. /usr/lib/epitaph/lib

systemctl start victim.service || fail "victim.service did not start"
victim=$(systemctl show -P MainPID victim.service)
mkdir /run/thief
echo "$victim" > /run/thief/victim
chown -R user /run/thief
systemctl start thief.service || fail "thief.service did not start"
until_ [ -e /run/thief/said ]
[ "$(systemctl show -P MainPID thief.service)" != "$victim" ] ||
    fail "a service took the process of another"
systemctl stop thief.service || fail "thief.service did not stop"
property victim.service ActiveState active
property victim.service MainPID "$victim"

systemctl start forking-pipe.service 2> /dev/null &
until_ [ -e /run/forking-pipe.pid ]
is victim.service active || fail "the manager does not answer"
wait
systemctl stop forking-pipe.service victim.service
