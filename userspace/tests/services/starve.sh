# A service whose memory runs out fails, unless it says to go on.
. /usr/lib/epitaph/lib

systemctl start hungry.service
until_ is hungry.service failed
property hungry.service Result oom-kill
property hungry.service ExecMainStatus 9
journalctl -u hungry -o cat | grep -q "ran out of memory" || fail "the log does not say why"

# With many ending at once, the manager learns that the memory ran out, that
# the group is empty and how the process ended in any order.
siblings=$(for n in $(seq 40); do echo hungry@$n.service; done)
mkfifo /run/siblings
systemctl start $siblings
exec 3> /run/siblings
for service in $siblings; do
    until_ is $service failed
    property $service Result oom-kill
    property $service ExecMainStatus 9
done
exec 3>&-

# hungry_worker <policy> <what becomes of the service>: the worker of a
# service runs out of memory, and the main process does not.
hungry_worker() {
    more=/run/systemd/system/hungry-worker@$1.service.d
    mkdir -p $more
    printf '[Service]\nOOMPolicy=%s\n' $1 > $more/policy.conf
    systemctl start hungry-worker@$1.service
    until_ is hungry-worker@$1.service $2
}
hungry_worker stop failed
property hungry-worker@stop.service Result oom-kill
property hungry-worker@stop.service ExecMainStatus 15
hungry_worker kill failed
property hungry-worker@kill.service Result oom-kill
property hungry-worker@kill.service ExecMainStatus 9
rm -f /run/worker-ended
hungry_worker continue active
until_ test -e /run/worker-ended
property hungry-worker@continue.service ActiveState active
systemctl stop hungry-worker@continue.service
property hungry-worker@continue.service Result success

systemctl start large.service || fail "large.service failed"
journalctl -u large -o cat | grep -q 'CPU time and up to [89][0-9.]*M of memory' ||
    fail "$(journalctl -u large -o cat)"
