# The group of a unit whose process outlives it goes with that process.
. /usr/lib/epitaph/lib

cat > /run/systemd/system/left.service << END
[Service]
ExecStart=/bin/sh -c 'sleep 1000 & echo \$\$! > /run/left; exec sleep 1000'
KillMode=process
END
systemctl daemon-reload
group=/sys/fs/cgroup/system.slice/left.service

is_running() {
    [ -s /run/left ] && [ "$(wc -l < $group/cgroup.procs)" = "$1" ]
}

systemctl start left.service
until_ is_running 2
systemctl stop left.service
same "who is left" "$(cat $group/cgroup.procs)" "$(cat /run/left)"
kill "$(cat /run/left)"
until_ [ ! -e $group ]

# It stays for the unit that runs again by then.
: > /run/left
systemctl start left.service
until_ is_running 2
systemctl stop left.service
first=$(cat /run/left)
: > /run/left
systemctl start left.service
until_ is_running 3
kill "$first"
until_ is_running 2
property left.service ActiveState active
systemctl stop left.service
[ -e $group ] || fail "the group went with a process in it"
kill "$(cat /run/left)"
until_ [ ! -e $group ]

# An instance goes when it is over, but not before its last process.
cat > /run/systemd/system/spared@.service << END
[Service]
ExecStart=/bin/sleep 1000
KillMode=none
END
systemctl daemon-reload
systemctl start spared@1.service
pid=$(systemctl show -P MainPID spared@1.service)
systemctl stop spared@1.service
listed() {
    systemctl list-units --all --plain --no-legend spared@1.service | wc -l
}
systemctl list-units --all > /dev/null
same "units with a process" "$(listed)" 1
property spared@1.service ActiveState inactive
kill "$pid"
is_unlisted() {
    [ "$(listed)" = 0 ]
}
until_ is_unlisted

# PID 1 rests while a slice that was down runs again above such a process.
cat > /run/systemd/system/sliced.service << END
[Service]
Slice=spare.slice
ExecStart=/bin/sleep 1000
KillMode=none
END
systemctl daemon-reload
# In clock ticks, of which a second has 100.
cpu_time() {
    set -- $(sed 's/.*) //' /proc/1/stat)
    echo $((${12} + ${13}))
}
systemctl start sliced.service
pid=$(systemctl show -P MainPID sliced.service)
systemctl stop spare.slice
until_ is spare.slice inactive
[ -e /sys/fs/cgroup/spare.slice/sliced.service ] || fail "the group of the slice went"
systemctl start spare.slice
before=$(cpu_time)
sleep 1
spent=$(($(cpu_time) - before))
[ $spent -lt 30 ] || fail "PID 1 took $spent hundredths of a second"
systemctl stop spare.slice
kill "$pid"
until_ [ ! -e /sys/fs/cgroup/spare.slice ]
