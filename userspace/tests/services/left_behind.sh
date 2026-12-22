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
