# The limits of a unit and its slices are those of their cgroups.
. /usr/lib/epitaph/lib

slice=/sys/fs/cgroup/bound.slice
group=$slice/bound-in.slice/limits.service
is_set() {
    same "$1" "$(cat "$1")" "$2"
}

uses_memory() {
    [ "$(systemctl show -P MemoryCurrent limits.service)" -gt 0 ]
}

systemctl start limits.service || fail "limits.service did not start"
# Its process goes into the group by itself, and uses memory there after that.
until_ uses_memory
is_set $group/cpu.weight 250
is_set $group/cpu.max "50000 100000"
is_set $group/memory.high 50331648
is_set $group/memory.max 67108864
is_set $group/memory.swap.max 0
is_set $group/memory.oom.group 1
is_set $group/pids.max 8
is_set $slice/memory.max 268435456
is_set $slice/pids.max 20
is_set $slice/bound-in.slice/pids.max max
property limits.service ControlGroup /bound.slice/bound-in.slice/limits.service
property limits.service TasksCurrent 1
property bound.slice TasksCurrent 1
systemctl status limits.service > /tmp/status
for line in 'Tasks: 1 (limit: 8)' 'Memory: .* (high: 48.0M max: 64.0M swap max: 0B peak: ' 'CPU: '; do
    grep -q "$line" /tmp/status || fail "no '$line' in $(cat /tmp/status)"
done

# Those that run follow their files.
more=/run/systemd/system/limits.service.d
mkdir -p $more
printf '[Service]\nTasksMax=9\nCPUQuota=\n' > $more/more.conf
systemctl daemon-reload
is_set $group/pids.max 9
is_set $group/cpu.max "max 100000"
is_set $group/cpu.weight 250
property limits.service MainPID "$(cat $group/cgroup.procs)"

systemctl stop limits.service
[ ! -e $group ] || fail "its group is still there"
# What sets no limit may still not take every process the machine can have.
is_set /sys/fs/cgroup/system.slice/tests.service/pids.max \
    $(($(sort -n /proc/sys/kernel/pid_max /proc/sys/kernel/threads-max | head -n 1) * 15 / 100))
