# systemd-oomd subscribes to PID 1 over /run/systemd/io.systemd.ManagedOOM and
# stays running on systems with pressure accounting.
same() {
    [ "$2" = "$3" ] || { echo "$1: got '$2', want '$3'"; exit 1; }
}

if [ -e /proc/pressure/memory ]; then
    [ -S /run/systemd/io.systemd.ManagedOOM ] || { echo "missing ManagedOOM varlink socket"; exit 1; }
    same "oomd active state" "$(systemctl show -P ActiveState systemd-oomd.service)" active
    same "oomd sub-state" "$(systemctl show -P SubState systemd-oomd.service)" running
    pid=$(systemctl show -P MainPID systemd-oomd.service)
    [ "$pid" -gt 1 ] || { echo "unexpected oomd MainPID: $pid"; exit 1; }
    [ -d "/proc/$pid" ] || { echo "oomd process $pid is gone"; exit 1; }
    same "oomd restarts" "$(systemctl show -P NRestarts systemd-oomd.service)" 0
    systemctl status systemd-oomd --no-pager || exit 1
    oomctl --no-pager || exit 1
    journal=$(journalctl -b --no-pager) || exit 1
    if printf '%s\n' "$journal" | grep -Ei '(failed|unable|invalid|error).*(memory pressure|pressure watch|pressure trigger|memory\.pressure)'; then
        exit 1
    fi
    sleep 0.2
    same "oomd stayed running" "$(systemctl show -P MainPID systemd-oomd.service)" "$pid"
    same "oomd still active" "$(systemctl show -P ActiveState systemd-oomd.service)" active
else
    same "oomd inactive without PSI" "$(systemctl show -P ActiveState systemd-oomd.service)" inactive
    same "oomd condition result" "$(systemctl show -P ConditionResult systemd-oomd.service)" no
fi

# What it kills it counts on the group first, and then the processes get
# SIGKILL. The kernel's own counters do not move.
export PATH=/run/current-system/sw/bin:$PATH
ended_by_oomd() { # UNIT PROCESSES RESULT
    group=/sys/fs/cgroup$(systemctl show -P ControlGroup "$1")
    for attempt in $(seq 100); do
        [ "$(wc -l < "$group/cgroup.procs")" != "$2" ] || break
        sleep 0.1
    done
    same "processes of $1" "$(wc -l < "$group/cgroup.procs")" "$2"
    setfattr -n user.oomd_ooms -v 1 "$group" || exit 1
    setfattr -n user.oomd_kill -v "$2" "$group" || exit 1
    echo 1 > "$group/cgroup.kill"
    for attempt in $(seq 100); do
        [ "$(systemctl show -P ActiveState "$1")" != failed ] || break
        sleep 0.1
    done
    same "state of $1" "$(systemctl show -P ActiveState "$1")" failed
    same "result of $1" "$(systemctl show -P Result "$1")" "$3"
    journalctl --sync
    journalctl -b -o cat -u "$1" | grep -F "systemd-oomd killed $2 process(es) in this unit." || exit 1
    systemctl reset-failed "$1"
}
for policy in stop kill continue; do
    # The PATH that NixOS gives the manager has no sleep.
    systemd-run -q --setenv=PATH="$PATH" --unit="oomd-$policy" -p OOMPolicy="$policy" sh -c 'sleep 1000 & sleep 1001; true' || exit 1
    result=oom-kill
    [ "$policy" != continue ] || result=signal
    ended_by_oomd "oomd-$policy.service" 3 "$result"
done
systemd-run -q --scope --unit=oomd-scope sleep 1000 &
for attempt in $(seq 100); do
    ! systemctl -q is-active oomd-scope.scope || break
    sleep 0.1
done
ended_by_oomd oomd-scope.scope 1 oom-kill
