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
