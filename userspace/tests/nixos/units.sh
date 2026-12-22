# systemctl and journalctl say how the system and its services are.
check() {
    grep -q "$1" /tmp/said || { cat /tmp/said; echo "no line matches: $1"; exit 1; }
}
systemctl status nginx --no-pager > /tmp/said || { cat /tmp/said; echo "status $?"; exit 1; }
check '● nginx.service - Nginx Web Server'
check ' Loaded: loaded (.*/nginx.service'
check ' Active: active (running) since [MTWFS][a-z][a-z] 20[0-9][0-9]-[0-9-]* [0-9:]* [^ ]*; '
check " Main PID: $(cat /run/nginx/nginx.pid) (nginx)"
check 'nginx: worker process'

journalctl -u sshd --no-pager > /tmp/said
check 'sshd\[[0-9]*\]: Server listening on 0.0.0.0 port 22'
# It takes the date that systemctl prints.
since=$(systemctl show -P InactiveExitTimestamp sshd)
journalctl -u sshd --since "$since" --no-pager > /tmp/said
check 'Server listening on 0.0.0.0 port 22'
# Status is public, but its log lines have the same readers as journalctl.
systemctl status sshd -n 100 --no-pager > /tmp/said
check 'Server listening on 0.0.0.0 port 22'
/run/current-system/sw/bin/setpriv --reuid visitor --regid users --clear-groups systemctl status sshd -n 100 --no-pager > /tmp/said
check ' Active: active (running)'
if grep -q 'Server listening' /tmp/said; then
    echo "status exposed sshd's journal to visitor"
    exit 1
fi
/run/current-system/sw/bin/setpriv --reuid visitor --regid users --groups systemd-journal systemctl status sshd -n 100 --no-pager > /tmp/said
check 'Server listening on 0.0.0.0 port 22'

systemctl show nginx -p User,Type,MainPID > /tmp/said
check '^User=nginx$'
check "^MainPID=$(cat /run/nginx/nginx.pid)$"
systemctl is-active sshd nginx multi-user.target

# Like a log collector, this unit needs the journal socket and reads as a
# member of systemd-journal.
systemctl start journal-reader
# Journal files are written by another process, after the service has ended.
journalctl --sync
journalctl --no-pager -u journal-reader -o cat > /tmp/said
check '^journal-reader-ready$'

# Both managers give a JSON reader the cursor that --show-cursor prints.
journalctl --boot=all --since=2000-01-01 --all -u sshd -n 1 --output=json --show-cursor > /tmp/said
check '"__REALTIME_TIMESTAMP":"[0-9][0-9]*"'
check '"__MONOTONIC_TIMESTAMP":"[0-9][0-9]*"'
check '"__SEQNUM":"[0-9][0-9]*"'
check '^-- cursor: '
cursor=$(sed -n 's/^-- cursor: //p' /tmp/said)
grep -Fq "\"__CURSOR\":\"$cursor\"" /tmp/said || { cat /tmp/said; exit 1; }

# The sysinit mounts depend on both sysfs paths and kernel support.
for unit in sys-kernel-config.mount sys-kernel-debug.mount sys-kernel-tracing.mount dev-hugepages.mount systemd-sysctl.service; do
    if [ "$(systemctl show -P ActiveState "$unit")" != active ]; then
        systemctl status "$unit" --no-pager
        exit 1
    fi
done
journalctl -b -u systemd-sysctl.service --no-pager > /tmp/said || exit 1
if grep -Ei 'No such file or directory|ENOENT' /tmp/said; then
    exit 1
fi
