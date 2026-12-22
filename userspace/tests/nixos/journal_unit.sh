# journalctl -u shows what PID 1 says of a unit beside what the unit says.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
unit=told-$$.service
bash=$(readlink -f "$(command -v bash)")
cat > "/run/systemd/system/$unit" <<UNIT
[Unit]
Description=Ends with an error
[Service]
ExecStart=$bash -c 'echo own-line; exit 3'
UNIT
systemctl daemon-reload
systemctl start "$unit"
tries=0
until systemctl is-failed -q "$unit"; do
    tries=$((tries + 1))
    [ "$tries" -lt 100 ]
    sleep 0.1
done
journalctl --sync
check() {
    grep -Fiq "$1" /tmp/told || { echo "no line has: $1"; cat /tmp/told; exit 1; }
}
journalctl -b --no-pager -o cat -u "$unit" > /tmp/told
check own-line
check 'started '
check "failed with result 'exit-code'"
# systemd 260 and later find them by the group, earlier ones by the process.
for sender in _SYSTEMD_CGROUP=/init.scope _PID=1; do
    journalctl -b --no-pager -o cat "$sender" "UNIT=$unit" > /tmp/told
    check 'started '
    check "failed with result 'exit-code'"
    if grep -q own-line /tmp/told; then
        echo "a line of the unit passes for one of PID 1"
        exit 1
    fi
done
systemctl reset-failed "$unit"
