# Changing a running unit's limits takes effect before the D-Bus reply.
. /usr/lib/epitaph/lib

cat > /run/systemd/system/adjust.service <<'UNIT'
[Service]
Type=exec
ExecStart=/bin/sleep 60
MemoryMax=64M
UNIT
systemctl start adjust.service || fail "start adjust.service"
limit=/sys/fs/cgroup/system.slice/adjust.service/memory.max
same "original limit" "$(cat "$limit")" 67108864
pid=$(systemctl show -P MainPID adjust.service)
/usr/lib/epitaph/peer bus set-properties || fail "SetUnitProperties"
same "new limit" "$(cat "$limit")" 33554432
property adjust.service MainPID "$pid"
systemctl stop adjust.service
rm /run/systemd/system/adjust.service /run/systemd/system.control/adjust.service.d/50-MemoryMax.conf
