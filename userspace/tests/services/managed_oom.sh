# PID 1 serves io.systemd.ManagedOOM over Varlink to systemd-oomd.service.
. /usr/lib/epitaph/lib

same "socket permissions" "$(stat -c %a /run/systemd/io.systemd.ManagedOOM)" 666

cat > /run/systemd/system/watched.slice <<'UNIT'
[Unit]
DefaultDependencies=no
[Slice]
ManagedOOMSwap=kill
ManagedOOMMemoryPressure=kill
ManagedOOMMemoryPressureLimit=60%
ManagedOOMMemoryPressureDurationSec=20s
ManagedOOMPreference=avoid
OOMRules=rule-a rule-b
UNIT

cat > /run/systemd/system/oom-worker.service <<'UNIT'
[Unit]
DefaultDependencies=no
[Service]
Type=exec
ExecStart=/bin/sleep 60
ManagedOOMSwap=kill
UNIT

cat > /run/systemd/system/systemd-oomd.service <<'UNIT'
[Unit]
DefaultDependencies=no
[Service]
Type=notify
ExecStart=/usr/lib/epitaph/peer varlink subscribe /run/oom-events
UNIT

cleanup() {
    systemctl stop systemd-oomd.service 2> /dev/null || true
    systemctl stop oom-worker.service 2> /dev/null || true
    systemctl stop watched.slice 2> /dev/null || true
    rm -f /run/systemd/system/systemd-oomd.service \
        /run/systemd/system/oom-worker.service \
        /run/systemd/system/watched.slice \
        /run/oom-events
    systemctl daemon-reload
}
trap cleanup EXIT

systemctl daemon-reload
systemctl start watched.slice

property watched.slice ManagedOOMSwap kill
property watched.slice ManagedOOMMemoryPressure kill
property watched.slice ManagedOOMMemoryPressureLimit 2576980377
property watched.slice ManagedOOMMemoryPressureDurationUSec 20s
property watched.slice ManagedOOMPreference avoid
property watched.slice OOMRules "rule-a rule-b"
property watched.slice SettingsNotApplied ""

# Callers outside systemd-oomd.service are refused with PermissionDenied.
/usr/lib/epitaph/peer varlink denied || fail "root outside oomd was not refused"
same "unprivileged caller outside oomd" \
    "$(as_service User=user '/usr/lib/epitaph/peer varlink denied && echo denied')" denied

systemctl start systemd-oomd.service

first=$(head -n 1 /run/oom-events)
case "$first" in
    *'{"mode":"kill","path":"/watched.slice","property":"ManagedOOMSwap"}'*'{"mode":"kill","path":"/watched.slice","property":"ManagedOOMMemoryPressure","limit":2576980377,"duration":20000000}'*'{"mode":"kill","path":"/watched.slice","property":"OOMRules","rules":["rule-a","rule-b"]}'*) ;;
    *) fail "initial ManagedOOM snapshot missing watched slice: $first" ;;
esac

# Starting and stopping a unit with ManagedOOMSwap=kill streams updates.
systemctl start oom-worker.service
until_ grep -Fq '{"mode":"kill","path":"/system.slice/oom-worker.service","property":"ManagedOOMSwap"}' /run/oom-events

systemctl stop oom-worker.service
until_ grep -Fq '{"mode":"auto","path":"/system.slice/oom-worker.service","property":"ManagedOOMSwap"}' /run/oom-events
