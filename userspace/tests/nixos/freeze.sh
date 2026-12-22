# `systemctl freeze` and `thaw` stop and resume what a unit or a slice runs,
# with either manager.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
units=/run/systemd/system
fail() {
    echo "$*"
    exit 1
}
same() { [ "$2" = "$3" ] || fail "$1: '$2' is not '$3'"; }
show() { systemctl show -P "$1" "$2"; }
refused() {
    text=$1
    shift
    systemctl "$@" > /tmp/freeze-said 2>&1 && fail "$* went well"
    grep -Fq "$text" /tmp/freeze-said || fail "$*: $(cat /tmp/freeze-said)"
}
count() { cat /run/iced; }
runs() {
    before=$(count)
    for _ in $(seq 50); do
        [ "$(count)" = "$before" ] || return 0
        sleep 0.1
    done
    fail "$1: it does not run"
}
stands() {
    before=$(count)
    sleep 0.5
    same "$1: it runs on" "$(count)" "$before"
}
trap 'systemctl thaw iced.slice iced.service || true
    systemctl stop iced.service iced-other.service iced.socket iced.slice || true
    rm -rf $units/iced* /run/iced
    systemctl daemon-reload' EXIT
mkdir -p $units
cat > $units/iced.sh <<'SCRIPT'
PATH=/run/current-system/sw/bin
n=0
echo $n > /run/iced
systemd-notify --ready
while :; do
    echo $((n += 1)) > /run/iced
    systemd-notify WATCHDOG=1
    sleep 0.1
done
SCRIPT
cat > $units/iced.service <<UNIT
[Service]
Slice=iced.slice
Type=notify
NotifyAccess=all
WatchdogSec=2
ExecStart=/run/current-system/sw/bin/bash $units/iced.sh
UNIT
printf '[Service]\nSlice=iced.slice\nExecStart=/run/current-system/sw/bin/sleep 600\n' \
    > $units/iced-other.service
printf '[Socket]\nListenStream=/run/iced.socket\n' > $units/iced.socket
printf '[Service]\nExecStart=/run/current-system/sw/bin/true\n' > $units/iced@.service
systemctl daemon-reload
systemctl start iced.service iced.socket

same "a service" "$(show CanFreeze iced.service)" yes
same "its slice" "$(show CanFreeze iced.slice)" yes
same "a socket" "$(show CanFreeze iced.socket)" no
same "a slice with sockets" "$(show CanFreeze system.slice)" no
refused "does not support freeze/thaw" freeze iced.socket
refused "Unit is not active" freeze iced-other.service

systemctl freeze iced.service
same "a frozen service" "$(show FreezerState iced.service)" frozen
same "its group" "$(cat /sys/fs/cgroup/iced.slice/iced.service/cgroup.freeze)" 1
systemctl status iced.service | grep -Fq "active (running) (frozen)" ||
    fail "$(systemctl status iced.service)"
stands "frozen"
systemctl freeze iced.service
refused "frozen" stop iced.service
refused "frozen" restart iced.service
systemctl start iced.service
# Longer than its watchdog gives it.
sleep 3
same "still up" "$(show ActiveState iced.service)" active
systemctl thaw iced.service
same "a thawed service" "$(show FreezerState iced.service)" running
runs "thawed"
sleep 1
same "after its watchdog's time" "$(show ActiveState iced.service)" active
systemctl thaw iced.service

systemctl freeze iced.slice
same "a frozen slice" "$(show FreezerState iced.slice)" frozen
same "what is in it" "$(show FreezerState iced.service)" frozen-by-parent
stands "with its slice"
refused "Unit is frozen by a parent slice" thaw iced.service
refused "frozen" start iced-other.service
same "what was not started" "$(show ActiveState iced-other.service)" inactive
systemctl thaw iced.slice
same "the slice thawed" "$(show FreezerState iced.service)" running
runs "the slice thawed"
systemctl start iced-other.service

systemctl freeze iced.service
systemctl kill -s KILL iced.service
for _ in $(seq 50); do
    [ "$(show ActiveState iced.service)" = failed ] && break
    sleep 0.1
done
same "one that is killed while frozen" "$(show ActiveState iced.service)" failed
systemctl reset-failed iced.service
if [ "$(cat /proc/1/comm)" = systemd ]; then
    # systemd leaves it frozen, and no thaw reaches a unit that is down.
    refused "frozen" start iced.service
    exit 0
fi
systemctl start iced.service
same "started again" "$(show FreezerState iced.service)" running
runs "started again"
