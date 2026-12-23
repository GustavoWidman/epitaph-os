# What a unit that needs a service sees when the service fails once and starts
# again by itself, with either manager. With RestartMode=direct the start of
# both goes on through the restart. With the usual mode the service has failed
# in between, so what needs it is not started.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
units=/run/systemd/system
bin=/run/current-system/sw/bin
fail() {
    echo "$*"
    exit 1
}
state() {
    systemctl show -P ActiveState "$1"
}
modes='normal direct'
trap 'for mode in $modes; do
        systemctl stop again-$mode.service needs-$mode.service || true
        systemctl reset-failed again-$mode.service || true
    done
    rm -f $units/again-* $units/needs-* /run/again-*
    systemctl daemon-reload' EXIT
mkdir -p $units
for mode in $modes; do
    printf '[Service]\nType=oneshot\nRemainAfterExit=yes\nRestart=on-failure\nRestartMode=%s\nRestartSec=100ms\nExecStart=%s/sh -c "test -e /run/again-%s || { : > /run/again-%s; exit 1; }"\n' \
        $mode $bin $mode $mode > $units/again-$mode.service
    printf '[Unit]\nRequires=again-%s.service\nAfter=again-%s.service\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=%s/true\n' \
        $mode $mode $bin > $units/needs-$mode.service
done
systemctl daemon-reload
for mode in $modes; do
    shown=$(systemctl show -P RestartMode again-$mode.service)
    [ "$shown" = $mode ] || fail "RestartMode= is '$shown' instead of $mode"
done

systemctl start needs-direct.service || fail "the start did not go on: $(systemctl status again-direct.service)"
[ "$(state needs-direct.service)" = active ] || fail "needs-direct.service is $(state needs-direct.service)"
[ "$(state again-direct.service)" = active ] || fail "again-direct.service is $(state again-direct.service)"
[ "$(systemctl show -P NRestarts again-direct.service)" = 1 ] || fail "$(systemctl show again-direct.service)"

systemctl start needs-normal.service && fail "needs-normal.service started"
tries=0
until [ "$(state again-normal.service)" = active ]; do
    tries=$((tries + 1))
    [ $tries -lt 100 ] || fail "$(systemctl status again-normal.service)"
    sleep 0.1
done
[ "$(state needs-normal.service)" = inactive ] || fail "needs-normal.service is $(state needs-normal.service)"
