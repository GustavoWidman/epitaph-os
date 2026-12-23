# How often the units of OnFailure= and OnSuccess= start for a service that
# starts again by itself until its start limit ends that, with either manager.
# Each run fails or ends, and the start that the limit refuses fails too.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
units=/run/systemd/system
bin=/run/current-system/sw/bin
fail() {
    echo "$*"
    exit 1
}
modes='normal direct'
trap 'for mode in $modes; do
        for end in bad good; do
            systemctl stop $end-$mode.service || true
            systemctl reset-failed $end-$mode.service || true
        done
    done
    rm -f $units/bad-* $units/good-* $units/tell@.service /run/told-*
    systemctl daemon-reload' EXIT
mkdir -p $units
printf '[Unit]\nStartLimitIntervalSec=0\n[Service]\nType=oneshot\nExecStart=%s/sh -c "echo told >> /run/told-%%i"\n' \
    $bin > $units/tell@.service
unit() {
    printf '[Unit]\nOnFailure=tell@%s-failed.service\nOnSuccess=tell@%s-ended.service\nStartLimitBurst=3\nStartLimitIntervalSec=300\n[Service]\nExecStart=%s/sh -c "exit %s"\nRestart=always\nRestartSec=1\nRestartMode=%s\n' \
        $1 $1 $bin $2 $3 > $units/$1.service
}
for mode in $modes; do
    unit bad-$mode 1 $mode
    unit good-$mode 0 $mode
done
systemctl daemon-reload
for mode in $modes; do
    systemctl start --no-block bad-$mode.service good-$mode.service
done
told() {
    echo "$(cat /run/told-$1-failed 2> /dev/null | wc -l) $(cat /run/told-$1-ended 2> /dev/null | wc -l)"
}
# expect SERVICE FAILED ENDED: waits for the limit, then counts.
expect() {
    tries=0
    until [ "$(systemctl show -P ActiveState $1.service)" = failed ] &&
        [ "$(systemctl show -P SubState $1.service)" = failed ]; do
        tries=$((tries + 1))
        [ $tries -lt 200 ] || fail "$(systemctl status $1.service)"
        sleep 0.1
    done
    sleep 1
    result=$(systemctl show -P Result $1.service)
    [ "$(told $1)" = "$2 $3" ] ||
        fail "$1.service ($result): OnFailure= and OnSuccess= started '$(told $1)' times, not '$2 $3'"
}
expect bad-normal 4 0
expect good-normal 1 3
# A direct restart neither fails nor ends, so only the limit is told of.
expect bad-direct 1 0
expect good-direct 1 0
