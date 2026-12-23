# Patterns in the verbs that start and stop units, and in `reset-failed`, with
# either manager: they stand for the loaded units that `list-units` shows.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
units=/run/systemd/system
bin=/run/current-system/sw/bin
fail() {
    echo "$*"
    exit 1
}
same() { [ "$2" = "$3" ] || fail "$1: '$2' is not '$3'"; }
states() {
    for name in run idle bad; do
        printf '%s=%s ' $name "$(systemctl show -P ActiveState pat-$name.service)"
    done
}
trap 'systemctl stop pat-keeper.service pat-run.service pat-idle.service || true
    systemctl reset-failed pat-bad.service || true
    rm -f $units/pat-*
    systemctl daemon-reload' EXIT
mkdir -p $units
printf '[Service]\nExecStart=%s/sleep 600\n' $bin > $units/pat-run.service
printf '[Service]\nExecStart=%s/sleep 600\n' $bin > $units/pat-idle.service
printf '[Service]\nType=oneshot\nExecStart=%s/false\n' $bin > $units/pat-bad.service
# It keeps the unit that rests loaded.
printf '[Unit]\nAfter=pat-idle.service\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=%s/true\n' \
    $bin > $units/pat-keeper.service
systemctl daemon-reload
systemctl start pat-keeper.service pat-run.service
! systemctl start pat-bad.service 2> /dev/null || fail "pat-bad started"
same "at first" "$(states)" "run=active idle=inactive bad=failed "

# One that rests is not listed, so a pattern does not stand for it.
pid=$(systemctl show -P MainPID pat-run.service)
systemctl restart 'pat-[ir]*'
same "after restart" "$(states)" "run=active idle=inactive bad=failed "
[ "$(systemctl show -P MainPID pat-run.service)" != "$pid" ] || fail "not restarted"
systemctl start --quiet 'pat-i*'
same "start" "$(states)" "run=active idle=inactive bad=failed "
systemctl start --quiet --all 'pat-i*'
same "start --all" "$(states)" "run=active idle=active bad=failed "

# A pattern that matches nothing asks for nothing.
systemctl stop 'none-*'
systemctl reset-failed 'none-*'
same "nothing matched" "$(states)" "run=active idle=active bad=failed "

systemctl stop 'pat-idle*' pat-run
same "stop" "$(states)" "run=inactive idle=inactive bad=failed "
systemctl reset-failed 'pat-*'
same "reset-failed" "$(states)" "run=inactive idle=inactive bad=inactive "
