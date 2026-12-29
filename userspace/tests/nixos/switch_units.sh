# Switch to a generation that changes, adds and removes units and file
# systems, and compare what is run for each service, under Epitaph's manager
# and under systemd. The name sorts after nixos::switch_scripts_back, which
# leaves the booted generation. nixos::switch_units_back switches back.
set -eu
export LC_ALL=C PATH=/run/current-system/sw/bin:$PATH
sh /etc/test-end-logins
fail() {
    echo "$*"
    cat /run/switch-output /run/switch-log
    exit 1
}
show() { systemctl show -P "$1" "$2"; }
# mounted <name>: the device and the size of the file system there.
mounted() { sed -n "s|^\([^ ]*\) /run/switch/$1 tmpfs .*\(size=[0-9a-z]*\).*|\1 \2|p" /proc/mounts; }

: > /run/switch-output
rm -f /run/switch-log
original=$(readlink -e /run/current-system)
next=$(readlink -e "$original/specialisation/units-change")
systemctl start switch-kept switch-stopped switch-restarted switch-reloaded switch-same \
    switch-removed switch-socketed.socket switch-socketed.service switch-timed.timer \
    run-switch-remounted.mount run-switch-replaced.mount run-switch-removed.mount \
    run-switch-visited.automount
touch /run/switch/remounted/file /run/switch/replaced/file /run/switch/visited/file
[ -n "$(mounted visited)" ] || fail "the visit does not mount it"
processes() {
    for unit in switch-kept switch-reloaded switch-same; do
        echo "$unit $(show MainPID $unit) $(show InvocationID $unit)"
    done
}
processes > /run/switch-processes
rm /run/switch-log

# One of the new units fails, which the switch says at its end.
status=0
"$next/bin/switch-to-configuration" test > /run/switch-output 2>&1 || status=$?
[ $status = 4 ] || fail "the switch ends with $status"
grep -q '^warning: the following units failed: switch-failing.service$' /run/switch-output ||
    fail "it does not name the unit that fails"
grep '^the following new units were started: ' /run/switch-output | grep -q 'switch-added.service' ||
    fail "it does not name the unit that is new"

# A stop that comes before the change is one of the old unit, and a restart
# after it one of the new.
sort /run/switch-log | diff - /dev/fd/3 3<< END || fail "other commands were run"
first switch-removed stops
first switch-socketed stops
first switch-stopped stops
second switch-added starts
second switch-reloaded reloads
second switch-restarted starts
second switch-restarted stops
second switch-stopped starts
END
processes | diff /run/switch-processes - || fail "one was started again"
for unit in switch-kept switch-stopped switch-restarted switch-reloaded switch-same switch-added \
    switch-socketed.socket switch-timed.timer; do
    [ "$(show ActiveState $unit)" = active ] || fail "$unit is $(show ActiveState $unit)"
done
[ "$(show Environment switch-kept)" = "$(show Environment switch-stopped)" ] ||
    fail "the manager has the old unit of the service that goes on"
[ "$(show ActiveState switch-removed)" = inactive ] || fail "the removed service runs"
[ "$(show LoadState switch-removed)" != loaded ] || fail "the removed service is still loaded"
[ "$(show ActiveState switch-failing)" = failed ] || fail "it has not failed"
case $(show TimersCalendar switch-timed.timer) in
    *04:00:00*) ;;
    *) fail "the timer has its old time: $(show TimersCalendar switch-timed.timer)" ;;
esac
case $(show NextElapseUSecRealtime switch-timed.timer) in
    *04:00:00*) ;;
    *) fail "the timer waits for $(show NextElapseUSecRealtime switch-timed.timer)" ;;
esac

# The service of the socket waits for somebody to come.
[ "$(show ActiveState switch-socketed)" = inactive ] || fail "nobody came for it"
bash -c 'exec 3<> /dev/tcp/127.0.0.1/7791' || fail "nobody listens"
until [ "$(show ActiveState switch-socketed)" = active ]; do sleep 0.1; done
grep -qx 'second switch-socketed starts' /run/switch-log || fail "it runs as before"

[ "$(mounted remounted)" = "one size=2048k" ] || fail "remounted: $(mounted remounted)"
[ -e /run/switch/remounted/file ] || fail "it lost its files"
[ "$(mounted replaced)" = "two size=1024k" ] || fail "replaced: $(mounted replaced)"
[ ! -e /run/switch/replaced/file ] || fail "it has the files of the other"
[ "$(mounted added)" = "two size=1024k" ] || fail "added: $(mounted added)"
if grep -E ' /run/switch/(removed|visited) ' /proc/mounts; then fail "it is still mounted"; fi
