# Switch back from the generation nixos::switch_units activated, and leave
# nothing of its units.
set -eu
export LC_ALL=C PATH=/run/current-system/sw/bin:$PATH
fail() {
    echo "$*"
    cat /run/switch-output /run/switch-log
    exit 1
}
original=$(readlink -e /run/booted-system)
test "$(readlink -e /run/current-system)" = "$(readlink -e "$original/specialisation/units-change")"
rm /run/switch-log
"$original/bin/switch-to-configuration" test > /run/switch-output 2>&1 || fail "the switch fails"
sort /run/switch-log | diff - /dev/fd/3 3<< END || fail "other commands were run"
first switch-reloaded reloads
first switch-restarted starts
first switch-restarted stops
first switch-stopped starts
second switch-added stops
second switch-socketed stops
second switch-stopped stops
END
grep -q '^one /run/switch/remounted tmpfs .*size=1024k' /proc/mounts || fail "it is not mounted as before"
grep -q '^one /run/switch/replaced ' /proc/mounts || fail "it is not mounted as before"
if grep ' /run/switch/added ' /proc/mounts; then fail "it is still mounted"; fi
if systemctl --failed --no-legend --plain | grep .; then fail "a unit has failed"; fi

systemctl stop switch-kept switch-stopped switch-restarted switch-reloaded switch-same \
    switch-socketed.socket switch-timed.timer run-switch-remounted.mount run-switch-replaced.mount \
    run-switch-visited.automount
rm -r /run/switch /run/switch-log /run/switch-output /run/switch-processes
