# systemd-analyze reads the times of the boot from either manager.
set -eu
export LC_ALL=C SYSTEMD_PAGER= SYSTEMD_COLORS=0
export PATH=/run/current-system/sw/bin:$PATH
fail() {
    echo "$*"
    exit 1
}
moment() {
    busctl get-property org.freedesktop.systemd1 /org/freedesktop/systemd1 \
        org.freedesktop.systemd1.Manager "$1" | cut -d' ' -f2
}

# The tests run in the start job of their own unit, which the boot waits for.
# Without the job the boot is over, and the unit goes on.
before=$(moment FinishTimestampMonotonic)
if [ "$before" = 0 ]; then
    systemd-analyze time > /tmp/times 2>&1 && fail "finished early: $(cat /tmp/times)"
    grep -q 'not yet finished' /tmp/times
    job=$(busctl get-property org.freedesktop.systemd1 \
        /org/freedesktop/systemd1/unit/tests_2eservice org.freedesktop.systemd1.Unit Job |
        cut -d' ' -f2)
    [ "$job" != 0 ] || fail "no job of the tests: $(systemctl list-jobs)"
    busctl call org.freedesktop.systemd1 "/org/freedesktop/systemd1/job/$job" \
        org.freedesktop.systemd1.Job Cancel
fi
for _ in $(seq 100); do
    finish=$(moment FinishTimestampMonotonic)
    [ "$finish" = 0 ] || break
    sleep 0.1
done
[ "$finish" != 0 ] || fail "still jobs: $(systemctl list-jobs)"

# The kernel comes first, then PID 1, which is there before its generators.
userspace=$(moment UserspaceTimestampMonotonic)
generators=$(moment GeneratorsStartTimestampMonotonic)
generated=$(moment GeneratorsFinishTimestampMonotonic)
up=$(systemctl show -P ActiveEnterTimestampMonotonic multi-user.target)
order="$userspace $generators $generated $up $finish"
[ "$(moment KernelTimestampMonotonic)" = 0 ] || fail "the kernel did not start at 0"
[ "$userspace" -gt 0 ] && [ "$userspace" -le "$generators" ] &&
    [ "$generators" -le "$generated" ] && [ "$generated" -le "$up" ] &&
    [ "$up" -le "$finish" ] || fail "out of order: $order"
# Both clocks agree on when that was, within what setting one of them moves it.
now=$(($(date +%s) - $(cut -d. -f1 /proc/uptime)))
kernel=$(($(moment KernelTimestamp) / 1000000))
[ $((now - kernel)) -le 5 ] && [ $((kernel - now)) -le 5 ] ||
    fail "the kernel started at $kernel, not at $now"
# Nobody measured these here.
for name in Firmware Loader ShutdownStart PreviousShutdownStart; do
    [ "$(moment ${name}TimestampMonotonic)" = 0 ] || fail "$name has a time"
done

systemd-analyze time | tee /tmp/times
grep -Eq '^Startup finished in .*\(kernel\) \+ .*\(userspace\) = ' /tmp/times
grep -q '^multi-user.target reached after .* in userspace' /tmp/times
systemd-analyze blame > /tmp/blame
head -n 3 /tmp/blame
grep -Eq '[0-9]+m?s sshd\.service$|[0-9]+m?s nginx\.service$' /tmp/blame || fail "$(cat /tmp/blame)"
systemd-analyze critical-chain | tee /tmp/chain
grep -Eq '^multi-user.target @' /tmp/chain
# Which units wait for which is the configuration's choice, and there is one
# below the other down to the filesystems.
grep -Eq 'local-fs.target @|sysinit.target @' /tmp/chain
# The boot ends once.
systemd-run --quiet --wait --collect true
[ "$(moment FinishTimestampMonotonic)" = "$finish" ] || fail "the boot ended twice"
