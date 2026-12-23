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

# While the system starts, a unit may have other limits than after that.
units=/run/systemd/system
limits() { (cd "/sys/fs/cgroup/$1" && cat cpu.weight cpuset.cpus memory.high memory.max memory.swap.max | paste -sd' '); }
follow() {
    for _ in $(seq 100); do
        [ "$(limits "$1")" != "$2" ] || return 0
        sleep 0.1
    done
    fail "the limits of $1: '$(limits "$1")' are not '$2'"
}
trap 'systemctl stop shutdown.target startup.service startup.slice || true
    rm -rf $units/startup.service $units/startup.slice $units/shutdown.target.d
    systemctl daemon-reload' EXIT
mkdir -p $units
cat > $units/startup.service <<UNIT
[Service]
Slice=startup.slice
ExecStart=/run/current-system/sw/bin/sleep 600
CPUWeight=200
StartupCPUWeight=300
AllowedCPUs=0
StartupAllowedCPUs=1
MemoryHigh=64M
StartupMemoryHigh=48M
MemoryMax=96M
StartupMemoryMax=80M
MemorySwapMax=16M
StartupMemorySwapMax=0
UNIT
printf '[Slice]\nCPUWeight=50\nAllowedCPUs=0-1\nStartupMemoryMax=1G\n' > $units/startup.slice
# Nothing but this test starts the target that the system goes down with alone.
mkdir -p $units/shutdown.target.d
printf '[Unit]\nRefuseManualStart=no\n' > $units/shutdown.target.d/manual.conf
systemctl daemon-reload
systemctl start startup.service

# The tests run in the start job of their own unit, which the boot waits for.
# Without the job the boot is over, and the unit goes on.
before=$(moment FinishTimestampMonotonic)
if [ "$before" = 0 ]; then
    follow startup.slice/startup.service "300 1 50331648 83886080 0"
    follow startup.slice "50 0-1 max 1073741824 max"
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
follow startup.slice/startup.service "200 0 67108864 100663296 16777216"
follow startup.slice "50 0-1 max max max"
for setting in CPUWeight=300 AllowedCPUs=0200000000000000 MemoryHigh=50331648 MemoryMax=83886080 MemorySwapMax=0; do
    said=$(systemctl show -P "Startup${setting%=*}" startup.service)
    [ "$said" = "${setting#*=}" ] || fail "Startup$setting is $said"
done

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

# The limits for the start hold for the stop of the system too. The target
# comes up here without the jobs that would end everything else.
busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 \
    org.freedesktop.systemd1.Manager StartUnit ss shutdown.target ignore-dependencies
follow startup.slice/startup.service "300 1 50331648 83886080 0"
follow startup.slice "50 0-1 max 1073741824 max"
