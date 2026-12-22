# systemd's tools and PID 1 know that they run in a virtual machine. On one
# that it takes for real hardware systemd waits with a power-off until 15
# seconds after the boot.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
systemd-detect-virt --vm

units=/run/systemd/system
trap 'rm -f $units/virtual-test.service $units/real-test.service /run/ran-on-*
    systemctl daemon-reload' EXIT
unit() {
    printf '[Unit]\nConditionVirtualization=%s\n[Service]\nType=oneshot\nExecStart=%s/touch /run/ran-on-%s\n' \
        "$2" /run/current-system/sw/bin "$1" > "$units/$1-test.service"
}
unit virtual vm
unit real '!vm'
systemctl daemon-reload
systemctl start virtual-test.service real-test.service
ran=$(cd /run && echo ran-on-*)
echo "units that ran: $ran"
[ "$ran" = ran-on-virtual ]
