# The monitor types at the local login prompt of the isolated test guest.
set -eu
[ ! -e /proc/modules ] || exit 77
export PATH=/run/current-system/sw/bin:$PATH
if [ "$(cat /proc/1/comm)" = systemd ]; then
    systemctl start getty@tty1.service getty@tty2.service
else
    for n in 1 2 3 4 5 6; do systemctl is-active "getty@tty$n.service"; done
fi
printf 'visitor:keyboard\n' | chpasswd
trap 'passwd -l visitor' EXIT
echo "vt-test login" > /dev/console
while [ ! -e /tmp/vt ]; do sleep 0.1; done
test "$(stat -c %u /tmp/vt)" = 1000
test "$(cat /sys/class/tty/tty0/active)" = tty1
