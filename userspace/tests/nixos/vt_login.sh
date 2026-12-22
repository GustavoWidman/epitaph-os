# The monitor types at the local login prompt of the isolated test guest.
set -eu
[ ! -e /proc/modules ] || exit 77
export PATH=/run/current-system/sw/bin:$PATH
for i in $(seq 200); do
    if systemctl is-active --quiet getty@tty1.service; then break; fi
    sleep 0.05
done
systemctl is-active getty@tty1.service
printf 'visitor:keyboard\n' | chpasswd
trap 'passwd -l visitor' EXIT
echo "vt-test login" > /dev/console
while [ ! -e /tmp/vt ]; do sleep 0.1; done
test "$(stat -c %u /tmp/vt)" = 1000
test "$(cat /sys/class/tty/tty0/active)" = tty1
