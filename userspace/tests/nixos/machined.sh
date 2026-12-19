# The broker starts machined on demand. Its unit has BusName and no Type.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
machinectl list --no-pager

# The client can get its reply before PID 1 sees the change of bus owner
# that makes a Type=dbus service active.
i=0
while :; do
    state=$(systemctl show systemd-machined -p Type -p ActiveState -p BusName)
    echo "$state" | grep -x ActiveState=active && break
    i=$((i + 1))
    [ "$i" -lt 50 ] || { echo "$state"; exit 1; }
    sleep 0.1
done
echo "$state" | grep -x Type=dbus
echo "$state" | grep -Fx BusName=org.freedesktop.machine1

# An unknown machine gives a negative answer without waiting for activation.
[ -e /run/current-system/sw/lib/libnss_mymachines.so.2 ]
result=0
timeout 2 getent -s mymachines hosts no-such-machine || result=$?
[ "$result" = 2 ]
