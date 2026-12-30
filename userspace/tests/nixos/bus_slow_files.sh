# A call about unit files on a disk that does not answer waits, and the
# manager serves everybody else meanwhile.
set -eu
export PATH=/run/current-system/sw/bin:$PATH LC_ALL=C
if [ "$(cat /etc/test-suite)" != nixos ]; then
    echo "systemd itself waits for the disk"
    exit 77
fi
# Nobody else makes the nodes here.
export DM_DISABLE_UDEV=1
directory=/run/systemd/system.attached
unit=asked-slow.service
waits=/run/systemd/system/asked-waits.service
fail() {
    echo "$*"
    exit 1
}
same() { [ "$2" = "$3" ] || fail "$1: '$2' is not '$3'"; }
state() {
    busctl call --timeout=60 org.freedesktop.systemd1 /org/freedesktop/systemd1 \
        org.freedesktop.systemd1.Manager GetUnitFileState s "$1" 2>&1
}
# How long the manager has run, in hundredths of a second.
spent() { cut -d')' -f2 /proc/1/stat | { read -r _ _ _ _ _ _ _ _ _ _ _ user system _; echo $((user + system)); }; }
helpers() { pgrep -c -P 1 -x "$(cat /proc/1/comm)" || true; }
disk=
client=
# udev reads the disk once it is resumed, and nobody can remove it meanwhile.
trap '[ -z "$client" ] || kill $client 2> /dev/null || true
    dmsetup resume asked-slow 2> /dev/null || true
    wait
    umount $directory 2> /dev/null || true
    udevadm settle || true
    dmsetup remove --retry asked-slow 2> /dev/null || true
    [ -z "$disk" ] || losetup -d "$disk"
    systemctl stop asked-waits.service 2> /dev/null || true
    systemctl reset-failed asked-waits.service 2> /dev/null || true
    rm -f /tmp/asked-slow* $waits
    systemctl daemon-reload' EXIT

truncate -s 16M /tmp/asked-slow.img
disk=$(losetup --find --show /tmp/asked-slow.img)
dmsetup create asked-slow --table "0 32768 linear $disk 0"
mkfs.ext4 -q -F /dev/mapper/asked-slow
mkdir -p $directory
mount /dev/mapper/asked-slow $directory
printf '[Service]\nExecStart=/true\n' > $directory/$unit
mkdir -p /run/systemd/system
printf '[Service]\nType=oneshot\nExecStart=/run/current-system/sw/bin/sleep infinity\n' > $waits
sync
udevadm settle
systemctl daemon-reload
same "the state" "$(state $unit)" 's "static"'
# The manager knows the directory again, and the file is not in memory.
systemctl show -P UnitFileState nginx.service > /dev/null
# This client is connected to the manager when the call starts.
systemctl start asked-waits.service &
client=$!
until [ "$(systemctl show -P ActiveState asked-waits.service)" = activating ]; do sleep 0.1; done
echo 3 > /proc/sys/vm/drop_caches
dmsetup suspend asked-slow
idle=$(helpers)

state $unit > /tmp/asked-slow.first &
first=$!
# The manager has a child at work on the call before the next one comes.
until [ "$(helpers)" -gt "$idle" ]; do sleep 0.1; done
state nginx.service > /tmp/asked-slow.second &
second=$!
sleep 1
for _ in 1 2 3; do
    same "a property" "$(timeout 5 systemctl show -P ActiveState nginx.service)" active
    timeout 5 systemctl restart nginx.service || fail "a unit cannot be restarted"
done
kill -0 $first 2> /dev/null || fail "the disk answers: $(cat /tmp/asked-slow.first)"
# The manager is done with a client that leaves.
kill $client
wait $client 2> /dev/null || true
client=
before=$(spent)
sleep 2
busy=$(($(spent) - before))
[ $busy -lt 100 ] || fail "the manager ran for $busy hundredths of 2 seconds"
kill -0 $first 2> /dev/null || fail "the disk answers: $(cat /tmp/asked-slow.first)"
# The calls about unit files keep their order.
kill -0 $second 2> /dev/null || fail "the next call went first: $(cat /tmp/asked-slow.second)"

dmsetup resume asked-slow
wait $first || fail "the call fails: $(cat /tmp/asked-slow.first)"
wait $second || fail "the next call fails: $(cat /tmp/asked-slow.second)"
same "the state in the end" "$(cat /tmp/asked-slow.first)" 's "static"'
