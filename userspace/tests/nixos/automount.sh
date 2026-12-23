# An automount of a file system in fstab, from the first visit to its end.
set -eu
PATH=$PATH:/run/current-system/sw/bin
at=/run/visited
unit=run-visited
show() { systemctl show -P "$1" "$2"; }
told() {
    echo "$*"
    systemctl status --no-pager $unit.automount $unit.mount || true
    grep " $at " /proc/self/mountinfo || true
    exit 1
}
mounted() { grep -q " $at tmpfs " /proc/mounts; }

cp /etc/fstab /run/fstab
echo "tmpfs $at tmpfs x-systemd.automount,x-systemd.idle-timeout=1,mode=0755 0 0" >> /run/fstab
mount --bind /run/fstab /etc/fstab
finish() {
    systemctl stop $unit.automount || true
    umount /etc/fstab
    systemctl daemon-reload
}
trap finish EXIT
systemctl daemon-reload
systemctl start $unit.automount || told "it does not start"
[ "$(show SubState $unit.automount)" = waiting ] || told "it does not wait"
[ "$(show TimeoutIdleUSec $unit.automount)" = 1s ] || told "it stays for good"
stat $at > /dev/null
if mounted; then told "a look from outside mounts it"; fi

# The mounts of a service leave it as it is. systemd goes there itself for a
# service that names it, as in ReadWritePaths=.
systemd-run --quiet --wait -p ProtectSystem=strict -p PrivateTmp=yes \
    "$(command -v true)" || told "a service with mounts of its own fails"
if mounted; then told "a service that does not go there mounts it"; fi

# Several come at once, from sessions and from a service.
for visitor in 1 2 3 4; do
    touch "$at/$visitor" &
done
systemd-run --quiet --wait -p WorkingDirectory=$at "$(command -v touch)" service || told "a service fails in it"
wait
[ "$(ls $at | wc -l)" = 5 ] || told "not all got the same mount: $(ls $at)"
[ "$(show SubState $unit.automount)" = running ] || told "it does not run"
[ "$(show ActiveState $unit.mount)" = active ] || told "its mount is not active"

# It stays while somebody is in it, also behind a mount namespace of a service.
sleep 4 < $at/1 &
systemd-run --quiet --unit=visitor -p PrivateTmp=yes -p WorkingDirectory=$at \
    "$(command -v sleep)" 6
sleep 3
mounted || told "it goes while a file is open"
wait
mounted || told "it goes while a service is in it"
systemctl stop visitor.service
until [ "$(show ActiveState $unit.mount)" = inactive ]; do sleep 0.1; done
if mounted; then told "it is left"; fi
[ "$(show SubState $unit.automount)" = waiting ] || told "it does not wait again"
[ -z "$(ls $at)" ] || told "the next visit finds the old files"
mounted || told "the next visit does not mount it"

systemctl stop $unit.automount
if grep -q " $at " /proc/mounts; then told "a stop leaves something"; fi
