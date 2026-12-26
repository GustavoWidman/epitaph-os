# Probe: what happens to idle mounts with a check when udev looks at their disks again.
set -u
PATH=$PATH:/run/current-system/sw/bin
crypt=$(systemctl cat mkswap-dev-vda2.service | sed -n 's/^ExecStop=\([^ ]*\) .*/\1/p' | head -n 1)
[ -x "$crypt" ] || { echo "no cryptsetup: $crypt"; exit 1; }
systemctl stop 'dev-mapper-dev\x2dvda2.swap' mkswap-dev-vda2.service
"$crypt" plainOpen -c aes-xts-plain64 -d /dev/urandom /dev/vda2 probe || exit 1
mkfs.ext4 -q /dev/mapper/probe || exit 1
udevadm settle
mkdir -p /run/systemd/system /srv/probe
cat > /run/systemd/system/srv-probe.mount <<'U'
[Unit]
Requires=systemd-fsck@dev-mapper-probe.service
After=systemd-fsck@dev-mapper-probe.service
[Mount]
What=/dev/mapper/probe
Where=/srv/probe
Type=ext4
U
systemctl daemon-reload
plain=$(findmnt -no SOURCE /boot)
udevadm monitor --kernel --udev --property --subsystem-match=block > /tmp/monitor 2>&1 &
monitor=$!
up() {
    systemctl start srv-probe.mount boot.mount
    findmnt /srv/probe > /dev/null && findmnt /boot > /dev/null || { echo "$1: NOT MOUNTED to begin with"; systemctl status --no-pager srv-probe.mount boot.mount | head -n 20; }
}
state() { echo "$(systemctl show -P ActiveState "$1")/$(findmnt -n "$2" > /dev/null && echo mounted || echo UNMOUNTED)"; }
round() {
    what=$1; shift
    up "$what"
    echo "STEP $what" >> /tmp/monitor
    "$@" > /tmp/out 2>&1; code=$?
    udevadm settle --timeout=10
    sleep 0.3
    echo "$what: code $code, dm $(state srv-probe.mount /srv/probe) plain $(state boot.mount /boot) check $(systemctl show -P ActiveState systemd-fsck@dev-mapper-probe.service) device $(systemctl show -P ActiveState dev-mapper-probe.device)"
    [ $code = 0 ] || tail -n 2 /tmp/out
}
touched() { for d in /dev/mapper/probe "$plain"; do dd if=/dev/null of="$d" count=0 conv=notrunc status=none; done; }
again() { dmsetup suspend probe && dmsetup resume probe; }
table() { dmsetup table --showkeys probe > /tmp/table && dmsetup reload probe /tmp/table && dmsetup suspend probe && dmsetup resume probe; }
reread() { blockdev --rereadpt "/dev/$(lsblk -no PKNAME "$plain")"; }
partx_() { partx -u "/dev/$(lsblk -no PKNAME "$plain")"; }
all_add() { udevadm trigger --type=all --action=add; }
reloaded() { udevadm control --reload && udevadm trigger --subsystem-match=block; }
round change udevadm trigger --action=change /dev/mapper/probe "$plain"
round add udevadm trigger --action=add /dev/mapper/probe "$plain"
round all_add all_add
round touched touched
round control_reload reloaded
round udevd_restart systemctl restart systemd-udevd.service
round udev_trigger systemctl restart systemd-udev-trigger.service
round suspend_resume again
round new_table table
round crypt_resize "$crypt" resize probe --size 20000
round reread_table reread
round partx partx_
round daemon_reload systemctl daemon-reload
round daemon_reexec systemctl daemon-reexec
round switch /run/current-system/bin/switch-to-configuration test
kill $monitor
awk '
function out() { if (dm) print substr(line, 1, 900); line=""; dm=0 }
/^STEP/ { out(); print; next }
/^(KERNEL|UDEV) *\[/ { out(); line=$0; dm=($0 ~ /dm-|vdb|vdc/); next }
/^(SEQNUM|DISK_RO|DISK_MEDIA_CHANGE|RESIZE|DM_NAME|DM_COOKIE|DM_SUSPENDED|DM_UDEV_PRIMARY_SOURCE_FLAG|DM_UDEV_DISABLE_[A-Z_]*|DEVLINKS|SYSTEMD_READY|ID_FS_USAGE|ID_FS_TYPE|CURRENT_TAGS)=/ { line=line " " $0; next }
END { out() }' /tmp/monitor
exit 1
