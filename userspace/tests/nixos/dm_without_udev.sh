# Probe: a mapped disk that was set up without udev, once udev goes through all devices.
set -u
PATH=$PATH:/run/current-system/sw/bin
crypt=$(systemctl cat mkswap-dev-vda2.service | sed -n 's/^ExecStop=\([^ ]*\) .*/\1/p' | head -n 1)
record() { udevadm info "$1" | grep -E 'DM_UDEV|DM_NAME|DEVLINKS|SYSTEMD_READY|ID_FS_USAGE' | cut -c1-150 | sed 's/^/      /'; }
echo "BOOT: the record of dm-0, and the order of the services"
record /dev/dm-0
for u in systemd-udevd-kernel.socket systemd-udevd-control.socket systemd-udevd.service systemd-udev-trigger.service mkswap-dev-vda2.service 'dev-mapper-dev\x2dvda2.swap' 'dev-mapper-dev\x2dvda2.device'; do
    echo "      $u: from $(systemctl show -P InactiveExitTimestampMonotonic "$u") to $(systemctl show -P ActiveEnterTimestampMonotonic "$u")"
done
systemctl stop 'dev-mapper-dev\x2dvda2.swap' mkswap-dev-vda2.service
udevadm settle
mkdir -p /run/systemd/system /srv/probe
printf '[Swap]\nWhat=/dev/mapper/probe\n' > /run/systemd/system/dev-mapper-probe.swap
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
now() {
    echo "   $1: link $([ -e /dev/mapper/probe ] && echo there || echo GONE), device $(systemctl show -P ActiveState dev-mapper-probe.device), swap $(systemctl show -P ActiveState dev-mapper-probe.swap)/$(grep -c '^/dev/dm-0' /proc/swaps), mount $(systemctl show -P ActiveState srv-probe.mount)/$(findmnt -n /srv/probe > /dev/null && echo mounted || echo unmounted)"
}
try() {
    kind=$1 off=$2
    echo "$kind, set up $([ -z "$off" ] && echo with || echo WITHOUT) udev"
    udevs='systemd-udevd.service systemd-udevd-kernel.socket systemd-udevd-control.socket systemd-udevd-varlink.socket'
    if [ -n "$off" ]; then
        systemctl stop $udevs
        rm -f /run/udev/control
        export DM_DISABLE_UDEV=1
    fi
    "$crypt" plainOpen -c aes-xts-plain64 -d /dev/urandom /dev/vda2 probe || return
    unset DM_DISABLE_UDEV
    if [ "$kind" = swap ]; then
        mkswap /dev/mapper/probe > /dev/null 2>&1; unit=dev-mapper-probe.swap
    else
        mkfs.ext4 -q /dev/mapper/probe; unit=srv-probe.mount
    fi
    if [ -n "$off" ]; then systemctl start systemd-udevd-kernel.socket systemd-udevd-control.socket systemd-udevd-varlink.socket systemd-udevd.service; fi
    udevadm trigger --settle /dev/dm-0
    timeout 5 systemctl start $unit || echo "   $unit did not start"
    now "started"
    record /dev/dm-0
    since=$(date '+%Y-%m-%d %H:%M:%S.%6N')
    udevadm trigger --settle --action=add /dev/dm-0
    sleep 1
    now "after the coldplug"
    record /dev/dm-0
    journalctl --since "$since" --no-pager -o short-monotonic -u $unit | cut -c1-170 | tail -n 40 | sed 's/^/      /'
    udevadm trigger --settle /dev/dm-0
    sleep 0.5
    now "after a change"
    timeout 5 systemctl stop $unit systemd-fsck@dev-mapper-probe.service
    swapoff /dev/dm-0 2> /dev/null; umount /srv/probe 2> /dev/null
    udevadm settle
    "$crypt" close probe
    [ ! -e /dev/mapper/probe ] || dmsetup mknodes
    systemctl reset-failed $unit 2> /dev/null
    udevadm settle
}
try swap ""
try swap off
try mount ""
try mount off
exit 1
