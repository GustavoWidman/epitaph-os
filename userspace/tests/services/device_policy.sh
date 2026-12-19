# Enforce DevicePolicy= and DeviceAllow= through cgroup device BPF programs.
. /usr/lib/epitaph/lib

# Provide a block device node when the initramfs boot has no attached disk.
disk=/dev/vda
made_disk=0
if [ ! -b "$disk" ]; then
    disk=/dev/test-disk
    mknod "$disk" b 8 0
    made_disk=1
fi
cleanup() {
    [ "$made_disk" = 1 ] && rm -f "$disk"
    rm -f /run/dev-before /run/dev-after /run/dev-after2 /run/reload-dev.sh \
        /run/dev-ready /run/dev-go /run/dev-go2 /run/dev-done /run/dev-done2 \
        /run/systemd/system/reload-dev.service /run/systemd/system/pts-dev.service
}
trap cleanup EXIT

# DevicePolicy=closed alone denies /dev/kmsg and disk devices while allowing /dev/null.
[ -c /dev/kmsg ] || fail "/dev/kmsg missing"
got=$(as_service "DevicePolicy=closed" "probe openrw:/dev/null openrw:/dev/kmsg open:$disk")
same "closed denies kmsg and disk" "$got" "ok EPERM EPERM"
property try.service SettingsNotApplied ""

# DevicePolicy=closed with DeviceAllow=/dev/kmsg rw allows /dev/null
# and /dev/kmsg, while blocking disk devices with EPERM.
got=$(as_service "DevicePolicy=closed
DeviceAllow=/dev/kmsg rw" "probe openrw:/dev/null openrw:/dev/kmsg open:$disk")
same "closed + kmsg" "$got" "ok ok EPERM"
property try.service SettingsNotApplied ""

# DevicePolicy=strict denies even /dev/null. StandardInput=data avoids opening
# /dev/null while setting up standard input inside the unit's cgroup.
got=$(as_service "StandardInput=data
DevicePolicy=strict" "probe open:/dev/null openw:/dev/null")
same "strict denies /dev/null" "$got" "EPERM EPERM"
property try.service SettingsNotApplied ""

# char-mem resolves via /proc/devices on both kernels.
got=$(as_service "StandardInput=data
DevicePolicy=strict
DeviceAllow=char-mem r" "probe open:/dev/null openw:/dev/null open:/dev/zero open:/dev/tty")
same "char-mem read-only" "$got" "ok EPERM ok EPERM"
property try.service SettingsNotApplied ""

# char-pts allows pseudo-terminal slaves via /proc/devices.
got=$(as_service "StandardInput=data
DevicePolicy=strict
DeviceAllow=/dev/ptmx rw" "probe pty open:/dev/null")
same "strict + ptmx without char-pts" "$got" "EPERM EPERM"

cat > /run/systemd/system/pts-dev.service <<'UNIT'
[Service]
Type=oneshot
RemainAfterExit=yes
StandardInput=data
StandardOutput=truncate:/run/said
DevicePolicy=strict
DeviceAllow=/dev/ptmx rw
DeviceAllow=char-pts rw
ExecStart=/usr/lib/epitaph/probe pty open:/dev/null
UNIT
: > /run/said
systemctl daemon-reload
systemctl start pts-dev.service || {
    systemctl status pts-dev.service
    journalctl -u pts-dev.service --no-pager
    fail "pts-dev.service did not start"
}
same "char-pts rule" "$(cat /run/said)" "ok EPERM"
property pts-dev.service SettingsNotApplied ""
systemctl stop pts-dev.service

# Reloading changes the attached BPF program in place without piling up old rules.
cat > /run/reload-dev.sh <<'SCRIPT'
/usr/lib/epitaph/probe open:/dev/null open:/dev/zero > /run/dev-before
touch /run/dev-ready
while [ ! -f /run/dev-go ]; do sleep 0.01; done
/usr/lib/epitaph/probe open:/dev/null open:/dev/zero > /run/dev-after
touch /run/dev-done
while [ ! -f /run/dev-go2 ]; do sleep 0.01; done
/usr/lib/epitaph/probe open:/dev/null open:/dev/zero > /run/dev-after2
touch /run/dev-done2
SCRIPT
cat > /run/systemd/system/reload-dev.service <<'UNIT'
[Service]
StandardInput=data
DevicePolicy=strict
DeviceAllow=/dev/null r
ExecStart=/bin/sh /run/reload-dev.sh
UNIT
systemctl daemon-reload
systemctl start reload-dev.service || fail "reload-dev.service did not start"
until_ test -f /run/dev-ready
same "before reload" "$(cat /run/dev-before)" "ok EPERM"

sed -i 's|DeviceAllow=/dev/null r|DeviceAllow=/dev/zero r|' /run/systemd/system/reload-dev.service
systemctl daemon-reload
touch /run/dev-go
until_ test -f /run/dev-done
same "after reload to /dev/zero" "$(cat /run/dev-after)" "EPERM ok"

sed -i 's|DevicePolicy=strict|DevicePolicy=auto|; s|DeviceAllow=/dev/zero r|DeviceAllow=|' \
    /run/systemd/system/reload-dev.service
systemctl daemon-reload
touch /run/dev-go2
until_ test -f /run/dev-done2
same "after reload to auto" "$(cat /run/dev-after2)" "ok ok"
systemctl stop reload-dev.service
