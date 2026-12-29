# A machine goes down while an NFS server says nothing, with a mount that waits
# for it without an end, changes that the server does not have, and a program
# that writes more. xtask gives the shutdown its time.
. /usr/lib/epitaph/lib

for module in /lib/modules/*.ko; do
    [ ! -e "$module" ] || insmod "$module" 2> /dev/null
done
on=/run/nfs_down
if grep -qw serves /proc/cmdline; then
    exec /usr/lib/epitaph/nfs_beside $on
fi
units=/run/systemd/system
cat > /run/write.sh <<SH
exec > $on/file
echo first
: 8> $on.open
until [ -e $on.silent ]; do :; done
: 8> $on.writes
exec dd if=/dev/zero bs=64k
SH
printf '%s\n' '[Service]' 'ExecStart=/bin/sh /run/write.sh' > $units/write.service
# On Linux nothing ends a program that waits for a page on its way to the server.
mkdir -p /run/systemd/system.conf.d
printf '%s\n' '[Manager]' 'DefaultTimeoutStopSec=5' > /run/systemd/system.conf.d/short.conf
# Nobody answers `umount` there.
mkdir -p $units/run-nfs_down.mount.d
printf '%s\n' '[Mount]' 'TimeoutSec=1' > $units/run-nfs_down.mount.d/short.conf
systemctl daemon-reload
/usr/lib/epitaph/nfs_beside $on &
until_ grep -q " $on nfs4" /proc/self/mounts
until_ systemctl -q is-active run-nfs_down.mount
systemctl start write.service
until_ test -e $on.writes
is_waiting() {
    grep -Eq '^(Dirty|Writeback): *[1-9][0-9][0-9]' /proc/meminfo
}
until_ is_waiting
wait
timeout 5 systemctl daemon-reload || fail "the manager waits for the server"
timeout 5 df /run > /dev/null || fail "df of another filesystem waits for the server"
