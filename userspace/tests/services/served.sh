# A filesystem whose server stopped, with changes that it does not have yet,
# holds up neither the manager nor `sync`. It is left there when the machine
# goes down, which `boot::services` gives its time. So are two whose device the
# manager itself holds when their server is gone, one of them in use to the end.
. /usr/lib/epitaph/lib

[ -e /dev/fuse ] || insmod /lib/modules/*-fuse.ko || fail "no /dev/fuse"
units=/run/systemd/system
# Whoever closes the file, if only a copy of the descriptor, waits for the
# server: once that is stopped, the shell starts no program and keeps its output.
cat > /run/change.sh <<'SH'
exec > /run/$1/file
echo first
: 8> /run/$1.first
until [ -e /run/$1.stopped ]; do :; done
echo later
: 8> /run/$1.later
exec sleep 1000
SH
serve='ExecStart=/usr/lib/epitaph/served /run/%i'
printf '%s\n' '[Service]' "$serve" > $units/server@.service
for name in kept busy; do
    mkdir -p $units/server@$name.service.d $units/run-$name.mount.d
    printf '%s\n' '[Service]' 'ExecStart=' "$serve kept" 'NotifyAccess=all' \
        'FileDescriptorStoreMax=1' 'FileDescriptorStorePreserve=yes' \
        > $units/server@$name.service.d/kept.conf
    # Nobody answers `umount` there.
    printf '%s\n' '[Mount]' 'TimeoutSec=1' > $units/run-$name.mount.d/short.conf
done
# It waits for the server as it ends, on Linux even after SIGKILL.
printf '%s\n' '[Service]' 'ExecStart=/bin/sh /run/change.sh %i' 'TimeoutStopSec=1' \
    > $units/change@.service
# This one stays until all processes are ended, so the mount does too. Its own
# slice would end it.
mkdir -p $units/change@busy.service.d
printf '%s\n' '[Unit]' 'DefaultDependencies=no' '[Service]' 'Slice=-.slice' \
    > $units/change@busy.service.d/stay.conf
systemctl daemon-reload
is_mounted() {
    grep -q " /run/$1 fuse" /proc/self/mounts
}
is_stopped() {
    [ "$(cut -d ' ' -f 3 /proc/$1/stat)" = T ]
}
for name in served kept busy; do
    systemctl start server@$name
    until_ is_mounted $name
    until_ systemctl -q is-active run-$name.mount
    systemctl start change@$name
    until_ test -e /run/$name.first
    server=$(systemctl show -P MainPID server@$name)
    kill -STOP $server
    until_ is_stopped $server
    touch /run/$name.stopped
    until_ test -e /run/$name.later
done
property server@kept.service NFileDescriptorStore 1
property server@busy.service NFileDescriptorStore 1
# Linux counts them about once a second.
until_ grep -Eq '^(Dirty|Writeback): *[1-9]' /proc/meminfo

timeout 5 sync || fail "sync waits for the server"
timeout 5 systemctl daemon-reload || fail "the manager waits for the server"
same "the manager's view" "$(timeout 5 systemctl is-active run-served.mount)" active
timeout 5 df /run > /dev/null || fail "df of another filesystem waits for the server"
