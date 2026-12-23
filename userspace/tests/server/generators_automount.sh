# A reload that runs generators leaves an automount that waits as it is: taking
# the mounts from the generators is no visit of them.
set -eu
PATH=/run/wrappers/bin:$PATH:/run/current-system/sw/bin
if ! grep -qw autofs /proc/filesystems; then
    echo "this kernel has no autofs"
    exit 77
fi
units=/run/systemd/system
other=/run/generators-automount

leave() {
    systemctl stop mnt-idle.automount mnt-idle.mount 2> /dev/null || true
    umount /mnt/other 2> /dev/null || true
    rm -rf $other $units/mnt-idle.automount $units/mnt-idle.mount
    systemctl daemon-reload
}
trap leave EXIT

check() {
    if [ "$2" != "$3" ]; then
        echo "$1: '$2' is not '$3'"
        exit 1
    fi
}
show() { systemctl show -P "$1" -- "$2"; }

printf '[Mount]\nWhat=tmpfs\nType=tmpfs\nWhere=/mnt/idle\n' > $units/mnt-idle.mount
printf '[Automount]\nWhere=/mnt/idle\n' > $units/mnt-idle.automount
systemctl daemon-reload
systemctl start mnt-idle.automount
systemctl daemon-reload
check "the automount" "$(show SubState mnt-idle.automount)" waiting
check "its mount" "$(show ActiveState mnt-idle.mount)" inactive

# Another daemon's automount. The kernel lets the manager's own process group
# into those of the manager, but asks for this one, and writes the request into
# the pipe.
mkdir -p $other /mnt/other
mkfifo $other/requests
exec 7<> $other/requests
mount -t autofs -o fd=7,minproto=5,maxproto=5,direct other /mnt/other
systemctl daemon-reload
if read -r -n 1 -t 1 -u 7; then
    echo "the reload asked for another daemon's automount"
    exit 1
fi
# The trap does ask when somebody outside the group that made it comes.
# Nobody answers, and Epitaph ends such a wait for SIGKILL only.
setsid --wait timeout -s KILL 2 ls /mnt/other/. > /dev/null 2>&1 || true
if ! read -r -n 1 -t 1 -u 7; then
    echo "the trap asks nobody"
    exit 1
fi
