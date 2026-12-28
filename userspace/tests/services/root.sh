# A service runs in a root of its own, with what it needs of the machine.
. /usr/lib/epitaph/lib

root=/srv/root
mkdir -p $root/usr/lib /srv/lent
cp -a /bin /etc /init $root
cp -a /usr/lib/epitaph $root/usr/lib
echo inside > $root/etc/where
echo lent > /srv/lent/file
try="RootDirectory=$root"
# The script is in the machine's /run, which the service does not see.
in_root() {
    same "what $1 sees" "$(as_service "$try
BindReadOnlyPaths=/run/script
$1" "$2")" "$3"
}
in_root "" 'cat /etc/where; [ -e /srv ] && echo outside; ls /run; stat -c %a /dev/null; ls -d /proc/self /sys/kernel' \
    "inside host script systemd 666 /proc/self /sys/kernel"
in_root "BindPaths=/srv/lent:/lent
ProtectSystem=strict" 'cat /lent/file; writes /etc /lent' "lent /lent"
in_root "ReadOnlyPaths=+/etc $root/usr /srv" 'writes / /etc /usr' "/"
in_root "PrivateTmp=yes
PrivateDevices=yes" 'writes /tmp; [ -e /dev/kmsg ] || ls /dev/null' "/tmp /dev/null"
in_root "MountAPIVFS=no" 'cat /etc/where; ls /proc' "inside"

# A /sys of its own shows what the machine has mounted below its /sys, also
# where nothing was at that place before.
groups='grep -c " /sys/fs/cgroup cgroup2 " /proc/mounts; cat /sys/fs/cgroup/cgroup.controllers > /dev/null'
in_root "PrivateNetwork=yes" "$groups" 1
same "what is below /sys on an empty root" "$(as_service 'PrivateNetwork=yes
TemporaryFileSystem=/
MountAPIVFS=yes
BindReadOnlyPaths=/bin /usr /run/script' "$groups")" 1
in_root "StateDirectory=rooted" 'writes /var/lib/rooted' /var/lib/rooted
[ -d /var/lib/rooted ] || fail "its state is not the machine's"
[ ! -e $root/run/script ] || [ ! -s $root/run/script ] || fail "a bind is seen outside"

# Nothing is mounted without a mount namespace.
echo 'echo "$(cat /etc/where) $(ls /proc)"' > $root/etc/script
printf '%s\n' '[Service]' 'Type=oneshot' "$try" 'MountAPIVFS=no' \
    'StandardOutput=truncate:/run/said' 'ExecStart=/bin/sh /etc/script' \
    > /run/systemd/system/bare.service

# With `RootDirectoryStartOnly=` only the main process is in there, and its
# notifications reach the manager.
cat > /run/systemd/system/rooted.service << END
[Service]
Type=notify
NotifyAccess=all
RootDirectory=$root
RootDirectoryStartOnly=yes
ExecStartPre=/bin/sh -c 'cat /etc/where > /run/before; true'
ExecStart=/bin/sh -c 'systemd-notify --ready --status="\$(cat /etc/where)"; exec sleep 1000'
ExecStop=/bin/sh -c 'cat /etc/where > /run/after; true'
END
systemctl daemon-reload
systemctl start bare.service || fail "bare.service did not start"
same "what one in a bare root sees" "$(cat /run/said)" "inside "
systemctl start rooted.service || fail "rooted.service did not start"
property rooted.service StatusText inside
systemctl stop rooted.service
same "what the other commands see" "$(cat /run/before /run/after)" ""

printf '%s\n' '[Service]' 'Type=oneshot' 'RootDirectory=/nowhere' 'ExecStart=/bin/true' \
    > /run/systemd/system/nowhere.service
systemctl daemon-reload
systemctl start nowhere.service 2> /dev/null && fail "it started without its root"
property nowhere.service ExecMainStatus 226
