# Mount units, from a file of their own and from /etc/fstab.
. /usr/lib/epitaph/lib

systemctl start run-extra.mount || fail "run-extra.mount did not start"
grep -q ' /run/extra tmpfs ' /proc/mounts || fail "$(cat /proc/mounts)"
same "the mode its options give it" "$(stat -c %a /run/extra)" 700
systemctl stop run-extra.mount
grep -q ' /run/extra ' /proc/mounts && fail "it is still mounted"

systemctl start /run/listed || fail "/run/listed was not mounted"
grep -q ' /run/listed tmpfs ro' /proc/mounts || fail "$(cat /proc/mounts)"
# The manager sees what others do to its mounts.
umount /run/listed
until_ is run-listed.mount inactive

# A bind mount may be read-only where its source is not, and be of a file.
mkdir -p /run/bind-source
echo text > /run/bind-source/file
printf '%s\n' '[Mount]' What=/run/bind-source Where=/run/bound Type=none Options=bind,ro \
    > /run/systemd/system/run-bound.mount
systemctl daemon-reload
systemctl start run-bound.mount || fail "run-bound.mount did not start"
same "the file through the bind mount" "$(cat /run/bound/file)" text
touch /run/bound/another 2> /dev/null && fail "the bind mount is writable"
touch /run/bind-source/another || fail "the source is read-only"
systemctl stop run-bound.mount

printf '%s\n' '[Mount]' What=/run/bind-source/file Where=/run/new/file Type=none Options=bind \
    > /run/systemd/system/run-new-file.mount
systemctl daemon-reload
systemctl start run-new-file.mount || fail "run-new-file.mount did not start"
same "the file that is mounted" "$(cat /run/new/file)" text
systemctl stop run-new-file.mount

# What a unit asks for its processes does nothing for the call that mounts, and
# that is said.
printf '%s\n' '[Mount]' What=tmpfs Where=/run/asking Type=tmpfs Environment=A=1 LimitNOFILE=64 \
    KillMode=process PrivateTmp=no > /run/systemd/system/run-asking.mount
systemctl daemon-reload
systemctl start run-asking.mount || fail "run-asking.mount did not start"
grep -q ' /run/asking tmpfs ' /proc/mounts || fail "$(cat /proc/mounts)"
property run-asking.mount SettingsNotApplied "Environment KillMode LimitNOFILE"
systemctl restart run-asking.mount
same "reports in the log" "$(journalctl -u run-asking.mount -o cat |
    grep -c 'settings not applied: Environment, KillMode, LimitNOFILE')" 1
systemctl stop run-asking.mount

# Mounts on top of each other go together.
systemctl start run-extra.mount
mount -t tmpfs none /run/extra
systemctl stop run-extra.mount || fail "run-extra.mount did not stop"
grep -q ' /run/extra ' /proc/mounts && fail "a mount is left"
property run-extra.mount ActiveState inactive

# A reload gives a mount the options its file has by then.
systemctl start run-extra.mount
touch /run/extra/kept
mkdir -p /run/systemd/system/run-extra.mount.d
printf '%s\n' '[Mount]' Options=mode=0700,size=2m,ro \
    > /run/systemd/system/run-extra.mount.d/options.conf
systemctl daemon-reload
systemctl reload run-extra.mount || fail "run-extra.mount did not reload"
property run-extra.mount SubState mounted
grep -q ' /run/extra tmpfs ro.*size=2048k' /proc/mounts || fail "$(cat /proc/mounts)"
[ -e /run/extra/kept ] || fail "it is another filesystem"
systemctl stop run-extra.mount
rm -r /run/systemd/system/run-extra.mount.d
systemctl daemon-reload

# A program that serves a filesystem is started by `mount`, which knows it by
# the type. It belongs to the unit, as a process of a service does.
[ -e /dev/fuse ] || insert_modules || fail "no /dev/fuse"
cat > /bin/mount.fuse.epitaph <<'SH'
#!/bin/sh
echo "serves for $MANAGERS_OWN on $2"
cat /proc/$$/stat > /run/helper
[ "$1" = files ] || { sleep 1000 & echo $! > /run/hangs; wait; }
/usr/lib/epitaph/served "$2" > /dev/null 2>&1 &
until grep -q " $2 fuse" /proc/self/mounts; do sleep 0.05; done
SH
chmod +x /bin/mount.fuse.epitaph
ln -s mount.fuse.epitaph /bin/mount.epitaph
# The kernel knows this type, but not the options without the server's address.
ln -s mount.fuse.epitaph /bin/mount.nfs4
unit=/run/systemd/system/run-helped.mount
# helped <what> <type> [setting]: starts more often than the usual limit allows.
helped() {
    rm -f /run/helper
    printf '%s\n' '[Unit]' StartLimitIntervalSec=0 \
        '[Mount]' "What=$1" Where=/run/helped "Type=$2" "$3" > $unit
    systemctl daemon-reload
}
# An automount point lets nobody by but the manager's process group, so `mount`
# and what it starts are in that one.
in_managers_group() {
    same "the process group of $1" "$(group_in /run/helper)" "$(group_in /proc/1/stat)"
}
group_in() {
    sed 's/.*) //' "$1" | cut -d ' ' -f 3
}
systemctl set-environment MANAGERS_OWN=them
for type in fuse.epitaph epitaph nfs4; do
    helped files $type
    systemctl start run-helped.mount || fail "a mount of the type $type did not start"
    echo text > /run/helped/file
    same "a file on $type" "$(cat /run/helped/file)" text
    in_managers_group "a mount of the type $type"
    for pid in $(pidof served); do
        grep -q '/run-helped.mount$' /proc/$pid/cgroup || fail "$(cat /proc/$pid/cgroup)"
    done
    systemctl stop run-helped.mount || fail "a mount of the type $type did not stop"
    grep -q ' /run/helped ' /proc/mounts && fail "a mount of the type $type is left"
    killall served
done
systemctl unset-environment MANAGERS_OWN
until_ sh -c 'journalctl -u run-helped.mount -o cat | grep -q "serves for them on /run/helped"'

# One that takes too long ends with all that it started, and so does one that
# is stopped.
nobody_hangs() {
    [ ! -e "/proc/$(cat /run/hangs)" ]
}
helped nothing epitaph TimeoutSec=1
systemctl start run-helped.mount 2> /dev/null && fail "a mount without a server started"
property run-helped.mount Result timeout
until_ nobody_hangs
rm /run/hangs
helped nothing epitaph
systemctl start --no-block run-helped.mount
until_ test -s /run/hangs
nobody_hangs && fail "no program is left to stop"
in_managers_group "a mount that hangs"
systemctl stop run-helped.mount
until_ nobody_hangs
rm /bin/mount.epitaph /bin/mount.nfs4 /bin/mount.fuse.epitaph

helped /dev/null ext5
systemctl start run-helped.mount 2> /dev/null && fail "a type that nobody knows was mounted"
until_ sh -c 'journalctl -o cat | grep -q "mount /run/helped: there is no filesystem type ext5"'
systemctl reset-failed run-helped.mount
rm $unit
systemctl daemon-reload
