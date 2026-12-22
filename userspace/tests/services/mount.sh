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
