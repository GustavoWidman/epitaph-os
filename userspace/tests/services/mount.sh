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
