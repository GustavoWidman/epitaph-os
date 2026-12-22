# systemd-tmpfiles makes what its lines list.
. /usr/lib/epitaph/lib

cat > /tmp/made.conf << END
d /run/made 0750 user tty
f /run/made/file 0640 user user - some text
L /run/made/link - - - - file
END
systemd-tmpfiles --create /tmp/made.conf || fail "it failed"
same "the directory" "$(stat -c '%a %U %G' /run/made)" "750 user tty"
same "the file" "$(stat -c '%a %U %G' /run/made/file)" "640 user user"
same "what is in it" "$(cat /run/made/link)" "some text"

# What a user put in the way is not followed, neither on a path nor in a tree.
mkdir /run/theirs /run/theirs/ours /run/secret
echo secret > /run/secret/file
chmod 600 /run/secret/file
ln -s /run/secret /run/theirs/way
ln -s /run/secret/file /run/theirs/file
chown -h user /run/theirs /run/theirs/way /run/theirs/file
refused() {
    echo "$1" > /tmp/refused.conf
    systemd-tmpfiles "$2" /tmp/refused.conf 2> /tmp/said && fail "it went there: $1"
    grep -q "$3" /tmp/said || fail "$1: $(cat /tmp/said)"
}
refused 'f /run/theirs/way/new 0644 - - - text' --create "a user's link"
refused 'f /run/theirs/ours/new 0644 - - - text' --create "another user's file"
refused 'f+ /run/theirs/file 0644 - - - text' --create "ymbolic link"
refused 'r /run/theirs/way/file' --remove "a user's link"
secret() {
    same "the linked file after $1" "$(stat -c '%a %U' /run/secret/file) $(ls /run/secret)" "600 root file"
    same "what is in it after $1" "$(cat /run/secret/file)" secret
}
secret "refusals"
echo 'Z /run/theirs 0777 user user' > /tmp/tree.conf
systemd-tmpfiles --create /tmp/tree.conf || fail "it failed on the tree"
same "what is in the tree" "$(stat -c '%a %U' /run/theirs/ours)" "777 user"
secret "a change of the tree"
echo 'd /run/theirs - - - 0' > /tmp/old.conf
systemd-tmpfiles --clean /tmp/old.conf || fail "it failed to clean"
same "what is left of the tree" "$(ls /run/theirs)" ""
secret "a cleaning"

# Neither a deep tree nor a mount in it keeps the rest from being removed.
mkdir -p /run/theirs/deep/$(seq -s / 200) /run/theirs/mount
touch /run/theirs/after /run/theirs/another
mount -t tmpfs none /run/theirs/mount
touch /run/theirs/mount/file
(ulimit -n 64; systemd-tmpfiles --clean /tmp/old.conf) || fail "it failed to clean a deep tree"
same "what is left of the deep tree" "$(ls /run/theirs) $(ls /run/theirs/mount)" "mount file"
umount /run/theirs/mount

# A FIFO without a reader does not hold up the lines after it.
mkfifo /run/pipe
printf 'w /run/pipe - - - - text\nf /run/piped - - - - text\n' > /tmp/pipe.conf
timeout 10 systemd-tmpfiles --create /tmp/pipe.conf 2> /dev/null
[ $? != 124 ] || fail "it waits for a reader"
same "the line after the FIFO" "$(cat /run/piped)" text

echo 'd /tmp/trial-ep 0750 9987 9987 -' > /tmp/e.conf
systemd-tmpfiles --create /tmp/e.conf || fail "numeric owner"
same "the numeric owner" "$(stat -c '%a %u %g' /tmp/trial-ep)" "750 9987 9987"
echo 'd /tmp/trial-ep :0700 :9991 :9992 -' > /tmp/e.conf
systemd-tmpfiles --create /tmp/e.conf || fail "creation-only owner"
same "the existing owner" "$(stat -c '%a %u %g' /tmp/trial-ep)" "750 9987 9987"
echo 'f /tmp/invalid-id 0640 4294967295 9987 -' > /tmp/e.conf
systemd-tmpfiles --create /tmp/e.conf 2>/dev/null && fail "accepted the chown sentinel"
[ ! -e /tmp/invalid-id ] || fail "an invalid owner left a file behind"
