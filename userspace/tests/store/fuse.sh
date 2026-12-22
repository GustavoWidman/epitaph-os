# Filesystems that programs serve, as people mount them: bindfs as root, as an
# ordinary user through a setuid fusermount3 and in a user namespace, and sshfs
# with an SFTP server behind it.
. /libexec/store/setup.sh
# Everyone may serve files, as udev has it.
chmod 666 /dev/fuse
dir=$(mktemp -d)
chmod 755 $dir
mounts() { grep -c " $dir/" /proc/self/mounts || true; }
trap 'umount -l $dir/*/ 2> /dev/null || true; rm -rf --one-file-system $dir' EXIT

# used <directory> <what is behind it>: goes through what programs do with
# files, and compares both sides.
cat > $dir/used.sh <<'SH'
set -eu
cd "$1"
fail() { echo "$*"; exit 1; }
echo first > text
echo second >> text
[ "$(cat "$2/text")" = "$(printf 'first\nsecond')" ] || fail "written: $(cat "$2/text")"
mkdir -p sub/deeper
mv text sub/deeper/moved
ln -s sub/deeper/moved link
[ "$(cat link)" = "$(cat "$2/sub/deeper/moved")" ] || fail "moved: $(cat link)"
head -c 3000000 /dev/urandom > big
cmp big "$2/big" || fail "a big file differs"
truncate -s 1234567 big
[ "$(stat -c %s "$2/big")" = 1234567 ] || fail "cut: $(stat -c %s "$2/big")"
cmp big "$2/big" || fail "a cut file differs"
chmod 640 big
[ "$(stat -c %a "$2/big")" = 640 ] || fail "mode: $(stat -c %a "$2/big")"
for i in $(seq 300); do : > "sub/file-$i"; done
[ "$(ls sub | wc -l)" = 301 ] || fail "listed: $(ls sub | wc -l)"
rm -r sub big link
[ -z "$(ls -A "$2")" ] || fail "left: $(ls -A "$2")"
SH

mkdir $dir/source $dir/bound $dir/far
bindfs $dir/source $dir/bound
is "the type" "$(stat -f -c %T $dir/bound)" fuse
sh $dir/used.sh $dir/bound $dir/source
umount $dir/bound
is "root's mounts" "$(mounts)" 0

# What ssh would run on the other machine.
cat > $dir/ssh <<SH
#!/bin/sh
exec $(package ssh)/libexec/sftp-server
SH
chmod 755 $dir/ssh
sshfs -o ssh_command=$dir/ssh,dir_cache=no here:$dir/source $dir/far
sh $dir/used.sh $dir/far $dir/source
umount $dir/far
is "the mounts of sshfs" "$(mounts)" 0

# An ordinary user, whose files nobody else sees, root included.
mkdir $dir/bin $dir/mine $dir/seen
# In a namespace of theirs, files of a group that it does not have are nobody's
# to change.
chown user: $dir/mine $dir/seen
cp $(readlink -f /nix/profile/bin/fusermount3) $dir/bin
chmod 4755 $dir/bin/fusermount3
cat > $dir/user.sh <<'SH'
set -eu
export PATH=$1/bin:/nix/profile/bin:/bin
bindfs --no-allow-other "$1/mine" "$1/seen"
sh "$1/used.sh" "$1/seen" "$1/mine"
echo "$(stat -c %u "$1/seen")"
SH
is "a user's mount" "$(/bin/su user -s /bin/sh -c "sh $dir/user.sh $dir")" 1000
is "root's look at it" "$(ls $dir/seen 2>&1 | sed 's/.*: //')" "Permission denied"
/bin/su user -s /bin/sh -c "PATH=$dir/bin:/bin fusermount3 -u $dir/seen"
is "a user's mounts" "$(mounts)" 0

# Without any setuid program, in namespaces of the user's own.
cat > $dir/apart.sh <<'SH'
set -eu
PATH=/nix/profile/bin:/bin
bindfs "$1/mine" "$1/seen"
sh "$1/used.sh" "$1/seen" "$1/mine"
umount "$1/seen"
echo apart
SH
is "a mount in a user namespace" "$(/bin/su user -s /bin/sh -c \
    "/nix/profile/bin/unshare -Urm sh $dir/apart.sh $dir")" apart
