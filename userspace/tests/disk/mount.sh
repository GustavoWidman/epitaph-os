# The root is the first partition, mounted read-write: changes to it land,
# and while it is remounted read-only they fail with EROFS and the files
# stay as they were. /tmp is a tmpfs.
fail() { echo "$*" >&2; exit 1; }

type=ext4 magic=ef53
grep -q ' rootfstype=cairn ' /proc/cmdline && type=cairn magic=43414952
grep -q "^/dev/[a-z0-9]*1 / $type rw[, ]" /proc/mounts || fail "/proc/mounts has no read-write $type root on a disk's first partition: $(cat /proc/mounts)"
[ "$(stat -f -c %t /)" = $magic ] || fail "statfs type of / is $(stat -f -c %t /)"

dir=/mount-test
mkdir $dir && echo kept > $dir/file || fail "cannot write the root"
mount -o remount,ro / || fail "cannot remount the root read-only"
grep -q "^/dev/[a-z0-9]*1 / $type ro[, ]" /proc/mounts || fail "/proc/mounts has no read-only root after remounting"
for change in "touch $dir/new" "mkdir $dir/new" "rm $dir/file" \
    "mv $dir/file $dir/moved" "ln -s file $dir/link" \
    "chmod 600 $dir/file" "sh -c 'echo x >> $dir/file'"; do
    out=$(eval "$change" 2>&1) && { mount -o remount,rw /; fail "$change succeeded"; }
    case $out in
    *"Read-only file system"*) ;;
    *) mount -o remount,rw /; fail "$change failed otherwise: $out" ;;
    esac
done
mount -o remount,rw / || fail "cannot remount the root read-write"
[ "$(cat $dir/file)" = kept ] || fail "the file changed while read-only"
echo again >> $dir/file && rm -r $dir || fail "cannot write the root after remounting it read-write"
echo written > /tmp/probe && [ "$(cat /tmp/probe)" = written ] || fail "cannot write /tmp"
