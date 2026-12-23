# The tests that Linux's filesystem developers share, on ext4. The words in
# /etc/test-xfstests, if any, go to their `check` instead of the quick group:
# names such as generic/001, or `-g auto`. Those left out are in
# /libexec/xfstests/exclude, unless one is named. The word `short` alone stands
# for the quick group without what /libexec/xfstests/not-short lists, and each of
# those tests has to run.
set -eu
exec 2>&1
PATH=/libexec/xfstests:/nix/profile/bin:/bin:/sbin
HOME=/root
export PATH HOME
say() { echo "xfstests: $*" > /dev/console; }
fail() { echo "$*"; exit 1; }

# What a distribution has set up by the time a user logs in.
mountpoint -q /sys || mount -t sysfs none /sys
mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup
mount -t debugfs none /sys/kernel/debug 2> /dev/null || true
mkdir -p /dev/shm /root /var/tmp /xfstests/test /xfstests/scratch /sys/fs/cgroup/xfstests
chmod 1777 /var/tmp
mountpoint -q /dev/shm || mount -t tmpfs none /dev/shm
[ -e /etc/mtab ] || ln -s /proc/self/mounts /etc/mtab
[ -e /bin/bash ] || ln -s /nix/profile/bin/bash /bin/bash
# The users that the tests become.
cat >> /etc/passwd <<'USERS'
daemon:x:1:1:daemon:/:/bin/false
bin:x:2:2:bin:/:/bin/false
fsgqa:x:2000:2000:fsgqa:/tmp:/bin/bash
123456-fsgqa:x:2001:2001:fsgqa:/tmp:/bin/bash
fsgqa2:x:2002:2002:fsgqa:/tmp:/bin/bash
USERS
cat >> /etc/group <<'GROUPS'
daemon:x:1:
bin:x:2:
fsgqa:x:2000:
123456-fsgqa:x:2001:
fsgqa2:x:2002:
GROUPS

# The blank disks go by their size, as a kernel may number them in any order.
disk() {
    for size in /sys/block/*/size; do
        if [ "$(cat "$size")" = $(($1 << 21)) ]; then
            basename "$(dirname "$size")"
            return
        fi
    done
    fail "no blank disk of $1 GiB"
}
read_or_nothing() { if [ -f "$1" ]; then cat "$1"; fi; }
# Nothing but dmsetup itself makes the nodes of its disks.
export DM_DISABLE_UDEV=1
export FSTYP=ext4 DIFF_LENGTH=20 RESULT_BASE=/xfstests/results
TEST_DEV=/dev/$(disk 6)
SCRATCH_DEV=/dev/$(disk 8)
LOGWRITES_DEV=/dev/$(disk 4)
export TEST_DEV SCRATCH_DEV LOGWRITES_DEV
export TEST_DIR=/xfstests/test SCRATCH_MNT=/xfstests/scratch
MKFS_OPTIONS=$(read_or_nothing /etc/test-xfstests-mkfs)
EXT_MOUNT_OPTIONS=$(read_or_nothing /etc/test-xfstests-mount)
TEST_FS_MOUNT_OPTS="-o acl,user_xattr $EXT_MOUNT_OPTIONS"
export EXT_MOUNT_OPTIONS TEST_FS_MOUNT_OPTS
# shellcheck disable=SC2086 # Several options.
mkfs.ext4 -q -F $MKFS_OPTIONS "$TEST_DEV"
if [ -n "$MKFS_OPTIONS" ]; then export MKFS_OPTIONS; fi

set -f
# shellcheck disable=SC2046 # Several words.
set -- $(read_or_nothing /etc/test-xfstests)
set +f
[ $# -gt 0 ] || set -- -g quick
short=0
if [ "$*" = short ]; then
    short=1
    set -- -g quick -E /xfstests/not-short
    : > /xfstests/not-short
    # A test has a slash in its name, and a group has none.
    # shellcheck disable=SC2013 # Several words a line.
    for name in $(grep -v '^#' /libexec/xfstests/not-short); do
        case $name in
        */*) echo "$name" >> /xfstests/not-short ;;
        *) set -- "$@" -x "$name" ;;
        esac
    done
fi
case $1 in
-*) set -- -E /libexec/xfstests/exclude "$@" ;;
esac

# `check` writes beside itself.
suite=$(readlink -f /nix/profile/bin/xfstests-check)
suite=${suite%/bin/*}/lib/xfstests
mkdir /xfstests/run
ln -s "$suite"/* /xfstests/run
# nixpkgs builds the suite without liburing. The programs that use it are built
# apart, and take the place of its own.
for program in src/feature src/uring_read_fault ltp/fsx; do
    dir=/xfstests/run/${program%/*}
    if [ -L "$dir" ]; then
        rm "$dir"
        mkdir "$dir"
        ln -s "$suite/${program%/*}"/* "$dir"
    fi
    ln -sf "/nix/profile/bin/${program#*/}" "$dir"
done
cd /xfstests/run
# Tests that replay a log of writes do so on a thin volume, for discarded
# blocks to read as zeroes. Those of the disks here do as well, so a plain
# volume takes its place on a kernel without thin ones.
if ! dmsetup targets | grep -q '^thin-pool '; then
    rm common
    cp -r "$suite/common" .
    chmod -R u+w common
    cat >> common/dmthin <<'PLAIN'
case $seq in
455 | 457 | 482 | 757)
    eval "_plain$(declare -f _require_dm_target)"
    _require_dm_target() { _plain_require_dm_target "${1/thin-pool/linear}"; }
    _dmthin_init() {
        _dmthin_cleanup
        _dmsetup_create $DMTHIN_VOL_NAME --table "0 $2 linear $SCRATCH_DEV 0" ||
            _fail "failed to create a plain volume"
        DMTHIN_VOL_TABLE=
    }
    ;;
esac
PLAIN
fi
log=/xfstests/log
: > $log
{
    status=0
    ./check "$@" || status=$?
    echo "$status" > /xfstests/status
} > $log 2>&1 &

# A ninth of what all of them may take is what one may take.
limit=$(($(cat /etc/test-deadline-ms) / 9000))
shown=0
since=0
test=
while sleep 1; do
    # The last line may not be whole before `check` ends.
    over=0
    if [ -f /xfstests/status ]; then over=1; fi
    lines=$(wc -l < $log)
    if [ "$lines" -gt "$shown" ]; then
        sed -n "$((shown + 1)),${lines}s/^/xfstests: /p" $log > /dev/console
        shown=$lines
    fi
    if [ $over = 1 ]; then break; fi
    if [ -e /xfstests/stuck ]; then
        say "$(cat /xfstests/stuck) does not end when it is killed"
        while read -r task; do
            say "$task $(tr '\0' ' ' < "/proc/$task/cmdline")"
            cat "/proc/$task/stack" > /dev/console 2> /dev/null || true
        done < "/sys/fs/cgroup/xfstests/$(cat /xfstests/stuck)/cgroup.procs"
        fail "$(cat /xfstests/stuck) is stuck"
    fi
    now=$(cut -d . -f 1 /proc/uptime)
    running=$(cd /sys/fs/cgroup/xfstests && find . -maxdepth 1 -name '*.scope' | head -n 1)
    running=${running#./}
    if [ "$running" != "$test" ]; then
        test=$running
        since=$now
    elif [ -n "$test" ] && [ $((now - since)) -gt $limit ]; then
        say "$test took more than $limit s"
        echo 1 > "/sys/fs/cgroup/xfstests/$test/cgroup.kill" || true
        since=$now
    fi
done
umount $TEST_DIR || true
[ "$(cat /xfstests/status)" = 0 ] || fail "$(grep '^Failures:' $log | tail -n 1)"
if [ $short = 1 ] && grep -q '^Not run:' $log; then
    fail "$(grep '^Not run:' $log | tail -n 1)"
fi
