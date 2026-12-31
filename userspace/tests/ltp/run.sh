#!/bin/sh
# ltp-tests [name ...] reads exceptions on stdin. Only the release lists
# supply commands and arguments. LTP_LISTS names other lists than the usual
# ones, and LTP_LIMIT is how many seconds a case may take.
set -eu
set -f
if [ "${1-}" = --one ] && [ -n "${LTPROOT-}" ]; then
    line=$2
    set -- $2
    name=$1
    shift
    # The list of vulnerabilities names a case by the number of one.
    case $name in
    cve-*) case=$1 ;;
    *) case=$name ;;
    esac
    # Some lines are for a shell.
    case $line in
    *\$* | *\;*) set -- bash -c "${line#"$name"}" ;;
    esac
    # A free loop number is a hint. Serialize device users before the
    # timeout starts so two tests cannot pick the same number.
    case $case in
    # Lease breaks need a filesystem other than tmpfs. The apps root
    # already has ext4, so these tests need no loop device.
    fcntl33|fcntl33_64)
        export TMPDIR=/ltp
        ;;
    acl_file_ops01|acl_inherit01|acl_link01|acl_mask01|acl_other01|\
    acl_user_obj01|fs_fill|inode01|\
    cachestat01|cachestat04|chdir01|chmod09|close_range01|copy_file_range01|\
    copy_file_range02|creat09|execveat03|fallocate01|fallocate04|fallocate05|\
    fallocate06|fanotify01|fanotify03|fanotify05|fanotify06|fanotify09|\
    fanotify10|fanotify13|fanotify14|fanotify15|fanotify16|fanotify17|\
    fanotify18|fanotify19|fanotify20|fanotify21|fanotify22|fanotify23|\
    fanotify24|fchmodat2_01|fdatasync03|fgetxattr01|fgetxattr02|file_attr01|\
    file_attr02|file_attr03|file_attr05|fremovexattr01|fremovexattr02|\
    fsconfig02|fsconfig03|fsetxattr01|fsmount01|fsmount02|fsopen01|fsopen02|\
    fspick01|fspick02|fstatfs01|fstatfs01_64|fsync01|fsync04|getdents01|\
    getdents02|getxattr02|getxattr03|getxattr04|inotify03|inotify07|inotify08|\
    ioctl04|ioctl05|ioctl06|ioctl08|ioctl09|ioctl_ficlone01|ioctl_ficlone02|\
    ioctl_ficlone03|ioctl_ficlonerange01|ioctl_ficlonerange02|ioctl_fiemap01|\
    ioctl_getlbmd01|ioctl_loop01|ioctl_loop02|ioctl_loop03|ioctl_loop04|\
    ioctl_loop05|ioctl_loop06|ioctl_loop07|landlock04|landlock05|landlock06|\
    linkat02|listmount01|listmount02|lremovexattr01|lstat03|lstat03_64|mkdir09|\
    mknodat02|mmap16|mount01|mount02|mount04|mount05|mount06|mount07|\
    mount_setattr01|move_mount01|move_mount02|msync04|open12|open14|\
    open_tree01|open_tree02|openat02|openat04|prctl06|preadv03|preadv03_64|\
    preadv203_64|pwritev03|pwritev03_64|readahead02|readdir01|readdir21|\
    rename01|rename03|rename04|rename05|rename06|rename07|rename08|rename10|\
    rename11|rename12|rename13|rename15|renameat01|setxattr01|stat04|stat04_64|\
    statfs01|statfs01_64|statmount01|statmount02|statmount04|statmount05|\
    statmount06|statmount07|statmount09|statvfs01|statx04|statx05|statx06|\
    statx07|statx08|statx09|statx10|statx11|statx12|swapoff01|swapoff02|\
    swapon01|swapon02|swapon03|swapon04|sync01|sync_file_range02|syncfs01|\
    umount01|umount02|umount03|umount2_01|umount2_02|unlink09|utime01|utime02|\
    utime03|utime04|utime05|utimensat01)
        exec 9>/ltp/lock
        flock 9
        export TMPDIR=/ltp LTP_DEV_FS_TYPE=ext4 LTP_SINGLE_FS_TYPE=ext4 PATH=/ltp:$PATH
        ;;
    esac
    dir=$(mktemp -d)
    chmod 1777 "$dir"
    cd "$dir"
    export TMPDIR=$dir
    log=$dir/output
    status=0
    # The namespace's init takes the entire test with it, even children
    # that have made their own process group.
    limit=${LTP_LIMIT:-4}
    case $name in
    # It forks for each of its 5000 locks, which takes more than 4 seconds on
    # Linux while other cases run.
    fcntl14|fcntl14_64) [ "$limit" -ge 10 ] || limit=10 ;;
    esac
    timeout -s KILL $limit unshare --pid --fork --kill-child --mount-proc --ipc --uts \
        sh -ec 'mount -t tmpfs -o mode=1777 none /dev/shm; "$@" & wait $!' sh "$@" \
        < /dev/null > "$log" 2>&1 || status=$?
    case $status in
    0) result=PASS ;;
    32) result=SKIP ;;
    137) result=TIMEOUT ;;
    *) result=FAIL ;;
    esac
    # A killed case does not detach the image of its loop device, which then
    # keeps a file of the root open for writing.
    set +f
    for held in /sys/block/loop*/loop/backing_file; do
        case $(cat "$held" 2> /dev/null) in
        "$dir"/*)
            loop=${held#/sys/block/}
            loop=/dev/${loop%%/*}
            echo "ltp: $name left $loop attached" > /dev/console
            losetup -d "$loop" || true
            ;;
        esac
    done
    set -f
    detail=
    if [ "$status" != 0 ]; then
        # A case can skip optional features before it reaches the failure.
        detail=$(awk -v status="$status" '
            /TFAIL|TBROK|TWARN/ && !error {error=last " " $0}
            /TCONF/ && !skip {skip=$0}
            NF && $0 != "Killed" {last=$0}
            END {
                if (status == 137 && !index(error,last)) error=error " " last
                print substr(error ? error : (skip ? skip : last),1,900)
            }' "$log" | tr -d '\r')
    fi
    printf 'ltp %s %s %s %s\n' "$name" "$result" "$status" "$detail" > /dev/console
    cd /
    rm -rf "$dir"
    exit "$((status != 0))"
fi

LTPROOT=$(dirname "$(dirname "$(readlink -f "$0")")")
# Without a configuration to read, what a test needs shows when it runs.
[ -e /proc/config.gz ] || export KCONFIG_SKIP_CHECK=1
export LTPROOT PATH="$LTPROOT/testcases/bin:$PATH" LTP_COLORIZE_OUTPUT=0
files=
for file in ${LTP_LISTS:-syscalls pty watchqueue fcntl-locktests}; do
    files="$files $LTPROOT/runtest/$file"
done
list=$(mktemp)
trap 'rm -f "$list"' EXIT
awk -v names="$*" '
    BEGIN { n=split(names, a); for (i=1; i<=n; i++) wanted[a[i]]=1 }
    !NF || /^#/ {next}
    FILENAME=="-" { for (i=1; i<=NF; i++) skip[$i]=1; next }
    (n ? ($1 in wanted) : !($1 in skip)) { print; delete wanted[$1] }
    END { for (name in wanted) { print "unknown LTP test " name > "/dev/stderr"; bad=1 }; exit bad }
' - $files > "$list"
[ -s "$list" ]
tr '\n' '\0' < "$list" | xargs -0 -P 4 -n 1 "$0" --one
