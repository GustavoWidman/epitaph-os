# /proc/meminfo counts the pages of files, those that the disk does not have
# yet, and those of tmpfs. Of what files take, all but what may be programs
# that run stays available.
fail() { cat /proc/meminfo >&2; echo "$*" >&2; exit 1; }
field() { sed -n "s/^$1: *\\([0-9]*\\) kB\$/\\1/p" /proc/meminfo; }
# Whether field $1 is at least 15 MiB more than $2.
grew() { [ $(($(field "$1") - $2)) -ge 15360 ]; }

dir=/meminfo
mkdir "$dir" || exit 1
trap 'umount "$dir" 2>/dev/null; rm -rf "$dir"' EXIT

# The flusher may come by between the write and the look at what is dirty.
for try in 1 2 3; do
    sync
    echo 3 >/proc/sys/vm/drop_caches
    cached=$(field Cached) dirty=$(field Dirty)
    free=$(field MemFree) available=$(field MemAvailable)
    dd if=/dev/zero of="$dir/file" bs=1M count=16 2>/dev/null || exit 1
    grew Dirty "$dirty" && break
    [ "$try" -lt 3 ] || fail "16 MiB were written, and Dirty was $dirty kB"
    rm "$dir/file"
done
grew Cached "$cached" || fail "16 MiB were written, and Cached was $cached kB"
[ $((free - $(field MemFree))) -ge 15360 ] || fail "16 MiB were written, and MemFree was $free kB"
[ $((available - $(field MemAvailable))) -le 12288 ] ||
    fail "16 MiB of a file are in memory, and MemAvailable was $available kB"
sync
grew Dirty "$dirty" && fail "Dirty is as before the sync"

shared=$(field Shmem)
mount -t tmpfs none "$dir" || exit 1
dd if=/dev/zero of="$dir/file" bs=1M count=16 2>/dev/null || exit 1
grew Shmem "$shared" || fail "16 MiB were written to tmpfs, and Shmem was $shared kB"
umount "$dir" || exit 1
grew Shmem "$shared" && fail "Shmem is as before the unmount"
exit 0
