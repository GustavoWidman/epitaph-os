# The /proc files about the whole machine.
grep -q '^MemTotal: *[1-9][0-9]* kB$' /proc/meminfo || { echo "/proc/meminfo has no MemTotal:" >&2; cat /proc/meminfo >&2; exit 1; }
# What is in use is there under some name, but for a tenth of memory at most. The
# numbers are of one moment after the other, and some of it may have changed hands
# in between.
adds_up() {
    total=0 named=0
    while read -r name value _; do
        case $name in
        MemTotal:) total=$value ;;
        MemFree:|Buffers:|Cached:|AnonPages:|Slab:|KernelStack:|PageTables:|VmallocUsed:|Percpu:) named=$((named + value)) ;;
        esac
    done </proc/meminfo
    [ "$named" -le "$total" ] && [ $((named * 10)) -ge $((total * 9)) ]
}
adds_up || { sleep 1; adds_up; } || { sleep 1; adds_up; } || { echo "/proc/meminfo names $named kB of $total:" >&2; cat /proc/meminfo >&2; exit 1; }
grep -q '^processor	: 0$' /proc/cpuinfo || { echo "/proc/cpuinfo has no processor 0" >&2; exit 1; }
grep -q '^cpu ' /proc/stat || { echo "/proc/stat has no cpu line" >&2; exit 1; }
grep -q '^proc /proc proc ' /proc/mounts || { echo "/proc/mounts does not list /proc:" >&2; cat /proc/mounts >&2; exit 1; }
grep -q 'nodev	proc$' /proc/filesystems || { echo "/proc/filesystems does not list proc" >&2; exit 1; }
[ "$(cat /proc/sys/kernel/ostype)" = Linux ] || { echo "/proc/sys/kernel/ostype is not Linux" >&2; exit 1; }
[ "$(cat /proc/sys/kernel/osrelease)" = "$(uname -r)" ] || { echo "/proc/sys/kernel/osrelease differs from uname -r" >&2; exit 1; }
twice=$(find /proc/sys -exec stat -c %i {} + | sort | uniq -d)
[ -z "$twice" ] || { echo "two files under /proc/sys have inode $twice" >&2; exit 1; }
ls /proc | grep -qx 1 || { echo "ls /proc does not list pid 1" >&2; exit 1; }
