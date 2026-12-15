# The times to write a new 100 MiB tmpfs file with dd, to write over it, to
# write four at once and to read one, printed as `bench` lines to
# /dev/console, where they land in the boot's log on any kernel. Not judged.
PATH=/nix/profile/bin:/bin
exec bash -s <<'BENCH'
set -eu
console=/dev/console
[ -w "$console" ] || console=/dev/stderr
micros() { local now=$EPOCHREALTIME; echo "${now/./}"; }
report() { echo "bench $1 $2 $3" > "$console"; }
write() { dd if=/dev/zero of="$1" bs=1M count="$2" conv=notrunc status=none; }
timed() {
    local name=$1 start=$(micros)
    shift
    "$@"
    report "$name" $(( ($(micros) - start) / 1000 )) ms
}
four() {
    for number in 1 2 3 4; do write /tmp/bench_tmpfs.$number 25 & done
    wait
}

file=/tmp/bench_tmpfs
timed dd_tmpfs_100mib_new write $file 100
timed dd_tmpfs_100mib_over write $file 100
timed dd_tmpfs_4x25mib_new four
timed dd_tmpfs_100mib_warm dd if=$file of=/dev/null bs=1M status=none
rm $file $file.[1-4]
BENCH
