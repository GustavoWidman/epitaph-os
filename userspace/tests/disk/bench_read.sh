# Times to read the 100 MiB /fixtures/random from a cold and from a warm
# page cache, printed as `bench <name> <value> <unit>` lines to
# /dev/console, where they land in the boot's log on any kernel. The
# numbers are not judged.
PATH=/nix/profile/bin:/bin
exec bash -s <<'BENCH'
set -eu
console=/dev/console
[ -w "$console" ] || console=/dev/stderr
micros() { local now=$EPOCHREALTIME; echo "${now/./}"; }
report() { echo "bench $1 $2 $3" > "$console"; }
cold() { echo 3 > /proc/sys/vm/drop_caches; }
# Milliseconds the command takes.
timed() {
    local start
    start=$(micros)
    "$@"
    echo $(( ($(micros) - start) / 1000 ))
}

cold
start=$(micros)
cat /fixtures/random > /dev/null
elapsed=$(( $(micros) - start ))
report disk_read_100mib_cold $(( elapsed / 1000 )) ms
report disk_read_cold $(( 100 * 1000000 / elapsed )) MiB/s

cat_ext4() { cat /fixtures/random > /dev/null; }
report cat_ext4_100mib_warm "$(timed cat_ext4)" ms
report dd_ext4_100mib_warm "$(timed dd if=/fixtures/random of=/dev/null bs=1M status=none)" ms
# busybox cat moves the file with sendfile.
sendfile_ext4() { busybox cat /fixtures/random > /dev/null; }
report sendfile_ext4_100mib_warm "$(timed sendfile_ext4)" ms
BENCH
