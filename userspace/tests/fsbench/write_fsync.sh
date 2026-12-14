# The time to write 256 MiB to a new ext4 file and fsync it, printed as a
# `bench` line to /dev/console. Not judged beyond the write succeeding.
PATH=/nix/profile/bin:/bin
exec bash -s <<'BENCH'
set -eu
console=/dev/console
[ -w "$console" ] || console=/dev/stderr
micros() { local now=$EPOCHREALTIME; echo "${now/./}"; }
report() { echo "bench $1 $2 $3" > "$console"; }

file=/bench-write
start=$(micros)
dd if=/dev/zero of=$file bs=1M count=256 conv=fsync status=none
elapsed=$(( $(micros) - start ))
report write_fsync_256mib $(( elapsed / 1000 )) ms
report write_fsync $(( 256 * 1000000 / elapsed )) MiB/s
size=$(stat -c %s $file)
[ "$size" -eq 268435456 ] || { echo "wrote $size bytes" >&2; exit 1; }
rm $file
sync
BENCH
