# The time to read a 100 MiB tmpfs file with dd, printed as a `bench` line
# to /dev/console, where it lands in the boot's log on any kernel. Not
# judged.
PATH=/nix/profile/bin:/bin
exec bash -s <<'BENCH'
set -eu
console=/dev/console
[ -w "$console" ] || console=/dev/stderr
micros() { local now=$EPOCHREALTIME; echo "${now/./}"; }
report() { echo "bench $1 $2 $3" > "$console"; }

head -c 104857600 /dev/zero > /tmp/bench_tmpfs
start=$(micros)
dd if=/tmp/bench_tmpfs of=/dev/null bs=1M status=none
report dd_tmpfs_100mib_warm $(( ($(micros) - start) / 1000 )) ms
rm /tmp/bench_tmpfs
BENCH
