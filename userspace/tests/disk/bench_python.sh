# The time `python3 -c pass` takes from the ext4 /nix/store, once from a
# cold page cache and then warm, printed as `bench` lines to /dev/console.
# Not judged.
PATH=/nix/profile/bin:/bin
exec bash -s <<'BENCH'
set -eu
console=/dev/console
[ -w "$console" ] || console=/dev/stderr
micros() { local now=$EPOCHREALTIME; echo "${now/./}"; }
report() { echo "bench $1 $2 $3" > "$console"; }
cold() { echo 3 > /proc/sys/vm/drop_caches; }

cold
start=$(micros)
python3 -c pass
report python3_c_pass_cold $(( ($(micros) - start) / 1000 )) ms
runs=3
start=$(micros)
for ((i = 0; i < runs; i++)); do python3 -c pass; done
report python3_c_pass_warm $(( ($(micros) - start) / runs / 1000 )) ms
BENCH
