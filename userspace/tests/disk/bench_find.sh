# The time `find` takes to list the ext4 /nix/store from a cold page
# cache, printed as a `bench` line to /dev/console. Not judged.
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
entries=$(find /nix/store | wc -l)
report find_nix_store_cold $(( ($(micros) - start) / 1000 )) ms
[ "$entries" -gt 1000 ] || { echo "find listed $entries entries" >&2; exit 1; }
BENCH
