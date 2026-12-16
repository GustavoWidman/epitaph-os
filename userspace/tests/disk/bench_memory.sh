# What stays in use once the ext4 /nix/store was listed, its files were read
# and the caches were dropped, as `bench` lines on /dev/console. Not judged.
PATH=/nix/profile/bin:/bin
exec bash -s <<'BENCH'
set -eu
console=/dev/console
[ -w "$console" ] || console=/dev/stderr
report() { echo "bench $1 $2 $3" > "$console"; }
field() { awk -v name="$1:" '$1 == name { print $2 }' /proc/meminfo; }
free_cold() {
    sync
    echo 3 > /proc/sys/vm/drop_caches
    sleep 1
    field MemFree
}
walk() { find /nix/store -type f -size -64k -exec cat {} + | wc -c > /dev/null; }

# The first round also loads what the script itself needs.
walk
before=$(free_cold)
walk
report tree_cached $((before - $(field MemFree))) KiB
report tree_left $((before - $(free_cold))) KiB
BENCH
