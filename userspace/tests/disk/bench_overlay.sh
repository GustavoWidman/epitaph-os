# The time `find` and `python3 -c pass` take through an overlay of 20
# layers with the files of /nix dealt out among them, so that every
# directory is merged, beside what they take on the ext4 itself, from a
# cold page cache and warm. Printed as `bench` lines to /dev/console. Not
# judged, but for what `find` lists. Skipped where a warm `find` takes so
# long that the machine must be an emulated one: its times say nothing, and
# there is not enough time for them all.
PATH=/nix/profile/bin:/bin
exec bash -s <<'BENCH'
set -eu
console=/dev/console
[ -w "$console" ] || console=/dev/stderr
micros() { local now=$EPOCHREALTIME; echo "${now/./}"; }
report() { echo "bench $1 $2 $3" > "$console"; }
cold() { echo 3 > /proc/sys/vm/drop_caches; }
run() {
    local name=$1 runs=$2 start
    shift 2
    start=$(micros)
    for ((i = 0; i < runs; i++)); do "$@" > /dev/null; done
    report "$name" $(( ($(micros) - start) / runs )) us
}

find /nix > /dev/null
start=$(micros)
entries=$(find /nix | wc -l)
if [ $(($(micros) - start)) -gt 100000 ]; then
    echo "a machine too slow to time" >&2
    exit 77
fi

python3 - <<'LAYERS'
import os
count = made = 0
known = set()
for dir, dirs, files in os.walk("/nix"):
    os.makedirs(f"/overlay-bench/l0{dir}", exist_ok=True)
    for name in files + [name for name in dirs if os.path.islink(f"{dir}/{name}")]:
        into = f"/overlay-bench/l{made % 20}{dir}"
        made += 1
        if into not in known:
            os.makedirs(into, exist_ok=True)
            known.add(into)
        os.link(f"{dir}/{name}", f"{into}/{name}", follow_symlinks=False)
LAYERS
cd /overlay-bench
mkdir merged
layers=$(for n in {0..19}; do printf ":/overlay-bench/l$n/nix"; done)
measure() {
    cold
    run "find_$1_cold" 1 find /nix
    run "find_$1_warm" 5 find /nix
    run "stat_$1_warm" 5 find /nix -size +1000000000k
    cold
    run "python3_$1_cold" 1 python3 -c pass
    run "python3_$1_warm" 20 python3 -c pass
}
measure ext4
mount -t overlay overlay -o "lowerdir=${layers:1}" merged
export -f cold run measure micros report
export console entries
unshare -m bash -euc '
    mount --bind /overlay-bench/merged /nix
    measure overlay
    listed=$(find /nix | wc -l)
    [ "$listed" = "$entries" ] || { echo "$listed entries of $entries" >&2; exit 1; }'
umount merged
rm -r /overlay-bench
BENCH
