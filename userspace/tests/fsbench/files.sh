# The times to create 10,000 files of 1 KiB in one ext4 directory and to
# remove them with `rm -rf`, each through a `sync`, printed as `bench`
# lines to /dev/console. Not judged beyond the count.
PATH=/nix/profile/bin:/bin
exec bash -s <<'BENCH'
set -eu
console=/dev/console
[ -w "$console" ] || console=/dev/stderr
micros() { local now=$EPOCHREALTIME; echo "${now/./}"; }
report() { echo "bench $1 $2 $3" > "$console"; }

dir=/bench-files
block=$(head -c 1024 /fixtures/random | base64 -w0 | head -c 1024)
start=$(micros)
mkdir $dir
for n in $(seq 10000); do
    printf '%s' "$block" > $dir/file-$n
done
sync
report create_10000_files $(( ($(micros) - start) / 1000 )) ms
count=$(ls $dir | wc -l)
[ "$count" -eq 10000 ] || { echo "created $count files" >&2; exit 1; }

start=$(micros)
rm -rf $dir
sync
report rm_rf_10000_files $(( ($(micros) - start) / 1000 )) ms
[ ! -e $dir ] || { echo "$dir survived rm -rf" >&2; exit 1; }
BENCH
