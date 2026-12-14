# The time busybox `tar` takes to unpack /fixtures/closure.tar, the nix
# closure of coreutils, onto ext4 and `sync`, printed as a `bench` line to
# /dev/console. Checks that the unpacked `ls` runs.
PATH=/nix/profile/bin:/bin
exec bash -s <<'BENCH'
set -eu
console=/dev/console
[ -w "$console" ] || console=/dev/stderr
micros() { local now=$EPOCHREALTIME; echo "${now/./}"; }
report() { echo "bench $1 $2 $3" > "$console"; }

dir=/bench-untar
mkdir $dir
start=$(micros)
busybox tar -xf /fixtures/closure.tar -C $dir
sync
report untar_coreutils_closure $(( ($(micros) - start) / 1000 )) ms
ls=$(echo $dir/nix/store/*-coreutils-*/bin/ls)
"$ls" / > /dev/null
rm -rf $dir
sync
BENCH
