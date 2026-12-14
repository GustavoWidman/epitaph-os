# Timings of the glibc programs, each printed as one line
# `bench <name> <value> <unit>` to /dev/console, where it lands in the boot's
# log on any kernel. The numbers are not judged; the hash is.
PATH=/nix/profile/bin:/bin
exec bash -s <<'BENCH'
set -eu
console=/dev/console
[ -w "$console" ] || console=/dev/stderr
micros() { local now=$EPOCHREALTIME; echo "${now/./}"; }
report() { echo "bench $1 $2 $3" > "$console"; }

runs=10
start=$(micros)
for ((i = 0; i < runs; i++)); do bash -c true; done
report bash_c_true $(( ($(micros) - start) / runs )) us

runs=3
start=$(micros)
for ((i = 0; i < runs; i++)); do python3 -c pass; done
report python3_c_pass $(( ($(micros) - start) / runs )) us

head -c 67108864 /dev/zero > /tmp/big
runs=1
start=$(micros)
for ((i = 0; i < runs; i++)); do
    sum=$(sha256sum /tmp/big)
    if [ "${sum%% *}" != 3b6a07d0d404fab4e23b6d34bc6696a6a312dd92821332385e5af7c01c421351 ]; then
        echo "sha256sum of 64 MiB of zeros is ${sum%% *}" >&2
        exit 1
    fi
done
report sha256sum_64mib $(( ($(micros) - start) / runs / 1000 )) ms
rm /tmp/big
BENCH
