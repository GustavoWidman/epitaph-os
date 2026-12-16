# The two intervals in which systemd can wait for a serial terminal or
# throttle mount jobs. Its timestamps are in microseconds since boot.
set -eu
if [ "$(cat /etc/test-suite)" = nixos ]; then
    echo "only systemd records the boot phases"
    exit 77
fi

stamp() {
    value=$(systemctl show --value -p "$@")
    [ "$value" -gt 0 ] || { echo "no timestamp for $*" >&2; exit 1; }
    echo "$value"
}

start=$(stamp UserspaceTimestampMonotonic)
generators=$(stamp GeneratorsStartTimestampMonotonic)
loaded=$(stamp UnitsLoadFinishTimestampMonotonic)
ready=$(stamp ActiveEnterTimestampMonotonic local-fs-pre.target)
mount=$(stamp InactiveExitTimestampMonotonic run-wrappers.mount)

# Allow for slow CPUs by giving each gap the time it took this machine
# to run its generators and load all units, plus scheduling slack.
limit=$((loaded - generators + 250000))
console=$((generators - start))
wrappers=$((mount - ready))
echo "before generators ${console}us, waiting to mount /run/wrappers ${wrappers}us, limit ${limit}us"
[ "$console" -le "$limit" ] && [ "$wrappers" -le "$limit" ]
