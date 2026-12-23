# A limit of memory is what its unit says, down to a byte, and the kernel
# rounds it down to pages. A slice with less than a page has no room for a
# process, so a service in it fails instead of running without the limit.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
units=/run/systemd/system
bin=/run/current-system/sw/bin
fail() {
    echo "$*"
    exit 1
}
trap 'systemctl stop tight.service tight.slice roomy.service || true
    systemctl reset-failed tight.service || true
    rm -f $units/tight.* $units/roomy.service
    systemctl daemon-reload' EXIT
mkdir -p $units
printf '[Slice]\nMemoryMax=1\n' > $units/tight.slice
printf '[Service]\nSlice=tight.slice\nExecStart=%s/sleep 600\n' $bin > $units/tight.service
printf '[Service]\nExecStart=%s/sleep 600\nMemoryMax=67108865\n' $bin > $units/roomy.service
systemctl daemon-reload

systemctl start roomy.service
limit=$(systemctl show -P MemoryMax roomy.service)
[ "$limit" = 67108865 ] || fail "MemoryMax= of roomy.service is '$limit'"
limit=$(cat /sys/fs/cgroup/system.slice/roomy.service/memory.max)
[ "$limit" = 67108864 ] || fail "memory.max of roomy.service is '$limit'"
[ "$(systemctl show -P ActiveState roomy.service)" = active ] || fail "roomy.service is down"

limit=$(systemctl show -P MemoryMax tight.slice)
[ "$limit" = 1 ] || fail "MemoryMax= of tight.slice is '$limit'"
systemctl start tight.slice
limit=$(cat /sys/fs/cgroup/tight.slice/memory.max)
[ "$limit" = 0 ] || fail "memory.max of tight.slice is '$limit'"
# Whether the start itself fails depends on how far the process gets.
timeout 60 systemctl start tight.service || true
tries=0
until [ "$(systemctl show -P ActiveState tight.service)" = failed ]; do
    tries=$((tries + 1))
    [ $tries -lt 100 ] || fail "$(systemctl status tight.service)"
    sleep 0.1
done
