# Read the live byte limit while the guest uploads 16 MiB four times, or as
# many times as the first argument says.
set -eu
PATH=/nix/profile/bin:/bin
. /etc/test-net
mkdir -p /sys
[ -d /sys/class/net ] || mount -t sysfs none /sys
dir=/sys/class/net/eth0/queues/tx-0/byte_queue_limits
trap 'rm -f /tmp/bql-ping /tmp/bql-data /tmp/bql-rates' EXIT
busybox dd if=/dev/zero of=/tmp/bql-data bs=1M count=16 2>/dev/null
(
    i=0
    while [ "$i" -lt "${1:-4}" ]; do
        curl -fsS -w '%{speed_upload}\n' -H "Expect:" -T /tmp/bql-data -o /dev/null "http://$host:$http_port$big_path"
        i=$((i + 1))
    done
) >/tmp/bql-rates &
transfer=$!
busybox ping -i 0.01 -c 8 -W 2 "$host" > /tmp/bql-ping
limit=$(cat "$dir/limit")
bytes=$(cat "$dir/inflight")
wait "$transfer"
awk '{sum += $1} END {printf "bench upload_16mib %.1f MiB/s\n", sum / NR / 1048576}' /tmp/bql-rates >/dev/console
delay=$(sed -n 's|.* = [0-9.]*/\([0-9.]*\)/.*|\1|p' /tmp/bql-ping)
[ -n "$delay" ] && [ "$limit" -ge 0 ] && [ "$bytes" -ge 0 ] || exit 1
echo "bench virtio_ping $delay ms" > /dev/console
echo "virtio tx byte limit $limit inflight $bytes" > /dev/console

# The bounds and the time that slack has to last can be set. Linux keeps the
# time in ticks, so it is a whole number of them at any rate it ticks at.
for setting in limit_min=3000 limit_max=90000 hold_time=2000; do
    file=$dir/${setting%=*}
    old=$(cat "$file")
    echo "${setting#*=}" > "$file"
    [ "$(cat "$file")" = "${setting#*=}" ] || exit 1
    echo "$old" > "$file"
done
! echo 1879048193 > "$dir/limit_max" || exit 1
! echo 1 > "$dir/inflight" || exit 1
