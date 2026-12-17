# busybox ping of the host through QEMU's user network: one echo request,
# one reply. QEMU answers echo requests to its own addresses itself.
. /etc/test-net
out=$(ping -c 1 -W 2 "$host" 2>&1)
case "$out" in
*"1 packets received"*) ;;
*) echo "ping -c 1 -W 2 $host printed:" $out >&2; exit 1 ;;
esac
echo "$out" | awk -F '[=/]' '/min\/avg\/max/ {print "bench idle_ping", $(NF-1), "ms"}' >/dev/console
