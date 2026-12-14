# busybox udhcpc leases 10.0.2.15/24 from QEMU's user network through
# /etc/udhcpc.script, which applies the address, the default route and the
# DNS servers; busybox ip and /proc/net/route then show them. The net
# boot runs this test first and the others use its lease. Prints the time
# from boot to the lease, read from /proc/uptime when the script applies
# it, as `bench lease_boot_ms <ms> ms`.
. /etc/test-net
console=/dev/console
[ -w "$console" ] || console=/dev/stderr
# The reason is the last line of output: the outputs it quotes go on one.
fail() { echo "$*" | tr "\n" " " >&2; echo >&2; exit 1; }

cat > /tmp/udhcpc-timed.sh <<'SCRIPT'
#!/bin/sh
[ "$1" = bound ] && cat /proc/uptime > /tmp/lease-uptime
exec /etc/udhcpc.script "$@"
SCRIPT
chmod +x /tmp/udhcpc-timed.sh
out=$(udhcpc -i eth0 -n -q -t 5 -T 1 -s /tmp/udhcpc-timed.sh 2>&1) || fail "udhcpc got no lease: $out"
lease_ms=$(awk '{ printf "%d", $1 * 1000 }' /tmp/lease-uptime)
rm /tmp/udhcpc-timed.sh /tmp/lease-uptime

addr=$(ip -4 addr show dev eth0)
case "$addr" in
*" inet 10.0.2.15/24 "*) ;;
*) fail "ip addr shows no 10.0.2.15/24 on eth0: $addr" ;;
esac
routes=$(ip route)
case "$routes" in
*"default via $host dev eth0"*) ;;
*) fail "ip route shows no default route through $host: $routes" ;;
esac
link=$(ip link show eth0)
case "$link" in
*"<"*UP*">"*"link/ether $mac "*) ;;
*) fail "ip link shows eth0 down or without $mac: $link" ;;
esac
# Linux's format: addresses in hex in the machine's byte order, little
# endian on both arches; flags RTF_UP, and RTF_GATEWAY for the default.
table=$(awk '$1 == "eth0" { print $2, $3, $4, $8 }' /proc/net/route)
for want in "00000000 0202000A 0003 00000000" "0002000A 00000000 0001 00FFFFFF"; do
    case "$table" in
    *"$want"*) ;;
    *) fail "/proc/net/route has no eth0 route $want: $(cat /proc/net/route)" ;;
    esac
done
echo "bench lease_boot_ms $lease_ms ms" > "$console"
