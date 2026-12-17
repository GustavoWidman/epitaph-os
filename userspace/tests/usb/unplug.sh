# Unplug only after the first bytes have arrived. Limit the rate so
# that even a slow monitor can act before the transfer ends.
set -eu
PATH=/nix/profile/bin:/bin
. /etc/test-net
out=/tmp/usb-download
curl -fsS --limit-rate 1M --max-time 4 -o "$out" "http://$host:$http_port$big_path" &
reader=$!
trap 'kill "$reader" 2>/dev/null || true; rm -f "$out"' EXIT
until [ -s "$out" ]; do
    kill -0 "$reader"
    sleep 0.02
done
echo "usb-test remove-network" >/dev/console
tries=100
while [ -e /sys/class/net/eth0 ]; do
    tries=$((tries-1))
    [ "$tries" -gt 0 ] || { echo "eth0 survived unplug" >&2; exit 1; }
    sleep 0.02
done
if ip link show eth0 2>/dev/null; then exit 1; fi
if wait "$reader"; then exit 1; fi
[ "$(wc -c < "$out")" -lt 16777216 ]
