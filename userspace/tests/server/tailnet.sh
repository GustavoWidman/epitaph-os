# A kernel TUN and a userspace network stack join the same local Headscale.
PATH=$PATH:/run/current-system/sw/bin
set -e
dir=$(mktemp -d)
socket=$dir/peer.sock
peer() { tailscale --socket="$socket" "$@"; }
cleanup() {
    result=$?
    if [ "$result" != 0 ]; then
        journalctl -b -u tailscaled -u headscale -u tailnet-peer --no-pager -n 50
    fi
    # The other Tailscale tests start with a logged-out system daemon.
    timeout 20 tailscale logout || result=1
    systemctl stop tailnet-peer || result=1
    rm -rf "$dir"
    exit "$result"
}
systemd-run --quiet --unit=tailnet-peer --setenv=TS_DEBUG_USE_DERP_HTTP=true \
    "$(command -v tailscaled)" --tun=userspace-networking --statedir="$dir" \
    --socket="$socket" --port=41642 --socks5-server=127.0.0.1:11080 --no-logs-no-support
trap cleanup EXIT
user=$(headscale users create guest -o json | jq -er .id)
join() {
    key=$(headscale preauthkeys create --user "$user" -o json | jq -er .key)
    "$1" up --login-server=http://127.0.0.1:8085 --auth-key="$key" \
        --hostname="$2" --accept-dns=false --timeout=30s
}
join tailscale kernel &
first=$!
join peer userspace
wait "$first"

# A node can be running before the control server sends the other node's map.
ready() {
    tailscale status --json > "$dir/kernel"
    peer status --json > "$dir/peer"
    jq -es '
        def sees($other):
            .BackendState == "Running" and
            .Peer[$other.Self.PublicKey].TailscaleIPs == $other.TailscaleIPs;
        .[0] as $k | .[1] as $p |
        $k.TUN and ($p.TUN | not) and ($k | sees($p)) and ($p | sees($k))
    ' "$dir/kernel" "$dir/peer" > /dev/null
}
for attempt in $(seq 40); do
    ready && break
    [ "$attempt" -lt 40 ] || { echo "missing peer"; exit 1; }
    sleep 0.1
done
kernel4=$(jq -er '.TailscaleIPs[] | select(contains("."))' "$dir/kernel")
kernel6=$(jq -er '.TailscaleIPs[] | select(contains(":"))' "$dir/kernel")
peer4=$(jq -er '.TailscaleIPs[] | select(contains("."))' "$dir/peer")
echo "$kernel4" | grep -Eq '^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.'
echo "$kernel6" | grep -q '^fd7a:115c:a1e0:'
ip -o addr show dev tailscale0 > "$dir/addresses"
grep -F "inet $kernel4/32 " "$dir/addresses"
grep -F "inet6 $kernel6/128 " "$dir/addresses"
# The daemon clears the nominal TUN link speed with ethtool.
grep -x -- -1 /sys/class/net/tailscale0/speed

for family in -4 -6; do
    ip "$family" rule | awk '$1+0 >= 5200 && $1+0 < 5300 { $1=$1; print }' > "$dir/rules"
    diff -u - "$dir/rules" <<'RULES'
5210: from all fwmark 0x80000/0xff0000 lookup main
5230: from all fwmark 0x80000/0xff0000 lookup default
5250: from all fwmark 0x80000/0xff0000 unreachable
5270: from all lookup 52
RULES
done
ip route show table 52 | awk '{$1=$1; print}' | sort > "$dir/routes"
printf '%s dev tailscale0\n' "$peer4" 100.100.100.100 | sort | diff -u - "$dir/routes"
ip -6 route show table 52 | awk '{$1=$1; print}' | sort > "$dir/routes"
diff -u - "$dir/routes" <<'ROUTES'
fd7a:115c:a1e0::/48 dev tailscale0 metric 1024 pref medium
fd7a:115c:a1e0::53 dev tailscale0 metric 1024 pref medium
ROUTES
for tool in iptables ip6tables; do
    "$tool" -S ts-input
    "$tool" -S ts-forward
    "$tool" -t nat -S ts-postrouting
done

# A direct pong names the peer's UDP endpoint, including its listen port.
direct() {
    pong=$("$1" ping --c=4 --timeout=1s "$2")
    echo "$pong"
    echo "$pong" | grep -Eq "^pong from .* via [^ ]+:$3 in "
}
direct tailscale "$peer4" 41642
direct peer "$kernel4" 41641

# Userspace networking forwards inbound TCP to loopback and exports a SOCKS5
# proxy for outbound TCP. Require the latter to arrive from the peer address.
head -c 393216 /dev/urandom > "$dir/data"
cat > "$dir/serve" <<'SCRIPT'
while read -r line && [ "$line" != $'\r' ]; do :; done
printf 'HTTP/1.0 200 OK\r\nContent-Length: 393216\r\n\r\n'
cat "$(dirname "$0")/data"
SCRIPT
transfer() {
    listen=$1
    target=$2
    shift 2
    timeout 6 socat "TCP4-LISTEN:18482,bind=$listen,reuseaddr" "EXEC:/bin/sh $dir/serve" &
    server=$!
    for _ in $(seq 40); do
        ss -lntH 'sport = :18482' | grep -q LISTEN && break
        sleep 0.05
    done
    curl --max-time 4 -fsS "$@" \
        "http://$target:18482/" -o "$dir/got"
    wait "$server"
    cmp "$dir/data" "$dir/got"
    rm "$dir/got"
}
transfer 127.0.0.1 "$peer4"
transfer "$kernel4,range=$peer4/32" "$kernel4" --socks5 127.0.0.1:11080
