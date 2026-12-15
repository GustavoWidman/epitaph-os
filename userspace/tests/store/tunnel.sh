# wireguard-go: a tunnel between two network namespaces through TUN devices,
# with `wg` to set it up and `ss` to look at it.
. /libexec/store/setup.sh
mkdir -p /var/run
all="near far"
trap 'for name in $all; do
    pkill -f "wireguard-go wg-$name" 2>/dev/null || true
    ip netns delete $name 2>/dev/null || true
done' EXIT
dir=$(mktemp -d)

for name in $all; do
    ip netns add $name
    ip -n $name link set lo up
    wg genkey > $dir/$name
    wg pubkey < $dir/$name > $dir/$name.pub
done
ip -n near link add eth0 type veth peer name eth0 netns far
tunnel() {
    local name=$1 here=$2 peer=$3 there=$4
    ip -n $name address add 10.79.0.$here/24 dev eth0
    ip -n $name link set eth0 up
    ip netns exec $name wireguard-go wg-$name || fail "no tunnel in $name"
    ip netns exec $name wg set wg-$name listen-port 51820 private-key $dir/$name \
        peer $(cat $dir/$peer.pub) endpoint 10.79.0.$there:51820 allowed-ips 10.80.0.0/24
    ip -n $name address add 10.80.0.$here/24 dev wg-$name
    ip -n $name link set wg-$name up
}
tunnel near 1 far 2
tunnel far 2 near 1

# wireguard-go opens its port once it hears that its interface is up. What
# comes before is lost, and asked again after the ping below has given up.
for name in $all; do
    for i in $(seq 50); do
        port=$(ip netns exec $name ss -Huln4 sport = 51820 | tr -s ' ' | cut -d ' ' -f 4)
        [ -z "$port" ] || break
        sleep 0.1
    done
    is "ss" "$port" 0.0.0.0:51820
done

ip netns exec near ping -c 1 -W 5 10.80.0.2 > /dev/null || fail "no answer through the tunnel"
ip netns exec near wg show wg-near latest-handshakes | grep -q "$(cat $dir/far.pub)" \
    || fail "no handshake: $(ip netns exec near wg)"
ip -n near -d link show wg-near | grep -q "tun type tun " \
    || fail "details: $(ip -n near -d link show wg-near)"

stream near far 10.80.0.2 store_tunnel
stream near far 10.80.0.2 store_tunnel_back --reverse

# The interface goes with the program that made it.
pkill -f "wireguard-go wg-near"
for i in $(seq 50); do
    ip -n near link show wg-near > /dev/null 2>&1 || exit 0
    sleep 0.1
done
fail "the interface outlived its program"
