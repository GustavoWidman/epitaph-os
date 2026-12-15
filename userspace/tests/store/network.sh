# iproute2: a network namespace with a wire to the machine's, as a container
# has one.
. /libexec/store/setup.sh
mkdir -p /var/run
trap 'ip netns delete box 2>/dev/null || true; ip link delete out 2>/dev/null || true' EXIT

ip netns add box
ip link add out type veth peer name in
ip link set in netns box
ip address add 10.77.0.1/24 dev out
ip link set out up
ip -n box address add 10.77.0.2/24 dev in
ip -n box link set in name eth0
ip -n box link set eth0 address 02:00:00:00:00:77 mtu 1400 up
ip -n box link set lo up
ip -n box route add default via 10.77.0.1

is "ip netns list" "$(ip netns list | cut -d ' ' -f 1)" box
is "its addresses" "$(ip -n box -br -4 address | tr -s ' ')" \
    "lo UNKNOWN 127.0.0.1/8 
eth0@if$(cat /sys/class/net/out/ifindex 2>/dev/null || ip -o link show out | cut -d : -f 1) UP 10.77.0.2/24 "
is "its routes" "$(ip -n box route)" "default via 10.77.0.1 dev eth0 
10.77.0.0/24 dev eth0 proto kernel scope link src 10.77.0.2 "
is "its link" "$(ip -n box -o link show eth0 | grep -o 'mtu [0-9]*\|link/ether [0-9a-f:]*')" \
    "mtu 1400
link/ether 02:00:00:00:00:77"
ping -c 1 -W 2 10.77.0.2 > /dev/null || fail "no answer from the box"
ip netns exec box ping -c 1 -W 2 10.77.0.1 > /dev/null || fail "no answer to the box"
ip neighbor show dev out | grep -q 02:00:00:00:00:77 || fail "no neighbor: $(ip neighbor)"

ip netns delete box
for i in $(seq 50); do
    ip link show out > /dev/null 2>&1 || exit 0
    sleep 0.1
done
fail "the wire outlived the box"
