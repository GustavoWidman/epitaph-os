# Docker's iptables forwarding chains for two ordinary, non-internal
# networks without published ports and with inter-container traffic off.
. /libexec/store/setup.sh
. /libexec/store/bridge.sh
trap 'for name in fabric west east north south; do ip netns delete $name 2>/dev/null || true; done' EXIT
ip -n fabric link add br1 type bridge
ip -n fabric address add 10.85.0.1/24 dev br1
ip -n fabric link set br1 up
for name in north south; do
    ip netns add "$name"
    ip -n "$name" link set lo up
done
attach north 2 br1 10.85.0
attach south 3 br1 10.85.0
ip -n west route add default via 10.84.0.1
ip -n north route add default via 10.85.0.1
$fabric sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward
echo 1 > /proc/sys/net/bridge/bridge-nf-call-iptables'
other() { ip netns exec north ping -c 1 -W 1 10.85.0.3 >/dev/null; }
routed() { $west ping -c 1 -W 1 10.85.0.2 >/dev/null; }
other && routed || fail "the second network is unreachable"

cat > rules <<'RULES'
*filter
:INPUT ACCEPT [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:DOCKER - [0:0]
:DOCKER-BRIDGE - [0:0]
:DOCKER-CT - [0:0]
:DOCKER-FORWARD - [0:0]
:DOCKER-INTERNAL - [0:0]
:DOCKER-USER - [0:0]
-A FORWARD -j DOCKER-USER
-A FORWARD -j DOCKER-FORWARD
-A DOCKER ! -i br1 -o br1 -j DROP
-A DOCKER ! -i br0 -o br0 -j DROP
-A DOCKER-BRIDGE -o br1 -j DOCKER
-A DOCKER-BRIDGE -o br0 -j DOCKER
-A DOCKER-CT -o br1 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A DOCKER-CT -o br0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A DOCKER-FORWARD -j DOCKER-CT
-A DOCKER-FORWARD -j DOCKER-INTERNAL
-A DOCKER-FORWARD -j DOCKER-BRIDGE
-A DOCKER-FORWARD -i br0 -o br0 -j DROP
-A DOCKER-FORWARD -i br0 ! -o br0 -j ACCEPT
-A DOCKER-FORWARD -i br1 -o br1 -j DROP
-A DOCKER-FORWARD -i br1 ! -o br1 -j ACCEPT
COMMIT
RULES
$fabric iptables-restore < rules
is "Docker chains" "$($fabric iptables-save -t filter | grep -v '^#' | sed 's/\[.*\]/[0:0]/')" "$(cat rules)"
! crosses || fail "br0 allowed inter-container traffic"
! other || fail "br1 allowed inter-container traffic"
! routed || fail "traffic crossed from br0 to br1"
$fabric iptables -I DOCKER-USER -i br1 -o br1 -j ACCEPT
other || fail "the operator's exception did not take precedence"
