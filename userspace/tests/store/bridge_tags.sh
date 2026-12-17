# VLAN devices above the two hosts send tagged frames over the same bridge.
. /libexec/store/setup.sh
. /libexec/store/bridge.sh
tagged() {
    ip -n "$1" link add link eth0 name vlan42 type vlan id 42
    ip -n "$1" address add 10.42.0.$2/24 dev vlan42
    ip -n "$1" link set vlan42 up
}
tagged west 2
tagged east 3
over_vlan() { $west ping -c 1 -W 1 10.42.0.3 >/dev/null; }
over_vlan || fail "tagged frames did not cross"
$fabric nft add table bridge tags
$fabric nft 'add chain bridge tags across { type filter hook forward priority 0; }'
$fabric nft add rule bridge tags across vlan id 42 counter drop
! over_vlan || fail "bridge missed the VLAN tag"
crosses || fail "untagged traffic matched the VLAN"
$fabric nft flush ruleset
$fabric sh -c 'cd /proc/sys/net/bridge
echo 1 > bridge-nf-call-iptables
echo 0 > bridge-nf-filter-vlan-tagged'
$fabric iptables -A FORWARD -d 10.42.0.3 -j DROP
over_vlan || fail "tagged frames reached iptables with the switch off"
$fabric sh -c 'echo 1 > /proc/sys/net/bridge/bridge-nf-filter-vlan-tagged'
! over_vlan || fail "tagged frames missed iptables"
$fabric iptables -F FORWARD
over_vlan || fail "VLAN tag lost passing through iptables"
