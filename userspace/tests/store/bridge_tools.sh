# ebtables and arptables with the nf_tables backend from nixpkgs.
. /libexec/store/setup.sh
. /libexec/store/bridge.sh
eb="$fabric ebtables-nft"
arp="$fabric arptables-nft"
$eb -A FORWARD -i port-west -o port-east -p IPv4 --ip-dst 10.84.0.3 -j DROP
! crosses || fail "ebtables ip"
$eb -L FORWARD --Lx > listed
is "ebtables" "$(cat listed)" "Bridge table: filter

Bridge chain: FORWARD, entries: 1, policy: ACCEPT
-p IPv4 -i port-west -o port-east --ip-dst 10.84.0.3 -j DROP"
$eb -F FORWARD
crosses || fail "ebtables flush"
$eb -A FORWARD -p LENGTH --802_3-sap 0x42 -j DROP
$eb -A FORWARD -d 01:80:c2:00:00:00 --stp-type 0 -j DROP
$eb -A FORWARD --among-src 02:00:00:00:00:0a,02:00:00:00:00:0b -j DROP
$eb -A FORWARD --nflog --nflog-group 7 -j CONTINUE
$eb -A FORWARD -p IPv6 --ip6-proto tcp --ip6-dport 22 -j DROP
$eb -A FORWARD -p ARP --arp-op Request -j ACCEPT
$eb -A FORWARD -p 802_1Q --vlan-id 22 -j DROP
$eb -A FORWARD --pkttype-type broadcast -j ACCEPT
$eb -A FORWARD --limit 5/s -j CONTINUE
$eb -A FORWARD -i port-west -j mark --mark-set 42 --mark-target CONTINUE
$eb -A FORWARD --mark 42 -j DROP
! crosses || fail "ebtables mark"
$eb -F FORWARD
$eb -t nat -A PREROUTING -p ARP --arp-ip-dst 10.84.0.99 -j arpreply --arpreply-mac 02:00:00:00:00:01
$eb -t nat -A PREROUTING -p IPv4 --ip-dst 10.84.0.99 -j redirect
$eb -t nat -A PREROUTING -p IPv4 --ip-dst 10.84.0.98 -j dnat --to-dst 02:00:00:00:00:01
$eb -t nat -A POSTROUTING -p IPv4 --ip-src 10.84.0.98 -j snat --to-src 02:00:00:00:00:02
$eb -t nat -L >/dev/null
$arp -A INPUT --opcode Request -j DROP
! $west ping -c 1 -W 1 10.84.0.1 >/dev/null || fail "arptables input"
$arp -F INPUT
$arp -A OUTPUT -d 10.84.0.2 -j mangle --mangle-ip-s 10.84.0.99
$arp -L -n >/dev/null
