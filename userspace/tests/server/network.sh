# dhcpcd has an address for the network card over DHCP, one from a router's
# IPv6 prefix with the route out, and resolvconf has written down the name
# server of the configuration.
PATH=$PATH:/run/current-system/sw/bin
# The card's name has its PCI slot, which the disks of the machine decide.
card=$(ip -br link | sed -n 's/ .*52:54:00:12:34:56.*//p')
said=$(ip -4 -o address show scope global; ip -4 route show; ip -6 -o address show; ip -6 route show; cat /etc/resolv.conf)
echo "$said"
failed=0
while read -r line; do
    echo "$said" | grep -q -- "$line" || { echo "no '$line'"; failed=1; }
done <<LINES
inet 10\.0\.2\.15/24 .*dynamic
^10\.0\.2\.0/24 dev $card proto dhcp
inet6 fe80::5054:ff:fe12:3456/64
inet6 fec0::5054:ff:fe12:3456/64
^fec0::/64 dev $card proto ra
^default via fe80::2 dev $card proto ra
^nameserver 10\.0\.2\.3$
LINES
exit $failed
