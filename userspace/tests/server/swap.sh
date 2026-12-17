# systemd makes and turns on the swap file of the system's swapDevices, and
# swapon and free report it.
PATH=$PATH:/run/current-system/sw/bin
set -e
systemctl is-active var-lib-swapfile.swap
[ "$(swapon --show=NAME,TYPE --noheadings --raw)" = "/var/lib/swapfile file" ]
size=$(awk '$1 == "/var/lib/swapfile" { print $3 }' /proc/swaps)
[ "$size" -gt 30000 ]
[ "$(free -k | awk '$1 == "Swap:" { print $2 }')" = "$size" ]
