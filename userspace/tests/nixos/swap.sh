# swapDevices supplies both an fstab entry and the service that makes the file.
set -eu
PATH=$PATH:/run/current-system/sw/bin
unit=var-lib-swapfile.swap
area() {
    awk '$1 == "/var/lib/swapfile" && $2 == "file" && $5 == 17 { found=1 } END { exit !found }' /proc/swaps
}
systemctl is-active swap.target
area
test "$(systemctl show -P ActiveState "$unit")" = active
test "$(systemctl show -P What "$unit")" = /var/lib/swapfile
test "$(systemctl show -P Result "$unit")" = success
systemctl stop "$unit"
test "$(systemctl show -P ActiveState "$unit")" = inactive
if grep -q '^/var/lib/swapfile[[:space:]]' /proc/swaps; then exit 1; fi
# Leave the boot state intact for the switch and shutdown tests.
systemctl start "$unit"
area
