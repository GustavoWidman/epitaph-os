# The services boot gives this test a blank 16 MiB disk.
. /usr/lib/epitaph/lib
set -eu
if ! [ -e /sys/class/block/vda ] && [ -e /proc/modules ]; then
    # This initramfs carries no modules, and some Linux builds have
    # virtio_blk as one.
    echo "this Linux kernel has no built-in virtio_blk"
    exit 77
fi
same sectors "$(cat /sys/class/block/vda/size)" 32768
unit=dev-vda.swap
file=/run/systemd/system/$unit
link=/dev/disk/by-label/testswap
cp /etc/fstab /run/swap-fstab
cleanup() {
    swapoff /dev/vda 2>/dev/null || true
    rm -f "$file" "$link"
    mv /run/swap-fstab /etc/fstab
    systemctl daemon-reload
}
trap cleanup EXIT
mkdir -p /run/systemd/system
cat > "$file" <<'UNIT'
[Swap]
What=/dev/vda
Priority=4
Options=discard=once,pri=13
UNIT
systemctl daemon-reload
if systemctl start "$unit"; then fail 'blank disk accepted'; fi
property "$unit" Result exit-code
journalctl -u "$unit" | grep 'swapon /dev/vda.*os error 22'
mkswap /dev/vda
systemctl start "$unit"
property "$unit" ActiveState active
property "$unit" Priority 13
property "$unit" Result success
systemctl status "$unit" | grep -q "What: /dev/vda"
grep '^/dev/vda[[:space:]].*[[:space:]]13$' /proc/swaps
systemctl stop "$unit"
if grep -q '^/dev/vda[[:space:]]' /proc/swaps; then fail 'area still active'; fi

# Stand in for the link udev would make. The kernel reports /dev/vda
# even when fstab refers to the device by its label.
rm "$file"
mkdir -p /dev/disk/by-label
ln -s /dev/vda "$link"
echo "LABEL=testswap none swap noauto,pri=5" >> /etc/fstab
unit='dev-disk-by\x2dlabel-testswap.swap'
systemctl daemon-reload
property "$unit" What "$link"
systemctl start "$unit"
grep '^/dev/vda[[:space:]].*[[:space:]]5$' /proc/swaps
systemctl stop "$unit"

# The only notification PID 1 receives here is from /proc/swaps.
swapon /dev/vda
until_ is "$unit" active
swapoff /dev/vda
until_ is "$unit" inactive
