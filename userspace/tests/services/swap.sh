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
trap 'swapoff /dev/vda 2>/dev/null || true; rm -f "$file"; systemctl daemon-reload' EXIT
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
grep '^/dev/vda[[:space:]].*[[:space:]]13$' /proc/swaps
systemctl stop "$unit"
if grep -q '^/dev/vda[[:space:]]' /proc/swaps; then fail 'area still active'; fi

# The only notification PID 1 receives here is from /proc/swaps.
swapon /dev/vda
until_ is "$unit" active
swapoff /dev/vda
until_ is "$unit" inactive
