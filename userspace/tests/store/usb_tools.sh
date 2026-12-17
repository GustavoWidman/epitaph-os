# Standard discovery tools on the QEMU USB keyboard.
. /libexec/store/setup.sh
mountpoint -q /sys || mount -t sysfs none /sys
keyboard=
for i in $(seq 60); do
    for vendor in /sys/bus/usb/devices/*/idVendor; do
        [ -f "$vendor" ] && [ "$(cat "$vendor")" = 0627 ] && keyboard=${vendor%/*}
    done
    [ -z "$keyboard" ] || break
    sleep 0.05
done
[ -n "$keyboard" ] || fail "no keyboard"
node=$(printf '/dev/bus/usb/%03d/%03d' "$(cat "$keyboard/busnum")" "$(cat "$keyboard/devnum")")
[ -c "$node" ] || fail "no $node"
cmp "$keyboard/descriptors" "$node" || fail "descriptor files disagree"
lsusb -t | tee /dev/console | grep -q usbhid || fail "no HID interface"
lsusb -v -d 0627:0001 > /tmp/usb-list
grep -E 'idVendor|idProduct|bInterfaceClass' /tmp/usb-list > /dev/console
grep -q 'idVendor.*0x0627' /tmp/usb-list || fail "wrong vendor"
grep -q 'bInterfaceClass.*3' /tmp/usb-list || fail "wrong class"
udevadm info --query=property --path="$keyboard" > /tmp/usb-properties
grep -E '^(DEVTYPE|PRODUCT|TYPE|DEVNAME)=' /tmp/usb-properties > /dev/console
grep -qx DEVTYPE=usb_device /tmp/usb-properties || fail "wrong device type"
grep -q '^PRODUCT=627/1/' /tmp/usb-properties || fail "wrong product"
for input in /dev/input/event*; do
    # The x86 machine can also have a PS/2 keyboard.
    bus=/sys/class/input/${input##*/}/device/id/bustype
    [ ! -r "$bus" ] || [ "$(cat "$bus")" = 0003 ] || continue
    if evtest --query "$input" EV_KEY KEY_A; then
        echo "evtest $input KEY_A up" > /dev/console
        exit 0
    fi
done
fail "no keyboard event node"
