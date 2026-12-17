# Console tools operate on numbered terminals while the runner keeps its UART.
. /libexec/store/setup.sh
mountpoint -q /sys || mount -t sysfs none /sys
tty=/dev/tty1
dumpkeys -C "$tty" --keys-only > /tmp/keymap
grep -q 'keycode' /tmp/keymap || fail "empty keymap"
printf 'keycode 30 = q Q\n' | loadkeys -C "$tty" -
dumpkeys -C "$tty" --keys-only > /tmp/reloaded
grep -Eq 'keycode +30 +=.*q' /tmp/reloaded || fail "loadkeys did not change key 30"
chvt -C "$tty" 2
is "foreground console" "$(cat /sys/class/tty/tty0/active)" tty2
is "fgconsole" "$(fgconsole -C "$tty")" 2
chvt -C "$tty" 1
deallocvt -C "$tty" 2
openvt -c 3 -w -- /bin/sh -c 'tty > /tmp/openvt'
is "openvt" "$(cat /tmp/openvt)" /dev/tty3
font=$(package setfont)/share/consolefonts/lat9u-16.psfu.gz
[ -s "$font" ] || fail "missing console font"
if setfont -C "$tty" "$font" 2>/tmp/setfont-error; then
    setfont -C "$tty" -o /tmp/font
    [ -s /tmp/font ] || fail "no saved font"
    echo "setfont saved the console font" > /dev/console
else
    cat /tmp/setfont-error > /dev/console
    [ -e /proc/modules ] && [ "$(uname -m)" = aarch64 ] &&
        grep -q 'Unable to load such font with such kernel version' /tmp/setfont-error ||
        fail "setfont on the firmware display"
    echo "Linux console has no loadable font" > /dev/console
fi
