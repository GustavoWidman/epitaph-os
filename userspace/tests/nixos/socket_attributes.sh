# The varlink registry entry has a different role from the listening fd.
socket=/run/udev/io.systemd.Udev
[ -S "$socket" ] || exit 1
[ "$(getfattr --only-values -n user.varlink "$socket")" = entrypoint ] || exit 1
if [ "$(readlink /proc/1/exe)" = /usr/lib/epitaph/init ]; then
    refused=$(systemctl show -P SettingsNotApplied systemd-udevd-varlink.socket) || exit 1
    [ -z "$refused" ] || exit 1
fi
