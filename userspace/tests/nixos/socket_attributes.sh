# The varlink registry entry has a different role from the listening fd.
socket=/run/udev/io.systemd.Udev
[ -S "$socket" ] || exit 1
case "$(uname -r)" in
    *epitaph*)
        if [ "$(readlink /proc/1/exe)" = /usr/lib/epitaph/init ]; then
            systemctl show -P SettingsNotApplied systemd-udevd-varlink.socket |
                grep -x 'XAttrEntryPoint XAttrListen' || exit 1
        fi
        ;;
    *) [ "$(getfattr --only-values -n user.varlink "$socket")" = entrypoint ] || exit 1 ;;
esac
