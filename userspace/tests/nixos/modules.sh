# A built-in is enough to make modprobe's negative condition fail.
set -eu
for module in configfs loop virtio_net cdrom sr_mod; do
    test "$(stat -c %a /sys/module/$module/uevent)" = 200
done
test "$(cat /sys/module/configfs/version)" = 0.0.2
test "$(stat -c %a /sys/module/configfs/version)" = 444
test "$(systemctl show -P ConditionResult modprobe@configfs.service)" = no
test "$(systemctl show -P ExecMainStatus modprobe@configfs.service)" = 0
case "$(uname -r)" in
    *epitaph*)
        test ! -d /sys/module/drm
        test ! -d /sys/module/efi_pstore
        test ! -e /sys/module/configfs/refcnt
        ;;
esac
