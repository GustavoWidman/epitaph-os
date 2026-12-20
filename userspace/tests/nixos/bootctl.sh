# Use the installed generation's bootctl. The machine under test has no
# persistent EFI variables, so install only to its disposable ESP.
set -eu
systemctl is-active boot.mount
grep -q ' /boot vfat rw' /proc/mounts
test "$(stat -c %a /boot)" = 700
/etc/test-bootctl --esp-path=/boot --no-variables install
/etc/test-bootctl --esp-path=/boot --no-pager status
case "$(uname -m)" in
    aarch64) arch=aa64 ;;
    x86_64) arch=x64 ;;
    *) exit 1 ;;
esac
test -s "/boot/EFI/systemd/systemd-boot$arch.efi"
/etc/test-cmp "/boot/EFI/systemd/systemd-boot$arch.efi" "/boot/EFI/BOOT/boot$arch.efi"
