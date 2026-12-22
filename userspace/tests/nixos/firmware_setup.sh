# logind asks the firmware for its setup at the next start, as
# `systemctl reboot --firmware-setup` has it do before it reboots.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
vars=/sys/firmware/efi/efivars
wanted=$vars/OsIndications-8be4df61-93ca-11d2-aa0d-00e098032b8c
ask() {
    busctl call org.freedesktop.login1 /org/freedesktop/login1 \
        org.freedesktop.login1.Manager "$@"
}
can=$(ask CanRebootToFirmwareSetup)
if ! test -d /sys/firmware/efi; then
    # A machine that started without UEFI.
    test "$can" = 's "na"'
    exit 0
fi
test "$can" = 's "yes"'
grep -q "^efivarfs $vars efivarfs rw,nosuid,nodev,noexec" /proc/mounts
ask SetRebootToFirmwareSetup b true
test "$(od -An -tx1 "$wanted" | tr -d ' ')" = 070000000100000000000000
ask SetRebootToFirmwareSetup b false
test "$(od -An -tx1 "$wanted" | tr -d ' ')" = 070000000000000000000000
