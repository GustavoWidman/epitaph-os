# A command failure must survive successful commands and later snippets.
set -eu
if [ "$(cat /etc/test-suite)" != nixos ]; then
    echo "only compiled activation defers snippets"
    exit 77
fi

unit=epitaph-after-boot.service
dir=/run/test-after-boot
systemctl is-active "$unit"
restore() {
    rm -rf "$dir"
    systemctl restart "$unit"
    systemctl is-active "$unit"
}
trap restore EXIT
mkdir "$dir"
if systemctl restart "$unit"; then
    echo "expected $unit to fail"
    exit 1
fi
systemctl is-failed "$unit"
test "$(cat "$dir/marker")" = "$(printf 'continued\nfinished')"
journalctl --sync
journalctl -b -u "$unit" --no-pager -o cat |
    grep -Fx "Activation script snippet 'testFailure' failed (1)"
