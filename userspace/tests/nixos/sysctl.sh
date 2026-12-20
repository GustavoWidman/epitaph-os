# Only the compiled manager handles the first start in process.
set -eu
if [ "$(cat /etc/test-suite)" = nixos ]; then
    unit=systemd-sysctl.service
    systemctl status "$unit" --no-pager
    test "$(systemctl show -P SubState "$unit")" = exited
    test "$(systemctl show -P Result "$unit")" = success
    test "$(systemctl show -P ExecMainPID "$unit")" = 0
    test "$(cat /proc/sys/vm/max_map_count)" = 1048576
    test "$(cat /proc/sys/net/ipv4/conf/lo/rp_filter)" = 2

    # A restart must read new files and keep a record of the process.
    mkdir -p /run/sysctl.d
    trap 'rm -f /run/sysctl.d/99-test.conf; systemctl restart "$unit"' EXIT
    echo vm.max_map_count=1048575 > /run/sysctl.d/99-test.conf
    systemctl restart "$unit"
    test "$(systemctl show -P ExecMainPID "$unit")" -gt 0
    test "$(cat /proc/sys/vm/max_map_count)" = 1048575
fi
