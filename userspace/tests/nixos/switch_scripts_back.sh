# Switch back from the generation nixos::switch_scripts activated. The
# services stay as they are, and the next start finds the programs again.
set -eu
[ "$(cat /etc/test-suite)" = nixos ] || exit 0
export LC_ALL=C PATH=/run/current-system/sw/bin:$PATH
original=$(readlink -e /run/booted-system)
test "$(readlink -e /run/current-system)" = "$(readlink -e "$original/specialisation/plain-scripts")"
unit=program-echo.service
# A service that starts again has another invocation and process.
running() {
    systemctl show nginx sshd dbus-broker systemd-logind post-boot program-echo -p Id -p ActiveState -p InvocationID -p MainPID
}
running > /tmp/running
cat /tmp/running
if grep '^ActiveState=' /tmp/running | grep -v '=active$'; then exit 1; fi
planned=$("$original/bin/switch-to-configuration" dry-activate 2>&1) || { echo "$planned"; exit 1; }
echo "$planned"
# NixOS restarts a manager that is not the generation's own systemd, which
# here means that it reads its units again.
if echo "$planned" | grep -vx 'would restart systemd' | grep -E 'would (NOT )?(stop|restart|reload) '; then exit 1; fi
"$original/bin/switch-to-configuration" test
running | diff /tmp/running -
systemctl restart "$unit"
test "$(cat /run/program-echo-parent)" = "$(readlink /proc/1/exe)"
