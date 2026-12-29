# Switch to a generation whose services have the same units and no programs.
# No running service may notice, and a service that starts afterwards runs
# its script in Bash. The name sorts after nixos::switch_home_back, which
# leaves the booted generation. nixos::switch_scripts_back switches back.
set -eu
[ "$(cat /etc/test-suite)" = nixos ] || exit 0
export LC_ALL=C PATH=/run/current-system/sw/bin:$PATH
sh /etc/test-end-logins
original=$(readlink -e /run/current-system)
next=$(readlink -e "$original/specialisation/plain-scripts")
units=etc/systemd/system
test -d "$original/$units/.epitaph-programs"
test ! -e "$next/$units/.epitaph-programs"
diff -r --no-dereference -x .epitaph-programs "$original/$units/" "$next/$units/"

unit=program-echo.service
systemctl restart "$unit"
test "$(cat /run/program-echo-parent)" = "$(readlink /proc/1/exe)"
# A service that starts again has another invocation and process.
running() {
    systemctl show nginx sshd dbus-broker systemd-logind post-boot program-echo -p Id -p ActiveState -p InvocationID -p MainPID
}
running > /tmp/running
cat /tmp/running
if grep '^ActiveState=' /tmp/running | grep -v '=active$'; then exit 1; fi
planned=$("$next/bin/switch-to-configuration" dry-activate 2>&1) || { echo "$planned"; exit 1; }
echo "$planned"
# NixOS restarts a manager that is not the generation's own systemd, which
# here means that it reads its units again.
if echo "$planned" | grep -vx 'would restart systemd' | grep -E 'would (NOT )?(stop|restart|reload) '; then exit 1; fi
"$next/bin/switch-to-configuration" test
test "$(readlink -e /run/current-system)" = "$next"
running | diff /tmp/running -
systemctl restart "$unit"
grep -E '/(ba)?sh$' /run/program-echo-parent
