# Switch to a generation with the same units and none of the programs for
# their scripts, and back. The databases and servers keep their processes.
set -eu
export LC_ALL=C PATH=/run/current-system/sw/bin:$PATH
original=$(readlink -e /run/current-system)
next=$(readlink -e "$original/specialisation/plain-scripts")
# A service that starts again has another invocation and process.
running() {
    systemctl show postgresql nginx sshd headscale post-boot -p Id -p ActiveState -p InvocationID -p MainPID
}
running > /tmp/running
cat /tmp/running
if grep '^ActiveState=' /tmp/running | grep -v '=active$'; then exit 1; fi
for system in "$next" "$original"; do
    planned=$("$system/bin/switch-to-configuration" dry-activate 2>&1) || { echo "$planned"; exit 1; }
    echo "$planned"
    # NixOS restarts a manager that is not the generation's own systemd, which
    # here means that it reads its units again.
    if echo "$planned" | grep -vx 'would restart systemd' | grep -E 'would (NOT )?(stop|restart|reload) '; then exit 1; fi
    "$system/bin/switch-to-configuration" test
    test "$(readlink -e /run/current-system)" = "$system"
    running | diff /tmp/running -
done
