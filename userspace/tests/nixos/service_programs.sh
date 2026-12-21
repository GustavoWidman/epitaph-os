# A first-boot check must leave the second start with nothing to do.
set -eu
suite=$(cat /etc/test-suite)
for unit in program-once program-env; do
    systemctl cat "$unit.service" > /tmp/program-unit
    grep -E '^ExecStart=/nix/store/[^/]+-unit-script-' /tmp/program-unit
    if [ "$suite" = nixos ]; then
        grep -E '^X-Epitaph-Program=/nix/store/' /tmp/program-unit
        report=/run/current-system/epitaph-unit-scripts
        test -f "$report"
        if grep "^$unit " "$report"; then exit 1; fi
    fi
done

for run in 1 2; do
    systemctl start program-once.service
    test -f /run/program-once/marker
    test "$(wc -l < /run/program-parents)" -eq 1
    systemctl start program-env.service
    grep -Fx 'INHERITED=changed two words' /run/program-env
    if grep '^local_name=' /run/program-env; then exit 1; fi
done
if [ "$suite" = nixos ]; then
    # The shell's own script descriptor is unnecessary here.
    test "$(cat /run/program-fds)" = "$(printf '0\n1\n2')" || { cat /run/program-fds; exit 1; }
    test "$(cat /run/program-parents)" = "$(readlink /proc/1/exe)"
else
    grep -E '/(ba)?sh$' /run/program-parents
fi
