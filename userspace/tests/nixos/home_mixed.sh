# Compare a home that has activation entries of its own with one that Home
# Manager's script activates: what the entries find, what is there at the
# end, and where a failed entry leaves it.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
unit=home-manager-writer.service
home=/home/writer
systemctl is-active "$unit"
test "$(systemctl show -P ExecMainPID "$unit")" -gt 0
case " $(systemctl show -P After systemd-user-sessions.service) " in
    *" $unit "*) ;;
    *) echo "login does not wait for $unit"; exit 1 ;;
esac
generation=$(systemctl show -P ExecStart "$unit" | grep -oE '/nix/store/[^ ]*-home-manager-generation' | head -1)
script=$generation
if [ "$(cat /etc/test-suite)" = nixos ]; then
    report=/run/current-system/epitaph-activation-report
    grep -E '^Home Manager writer[[:space:]]+mixed.*ahead \(unknown\), behind \(unknown\), between \(unknown\)$' "$report"
    script=$(grep -aoE '/nix/store/[^"]*-home-partial' /run/current-system/epitaph-activation | sort -u)
    # No call of Nix is left, and none of the slow entries.
    if grep -E '^ *(nix-build|nix-env|run --silence nix-store|nixProfileRemove)' "$script/activate"; then exit 1; fi
    test "$(grep -c '/usr/lib/epitaph/home-activate' "$script/activate")" = 7
fi

# The unit's command on either script, in a unit like it: what the home and
# the unit are like then, and what the entries and Home Manager said.
setup=$(systemctl show -P ExecStart "$unit" | grep -oE '/nix/store/[^ ]*-hm-setup-env' | head -1)
settings=$(systemctl show -P Environment "$unit")
activate() { # NAME SCRIPT STATE
    local run="home-$1-$3"
    systemd-run -q --unit="$run" -p Type=oneshot -p User=writer -p RemainAfterExit=yes \
        -p "Environment=$settings" "$setup" "$2" || :
    {
        systemctl show -p ActiveState -p SubState -p Result -p ExecMainCode -p ExecMainStatus "$run"
        cat "$home/record"
        find "$home" ! -name record ! -name .epitaph-cache -printf '%P %y %u %l\n' | sort
    } > "$1-$3"
    journalctl --sync
    journalctl -b -o cat -u "$run" > "$1-$3.log"
    systemctl reset-failed "$run" 2> /dev/null || systemctl stop "$run"
}
fresh() { find "$home" -mindepth 1 -delete; }
mkdir -p /run/home-mixed
cd /run/home-mixed
test "$(grep -c '^== ' "$home/record")" = 3
grep -x 'said behind' "$home/record"
grep -x 'hook: /var /left/by/ahead by ahead and between' "$home/record"
for name in stock mixed; do
    if [ "$name" = stock ]; then how=$generation; else how=$script; fi
    fresh
    activate "$name" "$how" first
    activate "$name" "$how" again
    fresh
    setpriv --reuid writer --regid users --init-groups touch "$home/stop"
    activate "$name" "$how" stopped
    fresh
    setpriv --reuid writer --regid users --init-groups sh -c 'echo mine > "$0/.linked"' "$home"
    activate "$name" "$how" replaced
    # Like the managed file, and with a backup in the way.
    setpriv --reuid writer --regid users --init-groups sh -c 'rm "$0/.linked"; printf linked > "$0/.linked"' "$home"
    activate "$name" "$how" same
    setpriv --reuid writer --regid users --init-groups sh -c 'rm "$0/.linked"; echo mine > "$0/.linked"' "$home"
    activate "$name" "$how" collision
done
for state in first again stopped replaced same collision; do
    diff -u "stock-$state" "mixed-$state"
done
grep -x ActiveState=active mixed-again
grep -x ActiveState=active mixed-same
grep '^\.linked\.bak f ' mixed-replaced
for state in stopped collision; do
    grep -x ActiveState=failed "mixed-$state"
    grep -x ExecMainStatus=1 "mixed-$state"
    tail -n 5 "stock-$state.log" "mixed-$state.log"
done
if grep -q behind mixed-stopped; then echo "an entry ran after a failed one"; exit 1; fi
grep -F .linked.bak mixed-collision.log
