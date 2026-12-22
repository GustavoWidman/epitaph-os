# A first-boot check must leave the second start with nothing to do.
set -eu
suite=$(cat /etc/test-suite)
for unit in program-bounding program-ambient program-secure program-pam program-root program-notify program-file \
            program-expansion program-arithmetic program-pipeline linger-users program-control program-once program-env program-access-root program-access-visitor \
            program-handled program-interrupted program-input program-document \
            program-echo program-filtered program-fallback program-lock \
            program-open-failure program-write-failure; do
    systemctl cat "$unit.service" > /tmp/program-unit
    grep -E '^ExecStart=/nix/store/[^/]+-unit-script-' /tmp/program-unit
    if [ "$suite" = nixos ]; then
        # The unit is as NixOS wrote it. The program is beside it, under
        # the number of the line.
        if grep X-Epitaph /tmp/program-unit; then exit 1; fi
        units=/etc/systemd/system
        line=$(grep -nE '^ExecStart=/nix/store/[^/]+-unit-script-' "$units/$unit.service" | head -n 1 | cut -d: -f1)
        test -f "$units/.epitaph-programs/$unit.service/$line.json"
        report=/run/current-system/epitaph-unit-scripts
        test -f "$report"
        if grep "^$unit " "$report"; then exit 1; fi
    fi
done

for name in bounding ambient secure pam; do
    systemctl start "program-$name.service"
    output=/run/program-$name
    if [ "$suite" = nixos ]; then
        test "$(head -1 "$output")" = "$(readlink /proc/1/exe)"
        test "$(sed -n '2,4p' "$output")" = "$(printf '0\n1\n2')"
        test "$(wc -l < "$output")" -eq 8
    fi
done
grep -E '^CapEff:[[:space:]]+0*400$' /run/program-bounding
grep -E '^CapAmb:[[:space:]]+0*400$' /run/program-ambient
grep -E '^CapEff:[[:space:]]+0+$' /run/program-secure
grep -Fx from-pam-env /run/program-pam

if [ "$suite" = nixos ]; then
    # Neither the interpreter path nor the store is visible in this root.
    mkdir -p /run/program-root
    systemctl start program-root.service
    grep -Fx isolated /run/program-root-result
fi

echo 'VALUE=from-file' > /run/program-values
systemctl start program-file.service
grep -Fx 'program-file.service from-file' /run/program-file
if [ "$suite" = nixos ]; then
    grep -Fx "$(readlink /proc/1/exe)" /run/program-file
fi
# The check must include the environment file on every spawn.
echo 'BASH_ENV=/run/program-startup' >> /run/program-values
echo 'echo startup' > /run/program-startup
systemctl start program-file.service
grep -Fx startup /run/program-file

systemctl start program-notify.service
main=$(systemctl show -P MainPID program-notify.service)
test "$main" -gt 1
if [ "$suite" = nixos ]; then
    test "$(readlink "/proc/$main/exe")" = "$(readlink /proc/1/exe)"
    grep -aF 'program-notify-start' "/proc/$main/cmdline"
    grep -F program-notify "/proc/$main/comm"
fi
systemctl stop program-notify.service

systemctl start program-expansion.service
test "$(cat /run/program-expanded)" = "$(printf 'left\nright')"
systemctl start program-arithmetic.service
grep -Fx 48 /run/program-number
systemctl start program-pipeline.service
grep -Fx one /run/program-lines
# ls itself opens descriptor 3 for the directory it is listing.
test "$(cat /run/program-pipe-fds)" = "$(printf '0\n1\n2\n3')"
test "$(cat /run/program-loop-fds)" = "$(printf '0\n1\n2\n3\none')"

# The shell keeps the lock while its command runs. A stop runs the trap.
rm -f /run/program-lock-log
systemctl start program-lock.service
for _ in $(seq 100); do
    if grep -Fx 'held 2 two' /run/program-lock-log; then break; fi
    sleep 0.1
done
grep -Fx 'held 2 two' /run/program-lock-log
status=0
/etc/test-flock -n -E 75 /run/program-lock true || status=$?
test "$status" = 75
systemctl stop program-lock.service
/etc/test-flock -n /run/program-lock true
test "$(cat /run/program-lock-log)" = "$(printf 'held 2 two\nreleased 0')"

# A single match needs no sorting, even under the default NixOS locale.
touch /var/lib/systemd/linger/.stale
: > /run/linger-order
systemctl start linger-users.service
test ! -e /var/lib/systemd/linger/.stale
test "$(cat /run/linger-order)" = .stale
grep -Fx en_US.UTF-8 /run/linger-locale
if [ "$suite" = nixos ]; then
    test "$(cat /run/linger-parent)" = "$(readlink /proc/1/exe)"
fi

# Compare the lookup order with Bash running in the same service locale.
for name in .stale Zed alpha visitor; do touch "/var/lib/systemd/linger/$name"; done
systemctl start program-order.service
: > /run/linger-order
systemctl start linger-users.service
test "$(cat /run/linger-expected)" = "$(cat /run/linger-order)"
for name in .stale Zed alpha visitor; do test ! -e "/var/lib/systemd/linger/$name"; done
systemctl start program-control.service
grep -Fx captured /run/program-control
test "$(stat -c %a /run/program-control)" = 600
for parent in /run/linger-parent /run/program-control-parent; do
    if [ "$suite" = nixos ]; then
        test "$(cat "$parent")" = "$(readlink /proc/1/exe)"
    else
        grep -E '/(ba)?sh$' "$parent"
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

# Compare each result with the Bash pre-command under the same IDs.
touch /run/program-mode
for mode in 000 001 644; do
    chmod "$mode" /run/program-mode
    for user in root visitor; do
        output=/run/program-access-$user
        rm -f "$output"
        systemctl start "program-access-$user.service"
        cat "$output"
        test "$(wc -l < "$output")" -eq 2
        test "$(head -1 "$output")" = "$(tail -1 "$output")"
    done
done

# Both the wrapper and its foreground process receive SIGINT. Only the
# command that handles the interrupt lets the wrapper continue.
systemctl start program-handled.service
test -f /run/program-handled
if systemctl start program-interrupted.service; then exit 1; fi
test ! -e /run/program-interrupted
test "$(systemctl show -P ExecMainCode program-interrupted.service)" = 2
test "$(systemctl show -P ExecMainStatus program-interrupted.service)" = 2
systemctl reset-failed program-interrupted.service

echo payload > /run/program-source
for kind in input document echo filtered fallback open-failure write-failure; do
    unit="program-$kind.service"
    case "$kind" in
        *-failure)
            if systemctl start "$unit"; then exit 1; fi
            test "$(systemctl show -P ExecMainStatus "$unit")" = 1
            test ! -e /run/program-unexpected
            systemctl reset-failed "$unit"
            ;;
        *) systemctl start "$unit" ;;
    esac
    if [ "$kind" = filtered ]; then continue; fi
    parent=/run/program-$kind-parent
    if [ "$suite" = nixos ] && [ "$kind" != fallback ]; then
        test "$(cat "$parent")" = "$(readlink /proc/1/exe)"
    else
        grep -E '/(ba)?sh$' "$parent"
    fi
done
test ! -e /run/program-source
grep -Fx payload /run/program-loaded
test "$(cat /run/program-document)" = "$(printf 'pipe\n"expanded" remains quoted')"
test "$(cat /run/program-echo/result)" = "$(printf 'first\nsecond')"
test "$(stat -c %a /run/program-echo/result)" = 640
test -f /run/program-echo/empty
test ! -s /run/program-echo/empty
grep -Fx 'filtered replacement' /run/program-filtered

# The program only stands for the line it was compiled from, in a unit that
# nobody has changed. A drop-in may set the same command again.
unit=program-echo.service
changes=/run/systemd/system/$unit.d
command=$(systemctl cat "$unit" | sed -n 's/^ExecStart=//p')
mkdir -p "$changes"
restart() {
    rm -f /run/program-echo-parent
    systemctl daemon-reload
    systemctl restart "$unit"
}
for change in "Nice=1" "ExecStart=\nExecStart=$command"; do
    printf "[Service]\n$change\n" > "$changes/override.conf"
    restart
    grep -E '/(ba)?sh$' /run/program-echo-parent
done
replaced=/run/program-replaced
printf "[Service]\nExecStart=\nExecStart=/run/current-system/sw/bin/touch $replaced\n" > "$changes/override.conf"
restart
test -f "$replaced"
test ! -e /run/program-echo-parent
rm -r "$changes" "$replaced"
restart
if [ "$suite" = nixos ]; then
    test "$(cat /run/program-echo-parent)" = "$(readlink /proc/1/exe)"
else
    grep -E '/(ba)?sh$' /run/program-echo-parent
fi
