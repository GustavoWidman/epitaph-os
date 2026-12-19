# The systemd client follows the start job and the service's final result.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
timeout 10 systemd-run --wait --collect -p Type=exec true
status=0
timeout 10 systemd-run --wait --collect false || status=$?
test "$status" = 1

# Give the client time to install its signal match before the service exits.
timeout 10 systemd-run --wait --collect sleep 0.2
said=$(echo hi | timeout 10 systemd-run --pipe --quiet cat)
test "$said" = hi
said=$(timeout 10 systemd-run --pipe -p ExecStartPre='echo pre' -p ExecStopPost='echo post' echo main)
test "$said" = "pre
main
post"
timeout 10 systemd-run --scope true

systemctl set-environment EPITAPH_RUN=test
trap 'systemctl unset-environment EPITAPH_RUN' EXIT
env=$(timeout 10 systemd-run --pipe env)
echo "$env" | grep -x EPITAPH_RUN=test
