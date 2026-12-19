# A unit with PAMName= opens a PAM session in its main process, keeps an
# (sd-pam) child owned by the service user in its cgroup, passes the PAM
# environment, preserves confinement and mounts across the handoff without
# leaking descriptors, sets loginuid where supported, and closes the session
# on stop.
set -eu
export PATH=/run/current-system/sw/bin:$PATH

same() {
    [ "$2" = "$3" ] || { echo "$1: got '$2', want '$3'"; exit 1; }
}

field() {
    sed -n "s/^$2:[[:space:]]*//p" "/proc/$1/status"
}

visitor_uid=$(id -u visitor)
rm -f /tmp/pam-test-started /tmp/pam-test-started.tmp /tmp/pam-test-closed

systemctl start pam-test.service

# Wait for the service script to write its startup state and exec sleep.
i=0
while [ ! -f /tmp/pam-test-started ]; do
    i=$((i + 1))
    [ "$i" -lt 50 ] || { echo "pam-test did not write /tmp/pam-test-started"; exit 1; }
    sleep 0.1
done

main_pid=$(systemctl show pam-test.service -p MainPID --value)
[ -n "$main_pid" ] && [ "$main_pid" -gt 1 ] || { echo "invalid MainPID: '$main_pid'"; exit 1; }

# Wait briefly for the shell to exec sleep.
i=0
while [ "$(cat "/proc/$main_pid/comm")" != "sleep" ]; do
    i=$((i + 1))
    [ "$i" -lt 50 ] || { echo "MainPID comm is '$(cat "/proc/$main_pid/comm")', want 'sleep'"; exit 1; }
    sleep 0.1
done

started=$(cat /tmp/pam-test-started)
same "pam_env and identity" "$started" "pid=$main_pid uid=$visitor_uid user=visitor pam_env=from-pam-env"

# Verify confinement, read-only /usr mount, and clean descriptor table survive
# the PAM handoff.
same "MainPID privileges" \
    "$(field "$main_pid" NoNewPrivs) $(field "$main_pid" Seccomp) $(field "$main_pid" CapBnd)" \
    "1 2 0000000000000400"

usr_opts=$(awk '$5 == "/usr" || $5 == "/" { if (length($5) > best) { best = length($5); opts = $6 } } END { print opts }' "/proc/$main_pid/mountinfo")
case ",$usr_opts," in
    *,ro,*) ;;
    *) echo "/usr is not read-only in mountinfo (options: '$usr_opts')"; exit 1 ;;
esac

open_fds=$(ls "/proc/$main_pid/fd" | sort -n | tr '\n' ' ' | sed 's/ $//')
same "MainPID open fds" "$open_fds" "0 1 2"

# Find the (sd-pam) child of MainPID and verify its owner and cgroup.
main_cgroup=$(cat "/proc/$main_pid/cgroup")
case "$main_cgroup" in
    *pam-test.service*) ;;
    *) echo "MainPID cgroup '$main_cgroup' is not pam-test.service"; exit 1 ;;
esac

sd_pam_pid=""
for status in /proc/[0-9]*/status; do
    [ -r "$status" ] || continue
    ppid=$(sed -n 's/^PPid:[[:space:]]*//p' "$status" 2>/dev/null || true)
    [ "$ppid" = "$main_pid" ] || continue
    name=$(sed -n 's/^Name:[[:space:]]*//p' "$status" 2>/dev/null || true)
    if [ "$name" = "(sd-pam)" ]; then
        sd_pam_pid=${status#/proc/}
        sd_pam_pid=${sd_pam_pid%/status}
        break
    fi
done
[ -n "$sd_pam_pid" ] || { echo "no (sd-pam) child of MainPID $main_pid"; exit 1; }

sd_pam_uid=$(sed -n 's/^Uid:[[:space:]]*//p' "/proc/$sd_pam_pid/status" | tr -s '[:space:]' ' ' | sed 's/ $//')
same "(sd-pam) uid" "$sd_pam_uid" "$visitor_uid $visitor_uid $visitor_uid $visitor_uid"
sd_pam_cgroup=$(cat "/proc/$sd_pam_pid/cgroup")
same "(sd-pam) cgroup" "$sd_pam_cgroup" "$main_cgroup"

# Verify loginuid where the kernel implements /proc/<pid>/loginuid.
if [ -r "/proc/$main_pid/loginuid" ]; then
    same "MainPID loginuid" "$(cat "/proc/$main_pid/loginuid")" "$visitor_uid"
else
    echo "skipping loginuid check: kernel does not expose /proc/$main_pid/loginuid"
fi

# Stop the unit and verify pam_exec ran at close_session.
systemctl stop pam-test.service

[ -f /tmp/pam-test-closed ] || { echo "pam_exec did not run at session close"; exit 1; }
same "pam_exec close line" "$(cat /tmp/pam-test-closed)" "closed pam-test visitor $visitor_uid"
