# Whoever asks for a job is told its number before the manager starts the
# processes of the job, also when the job loads many units.
. /usr/lib/epitaph/lib

units=/run/systemd/system
for try in 1 2 3 4 5; do
    printf '%s\n' '[Service]' 'ExecStart=/bin/sleep 1000' > "$units/answers$try@.service"
    echo '[Unit]' > "$units/answers$try.target"
    for i in $(seq 40); do
        echo "Wants=answers$try@$i.service" >> "$units/answers$try.target"
    done
done
systemctl daemon-reload
# A client that gets no CPU in time finds all of them, but not every time.
for try in 1 2 3 4 5; do
    started=$(/usr/lib/epitaph/peer bus answered "answers$try.target" \
        "/sys/fs/cgroup/system.slice/system-answers$try.slice") || fail "the target does not start"
    systemctl stop "answers$try.target" "system-answers$try.slice"
    [ "$started" -ge 40 ] || break
done
rm $units/answers*
systemctl daemon-reload
[ "$started" -lt 40 ] || fail "the answer comes after all services"
