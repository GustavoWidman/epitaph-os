# Whoever asks for a job is told its number before the manager starts the
# processes of the job.
. /usr/lib/epitaph/lib

units=/run/systemd/system
printf '%s\n' '[Service]' 'ExecStart=/bin/sleep 1000' > $units/answers@.service
echo '[Unit]' > $units/answers.target
for i in $(seq 40); do
    echo "Wants=answers@$i.service" >> $units/answers.target
done
systemctl daemon-reload
# A client that gets no CPU in time finds all of them, but not every time.
for _ in 1 2 3 4 5; do
    started=$(/usr/lib/epitaph/peer bus answered answers.target \
        /sys/fs/cgroup/system.slice/system-answers.slice) || fail "the target does not start"
    systemctl stop answers.target system-answers.slice
    [ "$started" -ge 40 ] || break
done
rm $units/answers.target $units/answers@.service
systemctl daemon-reload
[ "$started" -lt 40 ] || fail "the answer comes after all services"
