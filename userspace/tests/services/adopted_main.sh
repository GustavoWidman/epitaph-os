# The end of a main process that the service named, and that PID 1 did not
# start, counts as that of any other.
. /usr/lib/epitaph/lib

# How the main process, PID $main, comes to be. In the second, a parent that
# goes on running reaps it. In the third, a PID file names it.
adopted='Type=notify
NotifyAccess=all
ExecStart=/bin/sh -c "sleep 1000 & exec systemd-notify --ready MAINPID=$$!"'
parented='Type=notify
NotifyAccess=all
ExecStart=/bin/sh -c "sleep 1000 & systemd-notify --ready MAINPID=$$!; wait"'
filed='Type=forking
PIDFile=/run/led.pid
ExecStart=/bin/sh -c "sleep 1000 & echo $$! > /run/led.pid"'

main() {
    systemctl show -P MainPID led.service
}
# Asks for it once: between two answers the first can go, and the service is
# active until its last process has ended.
is_another() {
    now=$(main)
    [ "$now" != 0 ] && [ "$now" != "$first" ] && is led.service active
}

for settings in "$adopted" "$parented" "$filed"; do
    printf '%s\n' '[Unit]' 'StartLimitIntervalSec=0' '[Service]' 'Restart=always' \
        'RestartSec=0' 'TimeoutStopSec=60' "$settings" > /run/systemd/system/led.service
    systemctl daemon-reload
    systemctl start led.service || {
        systemctl stop led.service
        fail "led.service did not start with $settings"
    }
    first=$(main)
    # The shell's child has the shell's name until it runs its program.
    until_ grep -qx sleep "/proc/$first/comm"
    kill -9 "$first"
    until_ is_another
    property led.service NRestarts 1
    systemctl stop led.service
    property led.service ActiveState inactive
    property led.service Result success
done
