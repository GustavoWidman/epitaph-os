# The boot starts a getty on tty1, and logind one on another virtual console
# once someone switches to it.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
if [ ! -e /dev/tty0 ]; then
    echo "no virtual consoles"
    exit 77
fi
is_up() { systemctl is-active --quiet "$1"; }
await() {
    for i in $(seq 200); do
        if "$@"; then return; fi
        sleep 0.05
    done
    echo "$* never held"
    systemctl status systemd-logind.service getty.target || true
    exit 1
}
in_front() { [ "$(cat /sys/class/tty/tty0/active)" = "$1" ]; }
switch() {
    chvt "$1"
    await in_front "tty$1"
}
await is_up getty@tty1.service
systemctl start systemd-logind.service
if is_up getty@tty4.service; then
    echo "a getty runs on tty4 before anyone switched there"
    exit 1
fi
before=$(fgconsole)
trap 'chvt "$before"; systemctl stop getty@tty4.service; rm -f /tmp/vt-switch' EXIT
switch 4
await is_up getty@tty4.service
first=$(systemctl show -P MainPID getty@tty4.service)
switch "$before"
switch 4
sleep 1
test "$(systemctl show -P MainPID getty@tty4.service)" = "$first"
systemctl list-units --plain --no-legend '*getty@tty4.service' 'autovt@tty4.service' > /tmp/vt-switch
cat /tmp/vt-switch
test "$(wc -l < /tmp/vt-switch)" = 1
