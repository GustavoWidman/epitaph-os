# What the manager says of a watchdog when none runs: what systemd says
# without a device and with `RuntimeWatchdogSec=0`, on the bus and in
# `systemctl show`.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
fail() {
    echo "$*"
    exit 1
}
never=18446744073709551615
is() { # property, what the bus says, what systemctl says
    said=$(busctl get-property org.freedesktop.systemd1 /org/freedesktop/systemd1 \
        org.freedesktop.systemd1.Manager "$1")
    [ "$said" = "$2" ] || fail "$1 on the bus: $said"
    said=$(systemctl show -p "$1")
    [ "$said" = "$1=$3" ] || fail "systemctl show: $said"
}
is WatchdogDevice 's ""' ""
is RuntimeWatchdogUSec "t 0" 0
is WatchdogLastPingTimestamp "t $never" ""
is WatchdogLastPingTimestampMonotonic "t $never" $never
