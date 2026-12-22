# Calendar timers go by the clocks of the machine's zone, follow a new zone,
# and take the zone that an expression names.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
units=/run/systemd/system
old=$(readlink /etc/localtime || true)
finish() {
    systemctl stop noon.timer named.timer || true
    rm -f $units/noon.timer $units/noon.service $units/named.timer $units/named.service
    systemctl daemon-reload
    if [ -n "$old" ]; then zone "$old"; else rm -f /etc/localtime; fi
}
zone() {
    ln -sfn "$1" /etc/localtime.new
    mv -T /etc/localtime.new /etc/localtime
}
# Zones without summer time, ahead of UTC and behind it.
east=/etc/zoneinfo/Asia/Tokyo
west=/etc/zoneinfo/America/Sao_Paulo
trap finish EXIT

next() {
    path=/org/freedesktop/systemd1/unit/$1_2etimer
    busctl get-property org.freedesktop.systemd1 "$path" org.freedesktop.systemd1.Timer NextElapseUSecRealtime |
        sed 's/^t \([0-9]*\)000000$/\1/'
}
# Waits for the timer to be due when a clock in $2 shows noon.
noon() {
    for _ in $(seq 50); do
        at=$(next "$1")
        [ "$(TZ=:$2 date -d "@$at" +%T)" = 12:00:00 ] && return
        sleep 0.1
    done
    echo "$1.timer is due at $(date -u -d "@$at"), which is not noon in $2"
    exit 1
}

for name in noon named; do
    printf '[Service]\nExecStart=/bin/true\n' > $units/$name.service
done
printf '[Timer]\nOnCalendar=*-*-* 12:00:00\n' > $units/noon.timer
printf '[Timer]\nOnCalendar=*-*-* 12:00:00 Pacific/Honolulu\n' > $units/named.timer
zone $east
systemctl daemon-reload
systemctl start noon.timer named.timer
noon noon $east
noon named /etc/zoneinfo/Pacific/Honolulu
systemctl show -p ActiveEnterTimestamp noon.timer | grep ' JST$'
zone $west
noon noon $west
noon named /etc/zoneinfo/Pacific/Honolulu
