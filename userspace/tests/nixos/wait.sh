# `start --wait` stays until the unit is done and exits with how it went.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
units=/run/systemd/system
# A unit written by hand gets no PATH that has `sleep`.
sleep=/run/current-system/sw/bin/sleep
mkdir -p "$units"
service() {
    printf '[Service]\nType=%s\nExecStart=/bin/sh -c "%s"\n' "$2" "$3" >"$units/$1.service"
}
service passes simple "$sleep 2"
service fails simple "$sleep 2; exit 3"
service once oneshot "$sleep 2"
systemctl daemon-reload

# $1 is the status to come out, the rest is what to run.
waits() {
    wanted=$1
    shift
    start=$(date +%s)
    status=0
    "$@" || status=$?
    took=$(($(date +%s) - start))
    [ "$status" = "$wanted" ] || { echo "$*: status $status, not $wanted"; exit 1; }
    [ "$took" -ge 2 ] || { echo "$*: came back after $took s"; exit 1; }
}
waits 0 systemctl start --wait passes.service
waits 1 systemctl start --wait fails.service
waits 0 systemctl start --wait once.service
waits 0 systemctl restart --wait passes.service
waits 1 systemctl start --wait passes.service fails.service
