# What a unit that OnFailure= or OnSuccess= starts is told of the service
# that did it, as systemd tells it.
set -eu
# A unit written by hand gets no PATH that has these programs.
bin=/run/current-system/sw/bin
units=/run/systemd/system
seen=/run/monitor
mkdir -p "$units" "$seen"

handler() {
    cat >"$units/$1.service" <<UNIT
[Service]
Type=oneshot
ExecStart=/bin/sh -c 'PATH=$bin; env | grep ^MONITOR_ | sort >$seen/$1.part; mv $seen/$1.part $seen/$1'
UNIT
}
source_() {
    name=$1
    command=$2
    shift 2
    {
        echo "[Unit]"
        for relation in "$@"; do echo "$relation"; done
        echo "[Service]"
        echo "Type=oneshot"
        echo "ExecStart=/bin/sh -c 'echo \$\$INVOCATION_ID >$seen/id-$name; $command'"
    } >"$units/$name.service"
}
for name in failed killed succeeded shared both; do
    handler "tell-$name"
done
source_ failing "exit 3" OnFailure=tell-failed.service
source_ dying 'kill -KILL $$$$' OnFailure=tell-killed.service
source_ passing true OnSuccess=tell-succeeded.service
source_ first "exit 1" OnFailure=tell-shared.service
source_ second "exit 1" OnFailure=tell-shared.service
source_ either true OnFailure=tell-both.service OnSuccess=tell-both.service
# Both are loaded before either runs.
printf '[Unit]\nWants=first.service second.service\n' >"$units/pair.target"
systemctl daemon-reload

told() {
    for _ in $(seq 100); do
        [ -e "$seen/$1" ] && break
        sleep 0.1
    done
    cat "$seen/$1"
}
expect() {
    handler=$1
    source=$2
    shift 2
    got=$(told "$handler")
    invocation=$(cat "$seen/id-$source")
    wanted=$(printf '%s\n' "$@" "MONITOR_INVOCATION_ID=$invocation" "MONITOR_UNIT=$source.service" | sort)
    [ "$got" = "$wanted" ] || { printf '%s: got\n%s\nwanted\n%s\n' "$handler" "$got" "$wanted"; exit 1; }
}
none() {
    got=$(told "$1")
    [ -z "$got" ] || { printf '%s: got\n%s\nwanted nothing\n' "$1" "$got"; exit 1; }
}

systemctl start failing.service || true
expect tell-failed failing MONITOR_SERVICE_RESULT=exit-code MONITOR_EXIT_CODE=exited MONITOR_EXIT_STATUS=3
systemctl start dying.service || true
expect tell-killed dying MONITOR_SERVICE_RESULT=signal MONITOR_EXIT_CODE=killed MONITOR_EXIT_STATUS=KILL
systemctl start passing.service
expect tell-succeeded passing MONITOR_SERVICE_RESULT=success MONITOR_EXIT_CODE=exited MONITOR_EXIT_STATUS=0
# Two units name one handler, so it cannot tell which it runs for. A unit
# that names it in both ways counts twice.
systemctl start pair.target
none tell-shared
systemctl start either.service
none tell-both
