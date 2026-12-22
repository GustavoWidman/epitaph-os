# `systemctl list-jobs --after` and `--before` name the jobs next to each one in
# the order, with either manager.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
units=/run/systemd/system
fail() {
    echo "$*"
    exit 1
}
same() { [ "$2" = "$3" ] || fail "$1: '$2' is not '$3'"; }
trap 'systemctl stop wait-a.service || true
    # A oneshot stopped while it starts counts as failed.
    systemctl reset-failed wait-a.service || true
    rm -f $units/wait-*.service
    systemctl daemon-reload' EXIT
mkdir -p $units
# service NAME SECONDS [AFTER]
service() {
    {
        [ $# -lt 3 ] || printf '[Unit]\nRequires=%s\nAfter=%s\n' "$3" "$3"
        printf '[Service]\nType=oneshot\n'
        printf 'ExecStart=/run/current-system/sw/bin/sleep %s\n' "$2"
    } > $units/wait-$1.service
}
service a 30
service b 1 wait-a.service
service c 1 wait-b.service
service d 1 wait-a.service
systemctl daemon-reload
systemctl start --no-block wait-c.service wait-d.service

# Each listed job's unit with a job that a line below it names. The managers
# number and order the jobs each in its own way.
beside() {
    systemctl list-jobs --no-legend "$@" | awk '
        $2 == "blocking" { print unit, "blocks", $5; next }
        $2 == "waiting" { print unit, "waits for", $6; next }
        { unit = $2 }' | sort
}

same "what waits" "$(beside --after 'wait-*')" \
    "wait-a.service blocks (wait-b.service/start)
wait-a.service blocks (wait-d.service/start)
wait-b.service blocks (wait-c.service/start)"
same "what is waited for" "$(beside --before 'wait-*')" \
    "wait-b.service waits for (wait-a.service/start)
wait-c.service waits for (wait-b.service/start)
wait-d.service waits for (wait-a.service/start)"
same "both of one" "$(beside --after --before wait-b.service)" \
    "wait-b.service blocks (wait-c.service/start)
wait-b.service waits for (wait-a.service/start)"
same "neither" "$(beside 'wait-*')" ""
same "only what is named" \
    "$(systemctl list-jobs --no-legend wait-b.service | awk '{ print $2 }')" wait-b.service

# The job itself answers for both too.
id=$(systemctl list-jobs --no-legend wait-b.service | awk '{ print $1 }')
job() {
    busctl call org.freedesktop.systemd1 "/org/freedesktop/systemd1/job/$id" \
        org.freedesktop.systemd1.Job "$1"
}
job GetAfter | grep -Fq '"wait-c.service" "start" "waiting"' || fail "$(job GetAfter)"
job GetBefore | grep -Fq '"wait-a.service" "start" "running"' || fail "$(job GetBefore)"
if busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 \
    org.freedesktop.systemd1.Manager GetJobAfter u 999999 2> /tmp/wait-said; then
    fail "a job that is not there has neighbours"
fi
grep -Fq "Job 999999 does not exist." /tmp/wait-said || fail "$(cat /tmp/wait-said)"
