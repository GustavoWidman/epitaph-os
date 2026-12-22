# What `list-units --all` keeps of units whose files are gone, under Epitaph's
# manager and under systemd.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
units=/run/systemd/system
mkdir -p "$units/multi-user.target.wants"
# Full paths: a unit of systemd's finds no commands of NixOS by name.
bin=/run/current-system/sw/bin
service() {
    printf '[Service]\nExecStart=%s/sleep infinity\n' "$bin" >"$units/$1.service"
}
for name in stopped running wanted timed socketed referenced; do
    service "gone-$name"
done
printf '[Service]\nType=oneshot\nExecStart=%s/false\n' "$bin" >"$units/gone-failed.service"
printf '[Timer]\nOnActiveSec=1h\n' >"$units/gone-timed.timer"
printf '[Socket]\nListenStream=/run/gone-socketed\n' >"$units/gone-socketed.socket"
ln -s ../gone-wanted.service "$units/multi-user.target.wants/gone-wanted.service"
printf '[Unit]\nAfter=gone-referenced.service\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=%s/true\n' \
    "$bin" >"$units/keeper.service"
systemctl daemon-reload
systemctl start gone-stopped.service gone-running.service gone-wanted.service \
    gone-timed.timer gone-socketed.socket gone-referenced.service keeper.service
systemctl start gone-failed.service || true
systemctl stop gone-stopped.service gone-wanted.service gone-timed.timer \
    gone-socketed.socket gone-referenced.service

# The names, whether each has a file and whether it runs. systemd takes a
# moment to collect what it no longer needs.
keeps() {
    for _ in $(seq 50); do
        got=$(systemctl list-units --all --plain --no-legend 'gone-*' | awk '{ print $1, $2, $3 }' | sort)
        [ "$got" = "$1" ] && return
        sleep 0.1
    done
    printf 'listed:\n%s\nwanted:\n%s\n' "$got" "$1"
    exit 1
}

rm "$units"/gone-* "$units/multi-user.target.wants/gone-wanted.service"
systemctl daemon-reload
keeps "gone-failed.service not-found failed
gone-referenced.service not-found inactive
gone-running.service not-found active"
systemctl stop gone-running.service
systemctl reset-failed
keeps "gone-referenced.service not-found inactive"
systemctl stop keeper.service
rm "$units/keeper.service"
systemctl daemon-reload
keeps ""
