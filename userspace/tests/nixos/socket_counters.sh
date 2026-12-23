# The connection counters of sockets as `systemctl show` writes them, with
# either manager. The journal's socket is one the manager may provide itself.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
units=/run/systemd/system
bin=/run/current-system/sw/bin
fail() {
    echo "$*"
    exit 1
}
trap 'systemctl stop count.socket each.socket "each@*.service" count.timer count.service || true
    rm -f $units/count.* $units/each.socket $units/each@.service
    systemctl daemon-reload' EXIT
mkdir -p $units
printf '[Service]\nExecStart=%s/sleep 600\n' $bin > $units/count.service
printf '[Service]\nExecStart=%s/sleep 600\n' $bin > $units/each@.service
printf '[Socket]\nListenStream=/run/count.sock\n' > $units/count.socket
printf '[Socket]\nListenStream=127.0.0.1:7391\nAccept=yes\n' > $units/each.socket
printf '[Timer]\nOnActiveSec=1h\nUnit=count.service\n' > $units/count.timer
systemctl daemon-reload
systemctl start count.socket each.socket count.timer

shows() {
    said=$(systemctl show -p Accept,NAccepted,NConnections,NRefused "$1" | sort | tr '\n' ' ')
    [ "$said" = "$2" ] || fail "$1: '$said' is not '$2'"
}
idle='Accept=no NAccepted=0 NConnections=0 NRefused=0 '
shows count.socket "$idle"
shows systemd-journald.socket "$idle"
shows each.socket 'Accept=yes NAccepted=0 NConnections=0 NRefused=0 '
shows count.service ''
shows count.timer ''

exec 3<>/dev/tcp/127.0.0.1/7391
tries=0
until [ "$(systemctl show -P NConnections each.socket)" = 1 ]; do
    tries=$((tries + 1))
    [ $tries -lt 100 ] || fail "no connection was counted"
    sleep 0.2
done
shows each.socket 'Accept=yes NAccepted=1 NConnections=1 NRefused=0 '
shows count.socket "$idle"
path=/org/freedesktop/systemd1/unit/systemd_2djournald_2esocket
for name in NAccepted NConnections NRefused; do
    said=$(busctl get-property org.freedesktop.systemd1 $path org.freedesktop.systemd1.Socket $name)
    [ "$said" = 'u 0' ] || fail "$name: $said"
done
exec 3>&-
