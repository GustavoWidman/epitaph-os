# What the sockets of a service may be bound to, and the interfaces that its
# packets may pass.
. /usr/lib/epitaph/lib
check() {
    got=$(as_service "$1" "$2")
    same "$1" "$got" "$3"
    property try.service SettingsNotApplied ""
}
ports="probe bind:tcp:0.0.0.0:7100 bind:udp:0.0.0.0:7100 bind:tcp:[::1]:7105 bind:udp:127.0.0.1:0"
check "SocketBindAllow=1" "$ports" "ok ok ok ok"
check "SocketBindDeny=any" "$ports" "EPERM EPERM EPERM EPERM"
check "SocketBindDeny=any
SocketBindAllow=tcp:7100
SocketBindAllow=ipv6:7101-7105" "$ports" "ok EPERM ok EPERM"
check "SocketBindDeny=ipv4:udp" "$ports" "ok EPERM ok EPERM"

# The rules of a slice hold for what is in it as well.
cat > /run/systemd/system/ruled.slice <<'UNIT'
[Slice]
SocketBindDeny=7100
UNIT
check "Slice=ruled.slice
SocketBindAllow=any
SocketBindDeny=7105" "$ports" "EPERM EPERM ok ok"
systemctl stop ruled.slice

both='/usr/lib/epitaph/peer udp 127.0.0.1:0; /usr/lib/epitaph/peer udp "[::1]:0"'
check "RestrictNetworkInterfaces=lo" "$both" "allowed allowed"
check "RestrictNetworkInterfaces=~lo" "$both" "denied denied"
check "RestrictNetworkInterfaces=lo nothing9
RestrictNetworkInterfaces=~lo" "$both" "denied denied"
journalctl -u try -o cat | grep -q "RestrictNetworkInterfaces.*nothing9" ||
    fail "the missing interface is not named"

# A listener is opened under the rules of its socket unit.
cat > /run/systemd/system/ruled.socket <<'UNIT'
[Socket]
ListenStream=127.0.0.1:7110
SocketBindDeny=any
UNIT
cat > /run/systemd/system/ruled.service <<'UNIT'
[Service]
ExecStart=/bin/sh -c 'while :; do /usr/lib/epitaph/probe bind:tcp:0.0.0.0:7111 > /run/ruled.new; mv /run/ruled.new /run/ruled; sleep 0.02; done'
UNIT
systemctl daemon-reload
systemctl start ruled.socket 2> /dev/null && fail "ruled.socket listens"
echo 'SocketBindAllow=7110' >> /run/systemd/system/ruled.socket
systemctl daemon-reload
systemctl start ruled.socket || fail "ruled.socket does not listen"
systemctl stop ruled.socket

# Rules change under a running service.
says() {
    [ "$(cat /run/ruled 2> /dev/null)" = "$1" ]
}
systemctl start ruled.service
until_ says ok
echo 'SocketBindDeny=tcp:7111' >> /run/systemd/system/ruled.service
systemctl daemon-reload
until_ says EPERM
sed -i '/SocketBindDeny/d' /run/systemd/system/ruled.service
systemctl daemon-reload
until_ says ok
systemctl stop ruled.service
rm /run/systemd/system/ruled.*
systemctl daemon-reload
