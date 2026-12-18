# Exercise packet delivery rather than merely checking the configuration.
. /usr/lib/epitaph/lib
check_ip() {
    got=$(as_service "$1" '/usr/lib/epitaph/peer udp 127.0.0.1:0
        /usr/lib/epitaph/peer udp "[::1]:0"')
    same "$1" "$got" "$2"
}
check_ip "IPAddressDeny=any" "denied denied"
check_ip "IPAddressDeny=127.0.0.0/8" "denied allowed"
check_ip "IPAddressDeny=any
IPAddressAllow=127.0.0.1" "allowed denied"
check_ip "IPAddressDeny=any
IPAddressAllow=localhost" "allowed allowed"
check_ip "IPAddressDeny=::1" "allowed denied"

# Packets must reach the listener only after the socket unit drops the
# denial. Reloading the rules leaves the listening descriptor open.
cat > /run/systemd/system/filtered.socket <<'UNIT'
[Socket]
ListenDatagram=127.0.0.1:7020
IPAddressDeny=localhost
UNIT
cat > /run/systemd/system/filtered.service <<'UNIT'
[Service]
ExecStart=/bin/sleep 30
UNIT
systemctl daemon-reload
systemctl start filtered.socket || fail "filtered.socket did not start"
/usr/lib/epitaph/peer send || fail "first datagram"
sleep 0.1
property filtered.service ActiveState inactive
echo 'IPAddressDeny=' >> /run/systemd/system/filtered.socket
systemctl daemon-reload
/usr/lib/epitaph/peer send || fail "second datagram"
until_ is filtered.service active
systemctl stop filtered.socket filtered.service
