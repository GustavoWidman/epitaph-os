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
