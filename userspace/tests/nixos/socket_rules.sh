# What a unit may bind to and which interfaces its packets pass, under either
# service manager. systemd loads its own programs for that.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
units=/run/systemd/system
finish() {
    systemctl stop ruled.socket ruled.service || true
    rm -f $units/ruled.socket $units/ruled.service
    systemctl daemon-reload
    ip link delete wire 2> /dev/null || true
}
trap finish EXIT
mkdir -p $units
printf '[Service]\nExecStart=%s 30\n' "$(command -v sleep)" > $units/ruled.service

# listens <wanted> <address> <settings>: whether a socket unit gets it.
listens() {
    printf '[Unit]\nStartLimitIntervalSec=0\n[Socket]\n%s\n%b\n' "$2" "$3" > $units/ruled.socket
    systemctl daemon-reload
    systemctl reset-failed ruled.socket || true
    got=no
    if systemctl start ruled.socket 2> /dev/null; then got=yes; fi
    systemctl stop ruled.socket
    test "$got" = "$1" || {
        echo "$2 with $3: got $got, want $1"
        journalctl -b -u ruled.socket --no-pager | tail -20
        exit 1
    }
}
tcp=ListenStream=127.0.0.1:7061
listens yes $tcp ''
listens no $tcp 'SocketBindDeny=any'
listens yes $tcp 'SocketBindDeny=any\nSocketBindAllow=ipv4:tcp:7060-7062'
listens no $tcp 'SocketBindDeny=any\nSocketBindAllow=udp:7061'
listens yes $tcp 'SocketBindDeny=ipv6'
listens no 'ListenStream=[::1]:7061' 'SocketBindDeny=ipv6'
listens no ListenDatagram=127.0.0.1:7061 'SocketBindDeny=udp:7061'

# Next to lo there is one end of a wire. Nobody has to answer at the other for
# a datagram to leave.
ip link add wire type veth peer name eriw
udevadm settle
ip address add 10.92.0.1/24 dev wire
ip link set eriw up
ip link set wire up

# The shell sends one datagram to an address of each interface.
sends() {
    systemd-run --quiet --wait --pipe --collect "$1" "$(command -v bash)" -c '
        for address in 127.0.0.1 10.92.0.2; do
            exec 3<> "/dev/udp/$address/9"
            if echo x >&3; then echo "sent"; else echo "refused"; fi
        done 2> /dev/null'
}
check() {
    said=$(sends "--property=RestrictNetworkInterfaces=$1")
    test "$(echo $said)" = "$2" || { echo "$1: got "$said", want $2"; exit 1; }
}
check '' 'sent sent'
check lo 'sent refused'
check '~lo' 'refused sent'
