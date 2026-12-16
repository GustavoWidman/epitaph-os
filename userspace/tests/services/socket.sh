# The first connection starts the service of a socket, which gets them all. A
# socket may be for one network interface, which has to be there.
. /usr/lib/epitaph/lib

peer=/usr/lib/epitaph/peer
systemctl start answer.socket || fail "answer.socket did not start"
property answer.service ActiveState inactive
property answer.socket SubState listening
same "the mode of the socket" "$(stat -c %a /run/answer/socket)" 600
same "the answer" "$($peer ask /run/answer/socket)" "2 door door"
property answer.service ActiveState active
property answer.socket SubState running
same "the answer over TCP" "$($peer ask 127.0.0.1:7001)" "2 door door"

systemctl start local.socket || fail "local.socket did not start"
same "the answer through one interface" "$($peer ask 127.0.0.1:7003)" "1 local.socket"
systemctl stop local.socket local.service
systemctl start nowhere.socket 2> /dev/null && fail "a socket is for an interface that is not there"

# Stopped, it starts again with the next connection.
systemctl stop answer.service
same "the answer of another" "$($peer ask 127.0.0.1:7001)" "2 door door"
systemctl stop answer.socket answer.service
$peer ask 127.0.0.1:7001 2> /dev/null && fail "a stopped socket answers"
[ ! -e /run/answer/socket ] || fail "a stopped socket is still there"

# Its condition does not hold.
systemctl start local.socket || fail "an unmet condition is an error"
property local.socket ActiveState inactive
exit 0
