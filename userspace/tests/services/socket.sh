# The first connection starts the service of a socket, which gets them all.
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

# Stopped, it starts again with the next connection.
systemctl stop answer.service
same "the answer of another" "$($peer ask 127.0.0.1:7001)" "2 door door"
systemctl stop answer.socket answer.service
$peer ask 127.0.0.1:7001 2> /dev/null && fail "a stopped socket answers"
[ ! -e /run/answer/socket ] || fail "a stopped socket is still there"
exit 0
