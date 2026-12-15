# Each connection to a socket with Accept= gets a service of its own.
. /usr/lib/epitaph/lib

systemctl start echo.socket || fail "echo.socket did not start"
for text in one two three; do
    same "the echo" "$(/usr/lib/epitaph/peer ask 127.0.0.1:7002 "$text")" "$text"
done
property echo.socket NAccepted 3
same "what the last one was told" "$(cat /run/echo)" "before
127.0.0.1"
property echo.socket SubState listening
# Those that went well leave nothing.
are_gone() {
    [ -z "$(systemctl list-units --all --plain --no-legend 'echo@*')" ]
}
until_ are_gone
systemctl stop echo.socket
