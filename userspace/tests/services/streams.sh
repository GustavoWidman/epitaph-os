# The files a service names for its standard streams.
. /usr/lib/epitaph/lib

units=/run/systemd/system
# written <settings> <script>: runs the script with those streams.
written() {
    echo "$2" > /run/streams
    printf '%s\n' '[Unit]' 'StartLimitIntervalSec=0' '[Service]' 'Type=oneshot' "$1" \
        'ExecStart=/bin/sh /run/streams' > $units/streams.service
    systemctl daemon-reload
    systemctl start streams.service || fail "it did not start with $1"
}
turns='echo one; echo two >&2; echo three; echo four >&2'

# Output and errors that go to one file stand in it one after another.
for kind in file truncate append; do
    rm -f /run/both
    written "StandardOutput=$kind:/run/both
StandardError=$kind:/run/both" "$turns"
    same "$kind: for both" "$(xargs < /run/both)" "one two three four"
done
written 'StandardOutput=truncate:/run/out
StandardError=truncate:/run/err' "$turns"
same "a file for each" "$(xargs < /run/out), $(xargs < /run/err)" "one three, two four"

# One file for input and output is one descriptor with one place in it.
printf 'first\nsecond\n' > /run/talk
written 'StandardInput=file:/run/talk
StandardOutput=file:/run/talk' 'read -r line; cat > /dev/null; echo "read $line"'
same "a file that is read and written" "$(xargs < /run/talk)" "first second read first"

# A terminal does not become that of the service.
terminal=/dev/$(cut -d ' ' -f 1 /sys/class/tty/console/active)
written "StandardOutput=file:$terminal" 'cut -d " " -f 7 /proc/self/stat > /run/terminal'
same "the terminal of a service that writes to one" "$(cat /run/terminal)" 0

# The file may be a socket that somebody listens on.
printf '%s\n' '[Socket]' 'ListenStream=/run/doors/caught' 'Accept=yes' > $units/caught.socket
printf '%s\n' '[Service]' 'StandardInput=socket' 'StandardOutput=truncate:/run/caught' \
    'ExecStart=/bin/cat' > "$units/caught@.service"
systemctl daemon-reload
systemctl start caught.socket || fail "the socket did not start"
written 'StandardOutput=file:/run/doors/caught' 'echo through a socket'
is_caught() {
    [ "$(cat /run/caught)" = "through a socket" ]
}
until_ is_caught
systemctl stop caught.socket
