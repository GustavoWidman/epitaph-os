# The terminal of a service is its user's for as long as the service runs.
. /usr/lib/epitaph/lib

terminal=/dev/$(cut -d ' ' -f 1 /sys/class/tty/console/active)
cat > /run/systemd/system/seated.service <<UNIT
[Service]
User=user
StandardInput=tty
StandardOutput=journal
TTYPath=$terminal
ExecStart=/bin/sleep 1000
UNIT
systemctl daemon-reload
owner() {
    stat -c '%U %a' "$terminal"
}
is_users() {
    [ "$(owner)" = "user 620" ]
}
systemctl start seated.service || fail "the service did not start"
until_ is_users
systemctl stop seated.service
same "the terminal after the service" "$(owner)" "root 620"

# The commands beside a daemon leave it the terminal, and its kind is known.
cat > /run/seated <<'SCRIPT'
touch /run/seated-up
until [ -e /run/seated-go ]; do sleep 0.1; done
echo "$(cut -d ' ' -f 7 /proc/self/stat) $TERM" > /run/seated-on
exec sleep 1000
SCRIPT
cat > /run/systemd/system/seated.service <<UNIT
[Service]
StandardInput=tty
StandardOutput=journal
TTYPath=$terminal
TTYReset=yes
ExecStart=/bin/sh /run/seated
ExecStartPost=/bin/sh -c 'until [ -e /run/seated-up ]; do sleep 0.1; done'
UNIT
systemctl daemon-reload
systemctl start seated.service || fail "the service did not start again"
touch /run/seated-go
is_on() {
    [ -s /run/seated-on ]
}
until_ is_on
read -r number kind < /run/seated-on
[ "$number" != 0 ] || fail "the daemon lost its terminal"
case $terminal in
    /dev/tty[0-9]*) same "the kind of a virtual console" "$kind" linux ;;
    *) same "the kind of a serial line" "$kind" vt220 ;;
esac
same "the daemon" "$(systemctl show -P SubState seated.service)" running
systemctl stop seated.service

# A virtual console that a display server left dark shows text again, when the
# service that has it starts and when it has ended.
cat > /run/systemd/system/seated.service <<UNIT
[Service]
StandardInput=tty
StandardOutput=journal
TTYPath=/dev/tty9
TTYReset=yes
ExecStart=/bin/sleep 1000
UNIT
systemctl daemon-reload
same "the console is left dark" "$(probe graphics console)" "ok 1 4"
systemctl start seated.service || fail "the service did not start on the console"
is_text() {
    [ "$(probe console)" = "0 3" ]
}
until_ is_text
same "the console is left dark again" "$(probe graphics console)" "ok 1 4"
systemctl stop seated.service
same "the console after the service" "$(probe console)" "0 3"
