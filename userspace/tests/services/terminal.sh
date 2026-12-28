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
