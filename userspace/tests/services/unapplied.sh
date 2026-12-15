# What a unit asks for and does not get is said.
. /usr/lib/epitaph/lib

systemctl start private.service || fail "private.service did not start"
systemctl status private.service > /tmp/status
grep 'Not applied:' /tmp/status | grep PrivateTmp | grep -q ProtectSystem ||
    fail "$(cat /tmp/status)"
systemctl restart private.service
same "reports in the log" "$(journalctl -u private -o cat | grep -c PrivateTmp)" 1
