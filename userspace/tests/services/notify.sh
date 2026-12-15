# A service is up when it says so, and not before.
. /usr/lib/epitaph/lib

systemctl start notify.service || fail "notify.service did not start"
[ -e /run/up ] || fail "it was up before it said so"
property notify.service StatusText 'up and running'
systemctl status notify.service | grep -q 'Status: "up and running"' ||
    fail "systemctl status does not say what it said"
systemctl stop notify.service

systemctl start notify-never.service 2> /dev/null &&
    fail "a service came up without saying so"
property notify-never.service Result protocol
