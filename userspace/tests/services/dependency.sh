# What requires a unit that fails does not start, and what wants it does.
. /usr/lib/epitaph/lib

systemctl start needs-broken.service 2> /tmp/said && fail "needs-broken started"
grep -q 'A dependency job for needs-broken.service failed' /tmp/said ||
    fail "systemctl says: $(cat /tmp/said)"
property needs-broken.service ActiveState inactive
[ ! -e /run/needs-broken ] || fail "needs-broken ran"
property broken.service ActiveState failed
until_ is broken-report.service active

systemctl start wants-broken.service || fail "wants-broken did not start"
property wants-broken.service ActiveState active
