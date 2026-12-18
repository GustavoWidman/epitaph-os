# Leave input queued while starting the service would stop a conflicting unit.
. /usr/lib/epitaph/lib
cat > /run/systemd/system/block.service <<'UNIT'
[Service]
ExecStart=/bin/sleep 60
UNIT
cat > /run/systemd/system/defer.socket <<'UNIT'
[Socket]
ListenStream=/run/defer
DeferTrigger=patient
DeferTriggerMaxSec=5
UNIT
cat > /run/systemd/system/defer.service <<'UNIT'
[Unit]
Conflicts=block.service
[Service]
ExecStart=/usr/lib/epitaph/peer answer
UNIT
systemctl daemon-reload
systemctl start block.service defer.socket || fail "could not start socket and blocker"
/usr/lib/epitaph/peer ask /run/defer > /run/reply &
client=$!
deferred() { [ "$(systemctl show -P SubState defer.socket)" = deferred ]; }
until_ deferred
property block.service ActiveState active
systemctl stop block.service
wait "$client" || fail "connection dropped"
same "the queued request" "$(cat /run/reply)" "1 defer.socket"
systemctl stop defer.service defer.socket
