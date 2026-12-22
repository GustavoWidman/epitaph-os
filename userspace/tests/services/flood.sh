# Notifications without end leave the manager time for everything else.
. /usr/lib/epitaph/lib

cat > /run/systemd/system/last-words.service <<'UNIT'
[Unit]
StartLimitIntervalSec=0
[Service]
Type=notify
RemainAfterExit=yes
ExecStart=/usr/lib/epitaph/peer last
UNIT
/usr/lib/epitaph/peer flood || fail "the manager only reads notifications"
[ -n "$(journalctl -k -t kernel -n 1 -o cat)" ] || fail "the log holds nothing else"
