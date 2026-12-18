# Check the record both before exec returns and after the child exits.
. /usr/lib/epitaph/lib
mkdir -p /var/log
: > /run/utmp
: > /var/log/wtmp
cat > /run/systemd/system/record@.service <<'UNIT'
[Service]
Type=oneshot
UtmpIdentifier=%I
TTYPath=/dev/ttyAMA0
ExecStart=/bin/cp /run/utmp /run/live
UNIT
systemctl daemon-reload
systemctl start record@ttyAMA0.service || fail "could not record session"
field() { dd if="$1" bs=1 skip="$2" count="$3" 2>/dev/null; }
same "id" "$(field /run/live 40 4)" AMA0
same "line" "$(field /run/live 8 7)" ttyAMA0
same "initial type" "$(field /run/live 0 1)" "$(printf '\005')"
same "final type" "$(field /run/utmp 0 1)" "$(printf '\010')"
same "both history records" "$(stat -c %s /var/log/wtmp)" "$((2 * $(stat -c %s /run/live)))"
