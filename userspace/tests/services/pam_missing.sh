# A unit with PAMName= fails to start when the PAM helper is absent.
. /usr/lib/epitaph/lib

rm -f /tmp/pam-missing-ran
if systemctl start pam-missing.service 2>/tmp/pam-missing-err; then
    fail "pam-missing.service started without the PAM helper"
fi
[ ! -e /tmp/pam-missing-ran ] || fail "command ran despite missing PAM helper"
same "result" "$(systemctl show pam-missing.service -p ActiveState -p ExecMainStatus)" \
    "ActiveState=failed
ExecMainStatus=224"
journalctl -u pam-missing.service -o cat > /tmp/pam-missing-log
grep -q 'PAM helper' /tmp/pam-missing-log || fail "no clear error in log: $(cat /tmp/pam-missing-log)"
