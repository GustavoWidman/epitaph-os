# What a unit asks for and does not get is said.
. /usr/lib/epitaph/lib

systemctl start unapplied.service || fail "unapplied.service did not start"
systemctl status unapplied.service > /tmp/status
grep 'Not applied:' /tmp/status | grep PrivateBPF | grep -q RestrictFileSystems ||
    fail "$(cat /tmp/status)"
systemctl restart unapplied.service
same "reports in the log" "$(journalctl -u unapplied -o cat | grep -c PrivateBPF)" 1
