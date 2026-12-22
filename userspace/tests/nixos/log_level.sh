# `systemctl log-level` reads and sets how much the manager says, with either
# manager.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
units=/run/systemd/system
fail() {
    echo "$*"
    exit 1
}
same() { [ "$2" = "$3" ] || fail "$1: '$2' is not '$3'"; }
said() { journalctl -q -b -u quiet.service -o cat | grep -ci "started\|finished" || true; }
trap 'systemctl log-level info || true
    rm -rf $units/quiet.service
    systemctl daemon-reload' EXIT
mkdir -p $units
printf '[Service]\nType=oneshot\nExecStart=/run/current-system/sw/bin/true\n' \
    > $units/quiet.service
systemctl daemon-reload

same "at first" "$(systemctl log-level)" info
systemctl start quiet.service
for _ in $(seq 50); do
    [ "$(said)" -gt 0 ] && break
    sleep 0.1
done
before=$(said)
[ "$before" -gt 0 ] || fail "nothing is said at info"

systemctl log-level err
same "set" "$(systemctl log-level)" err
systemctl start quiet.service
sleep 1
same "said at err" "$(said)" "$before"

systemctl log-level info
systemctl start quiet.service
for _ in $(seq 50); do
    [ "$(said)" -gt "$before" ] && break
    sleep 0.1
done
[ "$(said)" -gt "$before" ] || fail "nothing is said at info again"
systemctl log-level debug
same "set by name" "$(systemctl log-level)" debug
systemctl log-level loud && fail "a level with no meaning went well"
same "after it" "$(systemctl log-level)" debug
