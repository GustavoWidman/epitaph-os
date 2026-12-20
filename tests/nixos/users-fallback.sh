# A native plan with a damaged users specification must recover at boot.
set -eu
grep -Eq '^users[[:space:]]+native' /run/current-system/epitaph-activation-report
journalctl --sync
journalctl -b --no-pager -o cat | grep -F 'running stock users snippet in Bash'
test ! -e /run/activation-checked
test "$(id -u visitor)" = 1000
test "$(stat -c '%a:%G' /etc/shadow)" = 640:shadow
test -s /var/lib/nixos/uid-map
test -u /run/wrappers/bin/su
