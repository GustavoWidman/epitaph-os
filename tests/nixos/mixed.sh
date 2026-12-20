set -eux
test "$(cat /run/order)" = "$(printf 'first\nsecond\nhello')"
test "$(cat /run/activated)" = "$(readlink -f /run/current-system)"
test "$(cat /run/boot-order)" = "$(printf 'post-boot\nservice')"
test "$(cat /home/reader/activated)" = active
systemctl is-active home-manager-reader.service
systemctl show -P After systemd-user-sessions.service | grep -Fw home-manager-reader.service
test "$(systemctl show -P ExecMainPID home-manager-reader.service)" -gt 0
uid=$(id -u reader)
test "$uid" -gt 0
test "$(stat -Lc %u /run/agenix/message)" = "$uid"
test "$(stat -c %u /run/reader)" = "$uid"
report=/run/current-system/epitaph-activation-report
grep -E '^beforeSecrets[[:space:]]+Bash .*prepareKey' "$report"
grep -E '^users[[:space:]]+Bash ' "$report"
grep -E '^binsh[[:space:]]+native' "$report"
grep -E '^boot\.postBootCommands[[:space:]]+Bash .+after recording' "$report"
grep -E '^Home Manager reader[[:space:]]+service.*extra' "$report"
journalctl --sync
journalctl -b --no-pager -o cat | grep 'activation in Bash: .*beforeSecrets.*epitaph-activation-report'
journalctl -b --no-pager -o cat | grep 'activation group checkSecret: exit status: 1'
