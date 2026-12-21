set -eux
test "$(cat /run/order)" = "$(printf 'first\nsecond\nhello')"
test "$(cat /run/activated)" = "$(readlink -f /run/current-system)"
report=/run/current-system/epitaph-activation-report
for step in users etc agenixNewGeneration agenixInstall agenixChown wrappers tmpfiles 'Home Manager reader'; do
    grep -E "^${step}[[:space:]]+native" "$report"
done
for pass in '' -dev -dev-early; do
    systemctl is-active "systemd-tmpfiles-setup$pass.service"
    test "$(systemctl show -P ExecMainPID "systemd-tmpfiles-setup$pass.service")" = 0
done
test ! -e /run/strangers
journalctl --sync
# checkSecret goes on after a failed command, and the manager reports it.
for step in beforeSecrets prepareKey checkSecret damagedProgram lastMarker; do
    grep -E "^${step}[[:space:]]+program" "$report"
done
grep -E '^needsBash[[:space:]]+Bash .*No program: ' "$report"
test "$(cat /run/needs-bash)" = 'bash 5'
journalctl -b --no-pager -o cat | grep 'activation group checkSecret: exit status: 1'
test "$(cat /run/last)" = /usr/lib/epitaph/init
# A damaged program leaves its work to the script.
grep -E '^/nix/store/.*/bash$' /run/damaged
journalctl -b --no-pager -o cat | grep 'not as a program' > /run/replaced
test "$(wc -l < /run/replaced)" = 1
grep 'activation group damagedProgram runs in Bash' /run/replaced
journalctl -b --no-pager -o cat | grep -F "activation in Bash: needsBash, boot.postBootCommands. See /"
journalctl -b --no-pager -o cat | grep 'tmpfiles: /run/strangers: there is no group strangers'
systemctl is-active home-manager-reader.service
test "$(systemctl show -P ExecMainPID home-manager-reader.service)" = 0
test "$(cat /home/reader/note)" = native
uid=$(id -u reader)
gid=$(id -g reader)
test "$uid" -gt 1000
test "$gid" -ge 400
test "$gid" -le 999
for group in from-members from-extra; do
    id -nG reader | grep -Fw "$group"
done
for file in /run/agenix/message /run/reader /etc/test-owner /home/reader; do
    test "$(stat -Lc %u:%g "$file")" = "$uid:$gid"
done
test "$(stat -c %u:%g /home/reader/note)" = "$uid:$gid"

# Run just this generation's upstream snippet, as a switch would.
sha256sum /etc/passwd /etc/group /etc/shadow /etc/subuid /etc/subgid \
    /var/lib/nixos/uid-map /var/lib/nixos/gid-map /var/lib/nixos/auto-subuid-map \
    /var/lib/nixos/declarative-users /var/lib/nixos/declarative-groups > /run/accounts.before
/etc/test-stock-users
sha256sum -c /run/accounts.before
