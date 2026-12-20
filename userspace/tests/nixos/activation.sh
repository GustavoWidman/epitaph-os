# Both managers install the same wrappers and account database.
set -eu
test -u /run/wrappers/bin/su
test -x /run/wrappers/bin/newuidmap
test "$(stat -c '%a:%G' /etc/shadow)" = 640:shadow
test "$(stat -c '%a:%U' /home/visitor)" = 700:visitor
test "$(id -u visitor)" = 1000
if [ "$(cat /etc/test-suite)" = nixos ]; then
    test "$(readlink /init)" = /usr/lib/epitaph/init
    test "$(readlink /run/booted-system)" = "$(readlink /run/current-system)"
    test "$(cat /.epitaph-activation)" = "$(head -1 /run/current-system/epitaph-activation)"
    grep -q '/bash$' /activation-interpreters
    grep -q '/perl' /activation-interpreters
    test "$(cat /run/activation-checked)" = clean

    snapshots() {
        journalctl -b --no-pager -o cat | grep -Fc "using the generation's unit snapshot"
    }
    before=$(snapshots)
    test "$before" -gt 0
    systemctl daemon-reload
    test "$(snapshots)" -gt "$before"
    systemctl is-active nginx.service
fi
