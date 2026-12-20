# The generation and the manager must agree on the compiled boot option.
set -eu
system=$(readlink -f /run/booted-system)
plan=$system/epitaph-prefetch
if [ "$(cat /etc/test-suite)" != nixos ]; then
    test ! -e "$plan"
    exit 0
fi
log=$(journalctl -b --no-pager -o cat)
if [ "$(cat /etc/test-prefetch)" = on ]; then
    test "$(head -1 "$plan")" = "v1 $system"
    grep -q '/bin/nginx ' "$plan"
    echo "$log" | grep -E '^boot prefetch: [1-9][0-9]* files, [1-9][0-9]* bytes$'
else
    test ! -e "$plan"
    if echo "$log" | grep -q '^boot prefetch:'; then exit 1; fi
fi
