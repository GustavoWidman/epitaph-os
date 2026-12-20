# Switch to a generation that changes a Home Manager home, and back. A
# changed generation must run the regular Home Manager service, even when
# the initial job completed without starting its command. The name sorts
# after nixos::switch, which expects no earlier switch to have started
# sysinit-reactivation.target.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
original=$(readlink -e /run/current-system)
home=/home/reader
unit=home-manager-reader.service
test -L "$home/old/deep/file"
test "$(cat "$home/changes")" = first
invocation=$(systemctl show -P InvocationID "$unit")
"$original/specialisation/home-change/bin/switch-to-configuration" test
test "$(systemctl show -P InvocationID "$unit")" != "$invocation"
test "$(systemctl show -P ExecMainPID "$unit")" -gt 0
test ! -L "$home/old/deep/file"
test ! -e "$home/old"
test -L "$home/added"
test "$(cat "$home/added")" = new
test "$(cat "$home/changes")" = "$(printf 'first\nsecond')"
test "$(wc -l < "$home/changes")" = 2
"$original/bin/switch-to-configuration" test
test "$(cat "$home/changes")" = "$(printf 'first\nsecond\nfirst')"
