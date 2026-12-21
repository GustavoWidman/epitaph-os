# A snippet of the configuration ran as a program of the manager, and with it
# the end of the activation script, which links the running system.
set -eu
system=/run/current-system
grep -E '^testProgram[[:space:]]+program' "$system/epitaph-activation-report"
test "$(cat /run/test-program)" = "$(printf 'one\ntwo\n/usr/lib/epitaph/init')"
test "$(readlink "$system")" = "$(readlink /run/booted-system)"
