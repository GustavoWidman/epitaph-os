# Switch back from the generation nixos::switch_home activated. The
# home's activation hook must run again for the original generation.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
original=$(readlink -e /run/booted-system)
home=/home/reader
test "$(readlink -e /run/current-system)" = "$(readlink -e "$original/specialisation/home-change")"
"$original/bin/switch-to-configuration" test
test "$(cat "$home/changes")" = "$(printf 'first\nsecond\nfirst')"
