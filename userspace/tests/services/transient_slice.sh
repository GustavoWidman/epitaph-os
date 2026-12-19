# The auxiliary slice and its parent must be ready before the command runs.
. /usr/lib/epitaph/lib

/usr/lib/epitaph/peer bus transient-slice || fail "transient service in a slice"
same "service group" "$(cat /run/transient-group)" "0::/batch.slice/batch-work.slice/transient-slice.service"
same "slice memory.max" "$(cat /run/transient-limit)" 67108864
systemctl stop batch-work.slice batch.slice || fail "stop slices"
