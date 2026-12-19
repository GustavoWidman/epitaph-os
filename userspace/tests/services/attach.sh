# The peer waits for PID 1 to release the scope before stopping its slices.
. /usr/lib/epitaph/lib

/usr/lib/epitaph/peer bus attach || fail "attach"
systemctl stop test-1.slice test.slice || fail "stop slices"
