# A path unit starts its service when the file is there.
. /usr/lib/epitaph/lib

systemctl start wake.path || fail "wake.path did not start"
property wake.service ActiveState inactive
touch /run/wake
until_ is wake.service active
systemctl stop wake.path
