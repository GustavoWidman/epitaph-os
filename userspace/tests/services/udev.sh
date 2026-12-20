# A change to the loopback record should leave unrelated records unopened.
. /usr/lib/epitaph/lib
set -eu
mkdir -p /run/udev/data
cd /run/udev/data
trap 'rm -f n1 n999' EXIT
echo 'G:unrelated' > n999
printf 'G:systemd\nE:SYSTEMD_ALIAS=/dev/first\n' > n1
until_ is dev-first.device active
/usr/lib/epitaph/peer udev
property dev-first.device ActiveState inactive
