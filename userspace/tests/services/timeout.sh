# What takes too long to start or to stop is killed.
. /usr/lib/epitaph/lib

systemctl start stubborn.service
until_ test -s /run/stubborn
pid=$(cat /run/stubborn)
systemctl stop stubborn.service
[ ! -e "/proc/$pid" ] || fail "it outlived SIGKILL"
property stubborn.service Result timeout

systemctl start slow.service 2> /dev/null && fail "a start without an end succeeded"
property slow.service Result timeout
