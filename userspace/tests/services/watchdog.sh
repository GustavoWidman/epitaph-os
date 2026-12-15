# A service that falls silent is ended.
. /usr/lib/epitaph/lib

systemctl start watchdog.service || fail "watchdog.service did not start"
until_ is watchdog.service failed
property watchdog.service Result watchdog
