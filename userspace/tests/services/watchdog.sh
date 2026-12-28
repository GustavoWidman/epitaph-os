# A service that falls silent is ended.
. /usr/lib/epitaph/lib

systemctl start watchdog.service || fail "watchdog.service did not start"
until_ is watchdog.service failed
property watchdog.service Result watchdog

# Its main process is told whom the watchdog watches.
same "whom the watchdog is for" "$(as_service 'WatchdogSec=1min' '[ "$WATCHDOG_PID" = $$ ] && echo $WATCHDOG_USEC')" 60000000
same "who else is told" "$(as_service '' 'echo ${WATCHDOG_PID-none}')" none
