# A service that fails starts again, as often as its limit lets it.
. /usr/lib/epitaph/lib

systemctl start restart.service
until_ is restart.service failed
same "starts" "$(wc -l < /run/restarts)" 4
property restart.service NRestarts 4
property restart.service ExecMainStatus 3
systemctl start restart.service && fail "it started beyond its limit"
systemctl reset-failed restart.service
systemctl start restart.service || fail "it did not start after reset-failed"
until_ is restart.service failed
same "starts" "$(wc -l < /run/restarts)" 8
