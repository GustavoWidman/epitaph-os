# ExecStop= is for a service that is up, so neither a failed ExecStartPost= nor
# a stop in the middle of a reload runs it.
. /usr/lib/epitaph/lib

cat > /run/systemd/system/early-post.service <<'UNIT'
[Service]
ExecStart=/bin/sleep 1000
ExecStartPost=/bin/false
ExecStop=/bin/touch /run/early-post.stop
ExecStopPost=/bin/touch /run/early-post.stop-post
UNIT
# KillMode=process spares neither the main process nor the command.
cat > /run/systemd/system/early-reload.service <<'UNIT'
[Service]
KillMode=process
ExecStart=/bin/sleep 1000
ExecReload=/bin/sh -c 'echo $$$$ > /run/early-reload.pid; exec sleep 1000'
ExecStop=/bin/touch /run/early-reload.stop
ExecStopPost=/bin/touch /run/early-reload.stop-post
UNIT
systemctl daemon-reload

systemctl start early-post.service 2> /dev/null && fail "a failed ExecStartPost= is no failure"
property early-post.service Result exit-code
[ -e /run/early-post.stop ] && fail "ExecStop= ran after a failed ExecStartPost="
[ -e /run/early-post.stop-post ] || fail "ExecStopPost= did not run after a failed ExecStartPost="

systemctl start early-reload.service || fail "early-reload.service did not start"
systemctl reload --no-block early-reload.service || fail "the reload was refused"
until_ [ -s /run/early-reload.pid ]
property early-reload.service SubState reload
systemctl stop early-reload.service || fail "early-reload.service did not stop"
property early-reload.service Result success
[ -e /run/early-reload.stop ] && fail "ExecStop= ran in the middle of a reload"
[ -e /run/early-reload.stop-post ] || fail "ExecStopPost= did not run after a reload was cut short"
[ -d "/proc/$(cat /run/early-reload.pid)" ] && fail "the command of ExecReload= goes on"
true
