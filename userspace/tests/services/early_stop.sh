# ExecStop= is for a service that is up, so a failed ExecStartPost= does not run
# it.
. /usr/lib/epitaph/lib

cat > /run/systemd/system/early-post.service <<'UNIT'
[Service]
ExecStart=/bin/sleep 1000
ExecStartPost=/bin/false
ExecStop=/bin/touch /run/early-post.stop
ExecStopPost=/bin/touch /run/early-post.stop-post
UNIT
systemctl daemon-reload

systemctl start early-post.service 2> /dev/null && fail "a failed ExecStartPost= is no failure"
property early-post.service Result exit-code
[ -e /run/early-post.stop ] && fail "ExecStop= ran after a failed ExecStartPost="
[ -e /run/early-post.stop-post ] || fail "ExecStopPost= did not run after a failed ExecStartPost="
true
