# Units that come and go leave nothing behind.
. /usr/lib/epitaph/lib

# The log takes 8 MiB, which is memory of the manager. Once it is full, a new
# line takes the place of an old one.
cat > /run/systemd/system/fill.service << END
[Service]
Type=oneshot
LogRateLimitIntervalSec=0
IgnoreSIGPIPE=no
ExecStart=/bin/sh -c 'yes $(printf %0200d 0) | head -n 22000'
END
systemctl daemon-reload
systemctl start fill.service || fail "the log is not full"

while read -r kind rounds; do
    /usr/lib/epitaph/peer turnover $kind $rounds || fail "$kind leave something behind"
done << END
services 50
scopes 50
mounts 200
instances 150
streams 250
END
