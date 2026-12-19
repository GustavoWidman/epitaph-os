# Units and all public journal sockets remain usable during writer failure.
. /usr/lib/epitaph/lib

cat > /run/systemd/system/writer-job.service <<'UNIT'
[Unit]
StartLimitIntervalSec=0
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/true
UNIT
systemctl daemon-reload
journalctl --writer-state
/usr/lib/epitaph/peer writer
