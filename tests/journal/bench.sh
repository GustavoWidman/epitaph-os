# A new ext4 volume in every machine. The reader checks that every timed
# record actually reached this filesystem, even on a low-space run.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
exec >/dev/console 2>&1
root=/var/log/journal
machine=$(cat /etc/machine-id)
bench=/usr/lib/epitaph/journal-bench
journalctl --relinquish-var
mount -t ext4 -L journal "$root"
"$bench" volatile "/run/log/journal/$machine"
journalctl --flush
mkdir -p /run/systemd/system /run/systemd/journald.conf.d
cat >/run/systemd/system/journal-job.service <<'UNIT'
[Unit]
StartLimitIntervalSec=0
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/run/current-system/sw/bin/true
UNIT
systemctl daemon-reload
config=/run/systemd/journald.conf.d/99-bench.conf
pid() {
    if [ -x /etc/epitaph/journalctl ]; then
        journalctl --writer-state | sed -n 's/^pid=\([0-9]*\) ready=1 .*storage=persistent .*/\1/p'
    else
        systemctl show -p MainPID --value systemd-journald.service
    fi
}
restart() {
    journalctl --sync
    old=$(pid)
    test "$old" -gt 1
    if [ -x /etc/epitaph/journalctl ]; then
        kill -KILL "$old"
    else
        systemctl restart systemd-journald.service
    fi
    for _ in $(seq 150); do
        current=$(pid)
        if [ -n "$current" ] && [ "$current" -gt 1 ] && [ "$current" != "$old" ]; then
            journalctl --flush
            return
        fi
        sleep 0.02
    done
    exit 1
}
printf '[Journal]\nCompress=no\nSeal=no\n' >"$config"
restart
"$bench" plain "$root/$machine" "$current"
rm "$config"
restart
"$bench" default "$root/$machine" "$current"
restart
printf 'restarted\n' | systemd-cat -t bench-restart
journalctl --sync
test "$(journalctl -D "$root/$machine" -t bench-restart -o cat)" = restarted
test "$(pid)" = "$current"
awk '/^Pss:/{print "\nbench restart.pss", $2, "KiB"}' "/proc/$current/smaps_rollup"
journalctl --relinquish-var
umount "$root"
