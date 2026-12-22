# The log holds what services print and send, and gives it back.
. /usr/lib/epitaph/lib

same "journal version" "$(journalctl --version | head -n 1)" "systemd 262 (262.2)"
same "manager version" "$(systemctl --version)" "$(journalctl --version)"

systemctl start talk.service
# What went through the socket has its own way there.
until_ sh -c 'journalctl -t talker -o cat | grep -q "through the socket"'
said=$(journalctl -b -u talk.service -o cat | sort | tr '\n' ,)
case $said in
*grave,*plain,*"through the socket,"*) ;;
*) fail "journalctl -u: $said" ;;
esac
same "journalctl -p err" "$(journalctl -u talk -p err -o cat)" grave
# It takes a date as `systemctl show` prints it.
at=$(systemctl show -P InactiveExitTimestamp talk.service)
same "journalctl --since" "$(journalctl -u talk -p err --since "$at" -o cat)" grave
same "journalctl --since with a weekday" "$(journalctl -u talk -p err --since "$(date -u -d "$at" '+%a %F %T UTC')" -o cat)" grave
same "journalctl --since the future" "$(journalctl -u talk --since "2100-01-01 00:00:00 UTC" -o cat)" ""
same "journalctl -n" "$(journalctl -n 1 -t talker -o cat)" "through the socket"
journalctl -u talk -p err -o json > /tmp/json
for field in '"MESSAGE":"grave"' '"PRIORITY":"3"' '"_SYSTEMD_UNIT":"talk.service"' '"_PID":"'; do
    grep -q "$field" /tmp/json || fail "journalctl -o json: $(cat /tmp/json)"
done

# What the kernel says is there too, and what programs write to its log.
[ -n "$(journalctl -k -t kernel -n 1 -o cat)" ] || fail "nothing of the kernel"
echo "<3>writer[5]: back\\slash" > /dev/kmsg
until_ sh -c 'journalctl -k -p err -t writer -o cat | grep -q slash'
same "a message by /dev/kmsg" "$(journalctl -b --dmesg -t writer -o cat)" 'back\slash'
[ -z "$(journalctl -k -u talk)" ] || fail "journalctl -k -u"

# It prints what comes once it follows, which may take it a while.
: > /tmp/followed
journalctl -f -n 0 -p err -u talk -o cat > /tmp/followed &
until_ sh -c 'systemctl start talk.service && grep -q grave /tmp/followed'
kill $!

# A finite query ends with the last matching cursor. The same cursor in a
# JSON record resumes strictly after that entry, even with a filter.
journalctl -p err -u talk --output=json --all --show-cursor > /tmp/cursors
cursor=$(sed -n 's/^-- cursor: //p' /tmp/cursors)
[ -n "$cursor" ] || fail "no cursor"
same "last JSON cursor" "$(sed -n 's/.*"__CURSOR":"\([^"]*\)".*/\1/p' /tmp/cursors | tail -1)" "$cursor"
same "nothing past the end" "$(journalctl -p err -u talk --after-cursor="$cursor" -o cat)" ""
systemctl start talk.service
until_ sh -c "journalctl -p err -u talk --after-cursor='$cursor' -o cat | grep -q grave"
same "one new entry" "$(journalctl -p err -u talk --after-cursor="$cursor" -o cat)" grave

# The notice precedes the first accepted line in the next interval.
cat > /run/systemd/system/limited-log.service <<'UNIT'
[Service]
Type=oneshot
LogRateLimitIntervalSec=100ms
LogRateLimitBurst=1
ExecStart=/bin/sh -c 'echo first; echo second; sleep 0.3; echo third'
SyslogIdentifier=limited-log
UNIT
systemctl daemon-reload
systemctl start limited-log
same "rate limited output" "$(journalctl -t limited-log -o cat)" "first
third"
journalctl -u limited-log -o cat | grep -qx 'Suppressed 1 messages from limited-log.service' ||
    fail "missing suppression notice"

# A sender cannot claim another unit, even with UNIT or _PID.
cat > /run/systemd/system/records.service <<'UNIT'
[Service]
Type=oneshot
User=user
ExecStart=/usr/lib/epitaph/peer journal
UNIT
systemctl daemon-reload
systemctl start records.service
until_ sh -c 'journalctl -t records -o json | grep -Fq "\"MESSAGE\":[97,10,0,98]"'
journalctl -t records -o json > /tmp/records
same "complete records" "$(wc -l < /tmp/records)" 132
same "authenticated uid" "$(grep -c '"_UID":"1000"' /tmp/records)" 132
same "claimed unit" "$(journalctl -u talk -t records -o json)" ""
same "reception times" "$(grep -c '"_SOURCE_REALTIME_TIMESTAMP":"[0-9]*"' /tmp/records)" 132
boot=$(tr -d '-' < /proc/sys/kernel/random/boot_id)
machine=$(cat /etc/machine-id)
grep -Fq "\"_BOOT_ID\":\"$boot\"" /tmp/records || fail "wrong boot ID"
grep -Fq "\"_MACHINE_ID\":\"$machine\"" /tmp/records || fail "wrong machine ID"
journalctl -k -t writer -o json > /tmp/kernel-entry
for clock in BOOTTIME MONOTONIC; do
    grep -q "\"_SOURCE_${clock}_TIMESTAMP\":\"[0-9]*\"" /tmp/kernel-entry || fail "missing kernel $clock"
done

# The child inherits the same output descriptor. Each write ends without
# a newline, including the last one before EOF.
cat > /run/systemd/system/shared.service <<'UNIT'
[Service]
Type=oneshot
ExecStart=/usr/lib/epitaph/peer shared
SyslogIdentifier=shared
SyslogFacility=local2
UNIT
systemctl daemon-reload
systemctl start shared
until_ sh -c 'journalctl -u shared -t shared -o cat | grep -q after'
same "lines split at sender changes" "$(journalctl -u shared -t shared -o cat)" "before
middle
after"
journalctl -u shared -t shared -o json > /tmp/shared
for pair in before:0 middle:1000 after:0; do
    grep -F "\"MESSAGE\":\"${pair%:*}\"" /tmp/shared | grep -Fq "\"_UID\":\"${pair#*:}\",\"_GID\":\"${pair#*:}\"" ||
        fail "wrong credentials for $pair: $(cat /tmp/shared)"
done
same "stream facility" "$(grep -c '"SYSLOG_FACILITY":"18"' /tmp/shared)" 3

# Unit jobs still run while a stopped writer holds a partial line open.
cat > /run/systemd/system/partial.service <<'UNIT'
[Service]
ExecStart=/bin/sh -c 'printf unfinished; kill -STOP $$$$; echo finished'
SyslogIdentifier=partial
UNIT
cat > /run/systemd/system/unrelated.service <<'UNIT'
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=:true
UNIT
systemctl daemon-reload
systemctl start partial
pid=$(systemctl show -P MainPID partial)
until_ grep -q '^State:.*T' "/proc/$pid/status"
systemctl start unrelated || fail "cannot start unrelated unit"
property unrelated ActiveState active
systemctl stop unrelated || fail "cannot stop unrelated unit"
property unrelated ActiveState inactive
kill -CONT "$pid"
until_ sh -c 'journalctl -t partial -o cat | grep -qx unfinishedfinished'
