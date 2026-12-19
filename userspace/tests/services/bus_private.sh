# The private systemd1 peer works before any system bus is available.
. /usr/lib/epitaph/lib

same "socket permissions" "$(stat -c %a /run/systemd/private)" 600
same "private socket as a user" "$(as_service User=user '/usr/lib/epitaph/peer bus denied && echo denied')" denied

cat > /run/systemd/system/bus-worker.service <<'UNIT'
[Service]
Type=exec
ExecStart=/bin/sleep 60
UNIT
ln -s /dev/null /run/systemd/system/bus-masked.service
/usr/lib/epitaph/peer bus bus-worker.service bus-masked.service || fail "private D-Bus calls"
rm /run/systemd/system/bus-worker.service /run/systemd/system/bus-masked.service
