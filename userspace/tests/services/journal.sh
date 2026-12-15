# The log holds what services print and send, and gives it back.
. /usr/lib/epitaph/lib

systemctl start talk.service
# What went through the socket has its own way there.
until_ sh -c 'journalctl -t talker -o cat | grep -q "through the socket"'
said=$(journalctl -b -u talk.service -o cat | sort | tr '\n' ,)
case $said in
*grave,*plain,*"through the socket,"*) ;;
*) fail "journalctl -u: $said" ;;
esac
same "journalctl -p err" "$(journalctl -u talk -p err -o cat)" grave
same "journalctl -n" "$(journalctl -n 1 -t talker -o cat)" "through the socket"
journalctl -u talk -p err -o json > /tmp/json
for field in '"MESSAGE":"grave"' '"PRIORITY":"3"' '"_SYSTEMD_UNIT":"talk.service"' '"_PID":"'; do
    grep -q "$field" /tmp/json || fail "journalctl -o json: $(cat /tmp/json)"
done

# It prints what comes once it follows, which may take it a while.
: > /tmp/followed
journalctl -f -n 0 -p err -u talk -o cat > /tmp/followed &
until_ sh -c 'systemctl start talk.service && grep -q grave /tmp/followed'
kill $!
