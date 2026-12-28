# The first connection starts the service of a socket, which gets them all. A
# socket may be for one network interface, which has to be there, and may have
# larger buffers than programs are allowed.
. /usr/lib/epitaph/lib

peer=/usr/lib/epitaph/peer
systemctl start answer.socket || fail "answer.socket did not start"
property answer.service ActiveState inactive
property answer.socket SubState listening
same "the mode of the socket" "$(stat -c %a /run/answer/socket)" 600
same "the answer" "$($peer ask /run/answer/socket)" "2 door door"
property answer.service ActiveState active
property answer.socket SubState running
same "the answer over TCP" "$($peer ask 127.0.0.1:7001)" "2 door door"

systemctl start local.socket || fail "local.socket did not start"
same "the answer through one interface" "$($peer ask 127.0.0.1:7003)" "1 local.socket"
systemctl stop local.socket local.service
systemctl start nowhere.socket 2> /dev/null && fail "a socket is for an interface that is not there"

# The buffers of each kind of socket are as large as the unit says, whatever
# the limits of other programs: the kernel sets aside twice the size asked for.
systemctl start roomy.socket || fail "roomy.socket did not start"
for limit in rmem_max wmem_max; do
    [ "$(cat /proc/sys/net/core/$limit)" -lt 16777216 ] || fail "$limit does not limit this"
done
same "the buffers" "$($peer ask /run/roomy | uniq -c | xargs)" "2 33554432 50331648"
systemctl stop roomy.socket

# A message brings its sender's credentials and where it was sent only if the
# unit asks for them: they need room that the program has to make.
printf '[Service]\nExecStart=%s told\n' $peer > /run/systemd/system/told.service
for passes in no yes; do
    cat > /run/systemd/system/told.socket <<UNIT
[Socket]
ListenStream=/run/told
ListenNetlink=route 1
ListenDatagram=127.0.0.1:7005
ListenDatagram=[::1]:7005
PassCredentials=$passes
PassPacketInfo=$passes
UNIT
    systemctl daemon-reload
    systemctl start told.socket || fail "told.socket did not start"
    if [ $passes = yes ]; then want="10 11 01 01"; else want="00 00 00 00"; fi
    same "what comes with a message ($passes)" "$($peer ask /run/told | xargs)" "$want"
    systemctl stop told.socket told.service
done

# Stopped, it starts again with the next connection.
systemctl stop answer.service
same "the answer of another" "$($peer ask 127.0.0.1:7001)" "2 door door"
systemctl stop answer.socket answer.service
$peer ask 127.0.0.1:7001 2> /dev/null && fail "a stopped socket answers"
[ ! -e /run/answer/socket ] || fail "a stopped socket is still there"

# While a socket waits for its turn to stop, connections are turned away.
cat > /run/systemd/system/waited.socket <<'UNIT'
[Socket]
ListenStream=/run/waited
UNIT
cat > /run/systemd/system/waited.service <<'UNIT'
[Service]
ExecStart=/bin/sleep 1000
UNIT
cat > /run/systemd/system/holder.service <<'UNIT'
[Unit]
Requires=waited.socket
After=waited.socket
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/true
ExecStop=/bin/sh -c "until [ -e /run/asked ]; do sleep 0.01; done"
TimeoutStopSec=20
UNIT
systemctl daemon-reload
systemctl start waited.service
systemctl start waited.socket 2> /dev/null && fail "a socket started beside its service"
systemctl stop waited.service
systemctl start holder.service || fail "holder.service did not start"
systemctl stop --no-block waited.socket
until_ is holder.service deactivating
$peer ask /run/waited > /dev/null 2>&1 || true
touch /run/asked
until_ is waited.socket inactive
property holder.service Result success
property waited.service ActiveState inactive

# The directories that are missing on the way to a socket get the mode that its
# unit names. Those that are there keep theirs.
units=/run/systemd/system
printf '[Service]\nExecStart=/bin/true\n' > $units/each@.service
printf '[Socket]\nListenStream=/run/doors/kept/door\nService=waited.service\n' > $units/kept.socket
printf '[Socket]\nListenFIFO=/run/doors/pipe/door\nService=waited.service\n' > $units/pipe.socket
printf '[Socket]\nListenStream=/run/doors/each/door\nAccept=yes\n' > $units/each.socket
printf '[Socket]\nListenStream=/run/doors/new/in/door\nDirectoryMode=0770\nService=waited.service\n' \
    > $units/new.socket
mkdir -m 755 /run/doors
mkdir -m 700 /run/doors/kept
mkdir -m 750 /run/doors/pipe /run/doors/each
systemctl daemon-reload
systemctl start kept.socket pipe.socket each.socket new.socket || fail "a socket did not start"
modes=$(stat -c %a /run/doors/kept /run/doors/pipe /run/doors/each /run/doors/new /run/doors/new/in | xargs)
same "the modes of the directories" "$modes" "700 750 750 770 770"
systemctl stop kept.socket pipe.socket each.socket new.socket

# What is only for TCP is no reason to refuse a unit that has UDP as well.
printf '[Socket]\nListenStream=127.0.0.1:7011\nListenDatagram=127.0.0.1:7011\n%s\n%s\n' \
    NoDelay=yes Service=waited.service > $units/both.socket
systemctl daemon-reload
systemctl start both.socket || fail "both.socket did not start"
systemctl stop both.socket

# A link to a socket takes no other file's place, unless the unit removes its
# files when it stops.
for removes in no yes; do
    printf '[Socket]\nListenStream=/run/linked\nSymlinks=/run/links/new /run/taken\n%s\n%s\n' \
        RemoveOnStop=$removes Service=waited.service > $units/linked.socket
    echo mine > /run/taken
    systemctl daemon-reload
    systemctl start linked.socket || fail "linked.socket did not start"
    same "the link" "$(readlink /run/links/new)" /run/linked
    same "the other link ($removes)" "$(readlink /run/taken)" \
        "$([ $removes = no ] || echo /run/linked)"
    systemctl stop linked.socket
done

# The mode and the owner are those of the socket's or the FIFO's own file. A link
# in its place is not followed.
for kind in ListenStream ListenDatagram ListenFIFO; do
    printf '[Socket]\n%s=/run/owned/door\nSocketMode=0620\nSocketUser=user\n%s\n' \
        $kind Service=waited.service > $units/owned.socket
    systemctl daemon-reload
    systemctl start owned.socket || fail "owned.socket did not start with $kind"
    same "the file of $kind" "$(stat -c '%a %U' /run/owned/door)" "620 user"
    systemctl stop owned.socket
    rm -f /run/owned/door
    mkfifo -m 600 /run/other
    ln -s /run/other /run/owned/door
    systemctl start owned.socket 2> /dev/null && fail "$kind follows a link"
    same "the file that $kind left alone" "$(stat -c '%a %U' /run/other)" "600 root"
    systemctl reset-failed owned.socket
    rm /run/owned/door /run/other
done

# Its condition does not hold.
systemctl start local.socket || fail "an unmet condition is an error"
property local.socket ActiveState inactive
exit 0
