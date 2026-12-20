# All creators should accept a matching object installed by another process.
. /usr/lib/epitaph/lib

mkdir /run/creators
for i in $(seq 300); do
    echo "d /run/creators/dir$i 0750 user tty"
    echo "p /run/creators/pipe$i 0600 user tty"
    echo "L /run/creators/link$i - - - - dir$i"
    echo "f /run/creators/file$i 0640 user tty - text"
done > /run/creators.conf
pids=
for i in 1 2 3 4 5 6; do
    systemd-tmpfiles --create /run/creators.conf > /run/created$i 2>&1 &
    pids="$pids $!"
done
for pid in $pids; do
    wait "$pid" || { cat /run/created* | head; fail "creator failed"; }
done
same "directories" "$(stat -c '%a %U %G' /run/creators/dir* | sort -u)" "750 user tty"
same "pipes" "$(stat -c '%a %U %G' /run/creators/pipe* | sort -u)" "600 user tty"
same "link" "$(readlink /run/creators/link300)" dir300
same "contents" "$(cat /run/creators/file300)" text
