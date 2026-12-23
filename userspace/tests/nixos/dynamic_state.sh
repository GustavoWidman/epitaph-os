# A service with `DynamicUser=` that has state from before keeps the number that
# owns it, if it can have it, and otherwise is given all of it: the same number
# with either manager, so that a machine finds its state with whichever it boots.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
units=/run/systemd/system
bin=/run/current-system/sw/bin
state=/var/lib/private/kept
fail() {
    echo "$*"
    exit 1
}
trap 'systemctl stop kept.service kept@one.service kept@two.service || true
    rm -rf $units/kept.service $units/kept@.service /var/lib/kept "$state"
    systemctl daemon-reload' EXIT
mkdir -p $units
cat > $units/kept.service <<UNIT
[Service]
Type=oneshot
DynamicUser=yes
StateDirectory=kept
ExecStart=$bin/sh -c 'echo more >> /var/lib/kept/sub/file; $bin/id -u > /var/lib/kept/uid'
UNIT
systemctl daemon-reload

# State that the user $1 left behind.
leave() {
    rm -rf /var/lib/kept "$state"
    mkdir -p -m 700 /var/lib/private
    mkdir -p $state/sub
    echo kept > $state/sub/file
    chown -R "$1:$1" $state
}
# Who the service ran as, and who owns what it has.
found() {
    echo "$(cat $state/uid) $(stat -c %u:%g $state $state/sub $state/sub/file | tr '\n' ' ')$(tr '\n' ' ' < $state/sub/file)"
}

# A dynamic user's number that nobody has: it is this service's now.
leave 61200
systemctl start kept.service || fail "it did not start with the state of 61200"
said=$(found)
[ "$said" = "61200 61200:61200 61200:61200 61200:61200 kept more " ] || fail "of 61200: $said"

# A number that is none of a dynamic user's: the service has the one its name
# leads to, and all that is there becomes its own.
leave 1234
systemctl start kept.service || fail "it did not start with the state of 1234"
said=$(found)
[ "$said" = "62196 62196:62196 62196:62196 62196:62196 kept more " ] || fail "of 1234: $said"

# The instances of a template share one user while they run together.
rm -rf /var/lib/kept "$state"
cat > $units/kept@.service <<UNIT
[Service]
DynamicUser=yes
StateDirectory=kept/%i
ExecStart=$bin/sleep 600
UNIT
systemctl daemon-reload
systemctl start kept@one.service kept@two.service
for instance in one two; do
    tries=0
    until pid=$(systemctl show -P MainPID kept@$instance.service) &&
        [ "$(stat -c %u "/proc/$pid")" = 62196 ]; do
        tries=$((tries + 1))
        [ $tries -lt 100 ] || fail "$instance runs as $(stat -c %u "/proc/$pid")"
        sleep 0.1
    done
    [ "$(stat -c %u $state/$instance)" = 62196 ] ||
        fail "$instance has the state of $(stat -c %u $state/$instance)"
done
