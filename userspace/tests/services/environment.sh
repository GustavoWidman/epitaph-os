# A service has the variables of its environment files, and does not start
# without one that it needs.
. /usr/lib/epitaph/lib

mkdir -p /run/env/directory
printf 'ONE=first\nTWO=first\n' > /run/env/1.conf
printf '# a comment\nTWO="second file"\n' > /run/env/2.conf

files='EnvironmentFile=/run/env/*.conf
EnvironmentFile=-/run/env/absent
EnvironmentFile=-/run/env/directory'
same "what its files say" "$(as_service "$files" 'echo "$ONE, $TWO"')" "first, second file"

for type in simple oneshot forking; do
    cat > /run/systemd/system/without.service <<UNIT
[Service]
Type=$type
EnvironmentFile=/run/env/absent
ExecStart=/bin/touch /run/ran
UNIT
    systemctl daemon-reload
    systemctl start without.service 2> /dev/null && fail "a $type service started without its file"
    property without.service Result resources
    property without.service ActiveState failed
    [ ! -e /run/ran ] || fail "a $type service ran without its file"
done
