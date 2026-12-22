# Each connection to a socket with Accept= gets a service of its own.
. /usr/lib/epitaph/lib

systemctl start echo.socket || fail "echo.socket did not start"
for text in one two three; do
    same "the echo" "$(/usr/lib/epitaph/peer ask 127.0.0.1:7002 "$text")" "$text"
done
property echo.socket NAccepted 3
same "what the last one was told" "$(cat /run/echo)" "before
127.0.0.1"
property echo.socket SubState listening
# Those that went well leave nothing.
are_gone() {
    [ -z "$(systemctl list-units --all --plain --no-legend 'echo@*')" ]
}
until_ are_gone
systemctl stop echo.socket

cat > /run/systemd/system/capped.socket <<'UNIT'
[Socket]
ListenStream=127.0.0.1:7010
ListenStream=/run/capped
Accept=yes
MaxConnectionsPerSource=1
UNIT
cat > /run/systemd/system/capped@.service <<'UNIT'
[Service]
StandardInput=socket
ExecStart=/bin/cat
UNIT
systemctl daemon-reload
systemctl start capped.socket || fail "capped.socket did not start"
# Reload changes the next start's addresses. Both open listeners still accept.
cat >> /run/systemd/system/capped.socket <<'UNIT'
ListenStream=
ListenStream=/run/capped
UNIT
systemctl daemon-reload
/usr/lib/epitaph/peer cap || fail "per-source connection limit"
property capped.socket NAccepted 2
systemctl stop capped.socket

cat > /run/systemd/system/tagged.socket <<'UNIT'
[Socket]
ListenStream=/run/tagged
XAttrEntryPoint=user.role=path
XAttrListen=user.role=listen
XAttrAccept=user.role=accepted
Accept=yes
UNIT
cat > /run/systemd/system/tagged@.service <<'UNIT'
[Service]
StandardInput=socket
ExecStart=/usr/lib/epitaph/peer tag
UNIT
systemctl daemon-reload
systemctl start tagged.socket || fail "tagged.socket did not start"
tag=$(/usr/lib/epitaph/peer ask /run/tagged)
same "the accepted socket's tag" "$tag" accepted
property tagged.socket SettingsNotApplied ""
systemctl stop tagged.socket

cat > /run/systemd/system/tagged-listen.socket <<'UNIT'
[Socket]
ListenStream=/run/tagged-listen
ListenNetlink=route 0
XAttrListen=user.role=listen
UNIT
cat > /run/systemd/system/tagged-listen.service <<'UNIT'
[Service]
ExecStart=/usr/lib/epitaph/peer listen-tag
UNIT
systemctl daemon-reload
systemctl start tagged-listen.socket || fail "tagged-listen.socket did not start"
same "the Unix and netlink listener tags" "$(/usr/lib/epitaph/peer ask /run/tagged-listen)" "listen listen"
property tagged-listen.socket SettingsNotApplied ""
systemctl stop tagged-listen.socket

# A connection beyond MaxConnections= is taken and closed at once.
cat > /run/systemd/system/brim.socket <<'UNIT'
[Socket]
ListenStream=/run/brim
Accept=yes
MaxConnections=1
UNIT
cat > /run/systemd/system/brim@.service <<'UNIT'
[Service]
StandardInput=socket
ExecStart=/bin/cat
UNIT
systemctl daemon-reload
systemctl start brim.socket || fail "brim.socket did not start"
mkfifo /run/brim.holder
/usr/lib/epitaph/peer hold /run/brim 1 < /run/brim.holder &
exec 3> /run/brim.holder
holds() {
    [ "$(systemctl show -P NConnections brim.socket)" = "$1" ]
}
until_ holds 1
same "what one too many hears" "$(/usr/lib/epitaph/peer ask /run/brim hello 2> /dev/null)" ""
property brim.socket SubState listening
property brim.socket NConnections 1
journalctl -u brim.socket | grep -qF "Too many incoming connections (1), dropping connection." ||
    fail "nothing says that a connection was dropped"
exec 3>&-
until_ holds 0
same "the echo once there is room" "$(/usr/lib/epitaph/peer ask /run/brim hello)" hello
systemctl stop brim.socket
