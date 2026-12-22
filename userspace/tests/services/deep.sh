# What a service nested in its own directories goes with it, however deep that
# is, and the manager goes on.
. /usr/lib/epitaph/lib

cat > /run/nest << 'END'
# 500 directories at a time, as a path cannot name them all.
some=$(seq -s / 500)
nest() {
    cd "$1" || exit 1
    for i in $(seq "$2"); do
        mkdir -p "$some" && cd -P "$some" 2> /dev/null || exit 1
    done
    : > last || exit 1
}
nest /run/nested 22
nest /tmp 3
nest /var/tmp 3
END
cat > /run/systemd/system/nested-deep.service << 'UNIT'
[Service]
Type=oneshot
RemainAfterExit=yes
User=user
RuntimeDirectory=nested
PrivateTmp=yes
ExecStart=/bin/sh /run/nest
UNIT
private() { ls -d /tmp/*nested-deep* /var/tmp/*nested-deep* 2> /dev/null; }
systemctl daemon-reload
systemctl start nested-deep.service || fail "it nested no directories"
[ -d /run/nested/1/2/3 ] || fail "nothing is in the directory"
[ "$(private | wc -l)" = 2 ] || fail "it has no directories in /tmp and /var/tmp"
# Half of what a removal takes that calls itself for each of the directories.
/usr/lib/epitaph/peer stack 1 $((1 << 20))
trap '/usr/lib/epitaph/peer stack 1 $((8 << 20))' EXIT
systemctl stop nested-deep.service
[ ! -e /run/nested ] || fail "the directory is still there"
none() { [ -z "$(private)" ]; }
until_ none
rm /run/nest /run/systemd/system/nested-deep.service
systemctl daemon-reload
