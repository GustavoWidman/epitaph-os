# A `ConfigurationDirectory=` that is not there is made for the service's user,
# and one that is there stays as it is, with either manager.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
fail() {
    echo "$*"
    exit 1
}
unit=/run/systemd/system/configured.service
trap 'rm -rf $unit /etc/configured; systemctl daemon-reload' EXIT
[ ! -e /etc/configured ] || fail "/etc/configured is there already"
mkdir -p /run/systemd/system
cat > $unit <<'UNIT'
[Service]
Type=oneshot
User=nobody
ConfigurationDirectory=configured
ConfigurationDirectoryMode=0750
ExecStart=/run/current-system/sw/bin/touch /etc/configured/key
UNIT
systemctl daemon-reload

is() {
    said=$(stat -c '%a %U' "$2")
    [ "$said" = "$3" ] || fail "$1: '$said' is not '$3'"
}
systemctl start configured.service || fail "the service cannot write its new directory"
is "a new directory" /etc/configured "750 nobody"
is "what the service wrote" /etc/configured/key "644 nobody"

rm -r /etc/configured
mkdir -m 711 /etc/configured
echo kept > /etc/configured/file
! systemctl start configured.service 2> /dev/null || fail "the service wrote a directory of root's"
is "a directory that was there" /etc/configured "711 root"
is "a file that was there" /etc/configured/file "644 root"
systemctl reset-failed configured.service
