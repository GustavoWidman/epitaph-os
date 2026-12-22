# `boot.extraSystemdUnitPaths` names directories for unit files that the
# system's own do not have, and that need not be there at boot.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
fail() {
    echo "$*"
    exit 1
}
extra=/etc/systemd-extra/system
[ ! -e $extra ] || fail "$extra is there already"
trap 'systemctl stop paths-probe.service || true
    rm -rf /etc/systemd-extra /run/systemd/system/paths-probe.service
    systemctl daemon-reload' EXIT
unit() { printf '[Service]\nExecStart=/run/current-system/sw/bin/sleep %s\n' "$1"; }

mkdir -p $extra /run/systemd/system
unit 300 > $extra/paths-probe.service
systemctl start paths-probe.service || fail "a unit of an extra directory did not start"
path=$(systemctl show -P FragmentPath paths-probe.service)
[ "$path" = $extra/paths-probe.service ] || fail "the unit is that of $path"

# They come before the usual ones.
unit 400 > /run/systemd/system/paths-probe.service
systemctl daemon-reload
systemctl restart paths-probe.service
path=$(systemctl show -P FragmentPath paths-probe.service)
[ "$path" = $extra/paths-probe.service ] || fail "another file won: $path"
