# timedated, hostnamed and localed ask the manager about units and have it
# enable them. The answers are those they give under systemd.
set -eu
export PATH=/run/current-system/sw/bin:$PATH LC_ALL=C
fail() {
    echo "$*"
    systemctl status --no-pager systemd-timedated.service || true
    exit 1
}
same() { [ "$2" = "$3" ] || fail "$1: '$2' is not '$3'"; }
says() { grep -Eq "$2" /tmp/said || { cat /tmp/said; fail "$1 does not say $2"; }; }

timedatectl status > /tmp/said
says "timedatectl status" '^ *NTP service: active$'
same "NTP is on" "$(timedatectl show -P NTP)" yes
# What a NixOS configuration enables is enabled already, and its directory
# of units cannot be written.
timedatectl set-ntp true
same "the client runs" "$(systemctl is-active systemd-timesyncd.service)" active
if timedatectl set-ntp false 2> /tmp/said; then fail "a read-only directory was changed"; fi
says "set-ntp false" 'File /etc/systemd/system/.*: Read-only file system$'
same "the client still runs" "$(systemctl is-active systemd-timesyncd.service)" active
same "still on" "$(timedatectl show -P NTP)" yes

hostnamectl > /tmp/said
says hostnamectl '^ *Static hostname: epitaph$'
# The manager and hostnamectl leave out what systemd-detect-virt calls "none".
machine=$(systemd-detect-virt || true)
[ "$machine" != none ] || machine=
same Virtualization "$(busctl get-property org.freedesktop.systemd1 /org/freedesktop/systemd1 \
    org.freedesktop.systemd1.Manager Virtualization)" "s \"$machine\""
if [ -n "$machine" ]; then
    says hostnamectl "^ *Virtualization: $machine\$"
elif grep -q Virtualization: /tmp/said; then
    fail "hostnamectl names a machine that nothing detects"
fi

localectl > /tmp/said
says localectl '^ *System Locale: LANG='
if localectl set-locale LANG=C.UTF-8 2> /tmp/said; then fail "a read-only file was changed"; fi
says "set-locale" 'Read-only file system$'

for name in timedated hostnamed localed; do
    same "$name" "$(systemctl show -P Result systemd-$name.service)" success
done
