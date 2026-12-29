# A service has a /tmp of its own, which others join if they say so.
. /usr/lib/epitaph/lib

mkdir -p /var/tmp
echo outside > /tmp/outside
units=/run/systemd/system
for name in first second third; do
    printf '%s\n' '[Service]' 'Type=oneshot' 'RemainAfterExit=yes' 'PrivateTmp=yes' \
        "ExecStart=/bin/sh -c 'ls /tmp /var/tmp > /run/$name; touch /tmp/$name /var/tmp/$name; stat -c %%a /tmp >> /run/$name'" \
        > $units/$name.service
done
printf '%s\n' '[Unit]' 'JoinsNamespaceOf=first.service' 'After=first.service' \
    >> $units/second.service
systemctl daemon-reload
systemctl start first second third || fail "they did not start"
same "what the first saw" "$(echo $(cat /run/first))" "/tmp: /var/tmp: 1777"
same "what one that joins it saw" "$(echo $(cat /run/second))" "/tmp: first /var/tmp: first 1777"
same "what another saw" "$(echo $(cat /run/third))" "/tmp: /var/tmp: 1777"
[ ! -e /tmp/first ] || fail "the files of a private /tmp are in /tmp"
same "the directories behind them" "$(stat -c %a /tmp/systemd-private-*)" "700
700"

# The directory lives as long as a unit that uses it, through restarts.
systemctl restart first
same "what it saw again" "$(echo $(cat /run/first))" "/tmp: first second /var/tmp: first second 1777"
systemctl stop first third
private_of() {
    ls -d /tmp/systemd-private-*-"$1".service-* 2> /dev/null
}
third_is_gone() {
    [ -z "$(private_of third)" ]
}
until_ third_is_gone
[ -n "$(private_of first)" ] || fail "a directory went before its last unit"
systemctl stop second
are_gone() {
    [ -z "$(ls -d /tmp/systemd-private-* /var/tmp/systemd-private-* 2> /dev/null)" ]
}
until_ are_gone

same "a disconnected one" "$(as_service 'PrivateTmp=disconnected' \
    'ls -A /tmp /var/tmp; stat -c %a /tmp; writes /tmp /var/tmp; grep -c " /var/tmp " /proc/mounts')" \
    "/tmp: /var/tmp: 1777 /tmp /var/tmp 1"
are_gone || fail "a disconnected /tmp left a directory"
same "one without a mount for /var" "$(as_service 'PrivateTmp=disconnected
[Unit]
DefaultDependencies=no' 'grep -c " /tmp " /proc/mounts; grep -c " /var/tmp " /proc/mounts; echo $TMPDIR')" \
    "1 0 /tmp"
same "one with both" "$(as_service 'PrivateTmp=disconnected' 'echo "of its own: $TMPDIR"')" \
    "of its own:"
