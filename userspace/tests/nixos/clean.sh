# `systemctl clean` removes what a service that is down left behind, with
# either manager.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
units=/run/systemd/system
fail() {
    echo "$*"
    exit 1
}
same() { [ "$2" = "$3" ] || fail "$1: '$2' is not '$3'"; }
show() { systemctl show -P "$1" "$2"; }
gone() {
    for path; do
        [ ! -e "$path" ] && [ ! -L "$path" ] || fail "$path is still there"
    done
}
refused() {
    text=$1
    shift
    systemctl clean "$@" > /tmp/clean-said 2>&1 && fail "clean $* went well"
    grep -Fq "$text" /tmp/clean-said || fail "clean $*: $(cat /tmp/clean-said)"
}
trap 'systemctl stop cleaned.service cleaned-after.target || true
    rm -rf /run/cleaned-kept
    rm -rf $units/cleaned* /etc/cleaned /var/lib/cleaned* /var/lib/private/cleaned \
        /var/cache/cleaned* /var/cache/private/cleaned /var/log/cleaned /var/log/private/cleaned
    systemctl daemon-reload' EXIT
mkdir -p $units
cat > $units/cleaned.sh <<'SCRIPT'
PATH=/run/current-system/sw/bin
for directory in $RUNTIME_DIRECTORY ${STATE_DIRECTORY//:/ } $CACHE_DIRECTORY $LOGS_DIRECTORY; do
    mkdir -p $directory/deep/er
    echo it > $directory/deep/er/file
done
ln -s /etc/passwd $CACHE_DIRECTORY/passwd
exec sleep 600
SCRIPT
cat > $units/cleaned.service <<UNIT
[Service]
DynamicUser=yes
RuntimeDirectory=cleaned
RuntimeDirectoryPreserve=yes
StateDirectory=cleaned:cleaned-link cleaned/below
CacheDirectory=cleaned
LogsDirectory=cleaned
ConfigurationDirectory=cleaned
FileDescriptorStoreMax=1
ExecStart=/run/current-system/sw/bin/bash $units/cleaned.sh
Type=exec
Restart=always
UNIT
printf '[Service]\nExecStart=/run/current-system/sw/bin/true\n' > $units/cleaned-plain.service
# A manager forgets how a unit ended that no other refers to.
printf '[Unit]\nAfter=cleaned.service\n' > $units/cleaned-after.target
systemctl daemon-reload
systemctl start cleaned-after.target
start() {
    systemctl start cleaned.service
    for _ in $(seq 100); do
        [ ! -L /var/cache/cleaned/passwd ] || return 0
        sleep 0.1
    done
    fail "no files: $(systemctl status cleaned.service)"
}

start
same "what there is to clean" "$(show CanClean cleaned.service)" \
    "runtime state cache logs configuration fdstore"
same "without a limit" "$(show TimeoutCleanUSec cleaned.service)" infinity
refused "Unit is not inactive or has pending job." cleaned.service
systemctl stop cleaned.service
[ -e /run/cleaned/deep/er/file ] || fail "nothing is left to clean"

# What nobody asked for stays.
systemctl clean cleaned.service
gone /run/cleaned /run/private/cleaned /var/cache/cleaned /var/cache/private/cleaned
grep -q '^root:' /etc/passwd
[ -e /var/lib/cleaned/deep/er/file ] || fail "the state is gone too"
[ -e /var/log/cleaned/deep/er/file ] || fail "the logs are gone too"
same "how it went" "$(show CleanResult cleaned.service)" success
same "the state after it" "$(show ActiveState cleaned.service)" inactive

systemctl clean --what=state cleaned.service
gone /var/lib/cleaned /var/lib/cleaned-link /var/lib/private/cleaned
[ -d /etc/cleaned ] || fail "the configuration is gone too"
systemctl clean --what=all cleaned.service
gone /var/log/cleaned /var/log/private/cleaned /etc/cleaned

refused "Invalid resource type: homes" --what=homes cleaned.service
refused "No matching resources found." cleaned-plain.service
refused "does not support cleaning" basic.target
refused "not found" cleaned-missing.service

# It starts from nothing afterwards, and ends in time.
start
systemctl stop cleaned.service
mkdir /var/lib/cleaned/many
(cd /var/lib/cleaned/many && seq 5000 | xargs touch)
mkdir -p $units/cleaned.service.d
# systemd would start one with Restart=always after this.
printf '[Service]\nTimeoutCleanSec=1us\nRestart=no\n' > $units/cleaned.service.d/time.conf
systemctl daemon-reload
systemctl clean --what=state cleaned.service || true
# It waits for the end of the removal, not for that of the process that was
# removing and is killed for taking too long. The unit is down after that.
for _ in $(seq 100); do
    [ "$(show ActiveState cleaned.service)" = deactivating ] || break
    sleep 0.1
done
same "one that takes too long" "$(show CleanResult cleaned.service)" timeout
same "the state after that" "$(show ActiveState cleaned.service)" failed
same "the result after that" "$(show Result cleaned.service)" signal
[ -e /var/lib/private/cleaned/many ] || fail "it did not take too long"
rm $units/cleaned.service.d/time.conf
systemctl daemon-reload
refused "Unit is not inactive or has pending job." cleaned.service
systemctl reset-failed cleaned.service
systemctl clean --what=all cleaned.service
gone /var/lib/cleaned /var/lib/private/cleaned

# Epitaph follows no link that a user put on the way. systemd does.
[ "$(cat /etc/test-suite)" = nixos ] || exit 0
rm -rf $units/cleaned.service.d
printf '[Service]\nType=oneshot\nStateDirectory=cleaned/way/last\nExecStart=/run/current-system/sw/bin/true\n' \
    > $units/cleaned.service
systemctl daemon-reload
systemctl start cleaned.service
mv /var/lib/cleaned/way /var/lib/cleaned/aside
mkdir -p /run/cleaned-kept/last
ln -s /run/cleaned-kept /var/lib/cleaned/way
chown -hR nobody /var/lib/cleaned
systemctl clean --what=state cleaned.service || true
same "one by way of a link" "$(show CleanResult cleaned.service)" exit-code
[ -d /run/cleaned-kept/last ] || fail "what the link leads to is gone"
rm /var/lib/cleaned/way
mv /var/lib/cleaned/aside /var/lib/cleaned/way
systemctl reset-failed cleaned.service
systemctl clean --what=state cleaned.service
gone /var/lib/cleaned/way/last
