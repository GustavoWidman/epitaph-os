# The user of a service with `DynamicUser=` has its name for every program, as
# long as the service runs.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
fail() {
    echo "$*"
    exit 1
}
same() { [ "$2" = "$3" ] || fail "$1: '$2' is not '$3'"; }
trap 'systemctl stop passing.service 2> /dev/null || true' EXIT

if getent passwd passing; then fail "there is such a user already"; fi
systemd-run --quiet --unit=passing -p Type=exec -p DynamicUser=yes sleep 300
uid=$(stat -c %u /proc/"$(systemctl show -P MainPID passing.service)")
[ "$uid" -ge 61184 ] && [ "$uid" -le 65519 ] || fail "$uid is no number of a dynamic user"
same "by name" "$(id -u passing) $(id -g passing) $(id -Gn passing)" "$uid $uid passing"
same "by number" "$(getent passwd "$uid" | cut -d: -f1,3-6)" "passing:$uid:$uid:Dynamic User:/"
same "the group" "$(getent group "$uid" | cut -d: -f1,3)" "passing:$uid"
same "for its manager" "$(systemctl show -P User -P Group passing.service | xargs)" "passing passing"
same "to itself" "$(systemd-run --quiet --wait --pipe -p DynamicUser=yes -p User=passing id -un)" passing

systemctl stop passing.service
if getent passwd passing; then fail "the user is there without its service"; fi
if getent group "$uid"; then fail "the group is there without its service"; fi
