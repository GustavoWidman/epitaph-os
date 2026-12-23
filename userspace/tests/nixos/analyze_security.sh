# systemd-analyze judges every service, those with `DynamicUser=` among them. It
# needs the name of their user, which they have whether or not they run.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
units=/run/systemd/system
bin=/run/current-system/sw/bin
fail() {
    echo "$*"
    exit 1
}
trap 'systemctl stop keeper.service ran.service || true
    rm -f $units/never.service $units/9never@.service $units/ran.service $units/keeper.service
    systemctl daemon-reload' EXIT
mkdir -p $units
for unit in never.service 9never@.service ran.service; do
    printf '[Service]\nDynamicUser=yes\nExecStart=%s/sleep 600\n' $bin > $units/$unit
done
# What it comes after stays loaded without ever running.
printf '[Unit]\nAfter=never.service 9never@one.service ran.service\n[Service]\nExecStart=%s/sleep 600\n' \
    $bin > $units/keeper.service
systemctl daemon-reload
systemctl start keeper.service ran.service
systemctl stop ran.service

judged() {
    [ "$(systemctl show -P ActiveState "$1")" = inactive ] || fail "$1 is not at rest"
    said=$(systemctl show -p User -p Group "$1" | sort | tr '\n' ' ')
    [ "$said" = "Group=$2 User=$2 " ] || fail "$1: $said"
    systemd-analyze security "$1" > /tmp/security || fail "$1 is not judged"
    grep -q 'Overall exposure level' /tmp/security || fail "$1 has no verdict"
}
judged never.service never
judged 9never@one.service _du704a228664e411fc
judged ran.service ran

systemd-analyze security > /tmp/security || fail "the services are not all judged"
for unit in never.service 9never@one.service ran.service keeper.service; do
    grep -q "^$unit " /tmp/security || fail "the list leaves $unit out"
done
