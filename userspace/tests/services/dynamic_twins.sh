# Two services whose names lead to the same dynamic user do not share it.
. /usr/lib/epitaph/lib

for unit in twin61 twin88; do
    cat > /run/systemd/system/$unit.service <<UNIT
[Service]
DynamicUser=yes
ExecStart=/bin/sleep 1000
UNIT
done
systemctl start twin61.service twin88.service || fail "they did not start"
user() {
    stat -c %u "/proc/$(systemctl show -P MainPID "$1.service")"
}
is_dynamic() {
    [ "$(user "$1")" -ge 61184 ]
}
until_ is_dynamic twin61
until_ is_dynamic twin88
[ "$(user twin61)" != "$(user twin88)" ] || fail "both are $(user twin61)"
first=$(user twin61)
systemctl restart twin61.service
until_ is_dynamic twin61
same "its user after a restart" "$(user twin61)" "$first"
systemctl stop twin61.service twin88.service
