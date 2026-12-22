# Two services whose names lead to the same dynamic user do not share it.
. /usr/lib/epitaph/lib

for unit in twin188 twin232; do
    cat > /run/systemd/system/$unit.service <<UNIT
[Service]
DynamicUser=yes
ExecStart=/bin/sleep 1000
UNIT
done
systemctl start twin188.service twin232.service || fail "they did not start"
user() {
    stat -c %u "/proc/$(systemctl show -P MainPID "$1.service")"
}
is_dynamic() {
    [ "$(user "$1")" -ge 61184 ]
}
until_ is_dynamic twin188
until_ is_dynamic twin232
[ "$(user twin188)" != "$(user twin232)" ] || fail "both are $(user twin188)"
first=$(user twin188)
systemctl restart twin188.service
until_ is_dynamic twin188
same "its user after a restart" "$(user twin188)" "$first"
systemctl stop twin188.service twin232.service
