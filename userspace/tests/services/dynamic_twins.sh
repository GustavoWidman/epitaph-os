# Two services whose names lead to the same dynamic user do not share it.
. /usr/lib/epitaph/lib

for unit in twin38 twin74; do
    cat > /run/systemd/system/$unit.service <<UNIT
[Service]
DynamicUser=yes
ExecStart=/bin/sleep 1000
UNIT
done
systemctl start twin38.service twin74.service || fail "they did not start"
user() {
    stat -c %u "/proc/$(systemctl show -P MainPID "$1.service")"
}
is_dynamic() {
    [ "$(user "$1")" -ge 61184 ]
}
until_ is_dynamic twin38
until_ is_dynamic twin74
[ "$(user twin38)" != "$(user twin74)" ] || fail "both are $(user twin38)"
first=$(user twin38)
systemctl restart twin38.service
until_ is_dynamic twin38
same "its user after a restart" "$(user twin38)" "$first"
systemctl stop twin38.service twin74.service
