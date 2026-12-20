# A device and all its names appear without a start job.
set -eu
PATH=$PATH:/run/current-system/sw/bin
state() {
    unit=$(systemd-escape --path --suffix=device "$1")
    for i in $(seq 1 250); do
        actual=$(systemctl show -P SubState "$unit" || true)
        [ "$actual" = "$2" ] && return 0
        sleep 0.02
    done
    echo "$unit is $actual, expected $2"
    return 1
}

udevadm settle
root=/dev/disk/by-label/epitaph-root
state "$root" plugged
state "$(readlink -f "$root")" plugged
state "/sys$(udevadm info --query=path --name="$root")" plugged
for link in /dev/disk/by-*/*; do
    [ "$link" -ef "$root" ] || continue
    state "$link" plugged
done
for card in /sys/class/net/*/device; do
    state "/sys/subsystem/net/devices/$(basename "$(dirname "$card")")" plugged
done

# Exercise the transition from SYSTEMD_READY=0 to 1 and then unplug.
rules=/run/udev/rules.d/99-device-test.rules
service=/run/systemd/system/plug@.service
cleanup() {
    ip link delete plug0 2>/dev/null || true
    rm -f "$rules" "$service" /run/plug-ready /run/plugged-*
    udevadm control --reload
    systemctl daemon-reload
}
trap cleanup EXIT
mkdir -p /run/udev/rules.d /run/systemd/system
cat > "$rules" <<'RULES'
SUBSYSTEM=="net", KERNEL=="plug0", TAG+="systemd", ENV{SYSTEMD_ALIAS}+="/dev/plugtest", ENV{SYSTEMD_WANTS}+="plug@.service"
SUBSYSTEM=="net", KERNEL=="plug0", TEST!="/run/plug-ready", ENV{SYSTEMD_READY}="0"
SUBSYSTEM=="net", KERNEL=="plug0", TEST=="/run/plug-ready", ENV{SYSTEMD_READY}="1"
RULES
cat > "$service" <<'UNIT'
[Unit]
BindsTo=%i.device
After=%i.device
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/run/current-system/sw/bin/touch /run/plugged-%i
UNIT
systemctl daemon-reload
udevadm control --reload
ip link add plug0 type veth peer name plug1
udevadm settle
path=$(readlink -f /sys/class/net/plug0)
instance=$(systemd-escape --path "$path")
seen=/run/plugged-$instance
state "$path" dead
test ! -e "$seen"
touch /run/plug-ready
udevadm trigger --settle --action=change "$path"
state /dev/plugtest plugged
state "$path" plugged
for i in $(seq 1 250); do
    [ ! -e "$seen" ] || break
    sleep 0.02
done
test -e "$seen"
systemctl daemon-reload
systemctl show -P Wants "$instance.device" | grep -F "plug@$instance.service"
systemctl is-active "plug@$instance.service"
rm "$seen"
udevadm trigger --settle --action=change "$path"
ip link delete plug0
udevadm settle
state /dev/plugtest dead
state "$path" dead
test ! -e "$seen"
test "$(systemctl show -P ActiveState "plug@$instance.service")" = inactive
