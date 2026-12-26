# Probe: what udev makes of each event of a mapped disk that becomes swap.
set -u
PATH=$PATH:/run/current-system/sw/bin
crypt=$(systemctl cat mkswap-dev-vda2.service | sed -n 's/^ExecStop=\([^ ]*\) .*/\1/p' | head -n 1)
[ -x "$crypt" ] || { echo "no cryptsetup: $crypt"; systemctl cat mkswap-dev-vda2.service; exit 1; }
systemctl stop 'dev-mapper-dev\x2dvda2.swap' mkswap-dev-vda2.service
udevadm settle
mkdir -p /run/udev/rules.d
echo 'SUBSYSTEM=="block", KERNEL=="dm-*", ENV{P_NAME}="$attr{dm/name}", ENV{P_SUSPENDED}="$attr{dm/suspended}"' > /run/udev/rules.d/09-probe.rules
udevadm control --reload
udevadm monitor --kernel --udev --property --subsystem-match=block > /tmp/monitor 2>&1 &
monitor=$!
sleep 1
link=/dev/mapper/probe
end=$((${EPOCHREALTIME%.*} + 24))
rounds=0
lost=0
while [ "${EPOCHREALTIME%.*}" -lt "$end" ]; do
    rounds=$((rounds + 1))
    echo "ROUND $rounds $EPOCHREALTIME" >> /tmp/monitor
    [ $((rounds % 2)) = 0 ] && udevadm trigger --type=all --action=add --subsystem-match=block &
    "$crypt" plainOpen -c aes-xts-plain64 -d /dev/urandom /dev/vda2 probe || exit 1
    [ -L $link ] || echo "round $rounds: no link after plainOpen"
    mkswap $link > /dev/null 2>&1
    udevadm trigger $link
    swapon $link || echo "round $rounds: no swapon"
    gone=
    stop=$((${EPOCHREALTIME/./} + 150000))
    while [ "${EPOCHREALTIME/./}" -lt "$stop" ]; do
        if [ -L $link ]; then
            [ -z "$gone" ] || { echo "round $rounds: link back $EPOCHREALTIME"; gone=; }
        elif [ -z "$gone" ]; then
            gone=1
            lost=$((lost + 1))
            echo "round $rounds: LINK GONE $EPOCHREALTIME"
            echo "GONE $rounds $EPOCHREALTIME" >> /tmp/monitor
        fi
    done
    swapoff /dev/dm-0
    udevadm settle
    "$crypt" close probe || "$crypt" close probe
    udevadm settle
    wait %2 2> /dev/null
done
kill $monitor
echo "$rounds rounds, link lost in $lost"
# One line for each event of the disk: the kernel's, and what came out of it.
awk '
function out() { if (dm) print line; line=""; dm=0 }
/^ROUND|^GONE/ { out(); print; next }
/^(KERNEL|UDEV) *\[/ { out(); line=$0; dm=($0 ~ /dm-/); next }
/^(SEQNUM|SYNTH_UUID|DISK_RO|DM_[A-Z_0-9]*|P_[A-Z]*|DEVLINKS|SYSTEMD_READY|ID_FS_USAGE|ID_FS_TYPE|TAGS|CURRENT_TAGS|UDEV_WORKER[A-Z_]*)=/ { line=line " " $0; next }
END { out() }' /tmp/monitor > /tmp/events
first=$(sed -n 's/^GONE \([0-9]*\) .*/\1/p' /tmp/events | head -n 1)
for n in 1 2 $first; do
    awk -v n="$n" '/^ROUND/ { on=($2 == n) } on' /tmp/events
done
echo "finished events of any round without a mapper link:"
grep '^UDEV' /tmp/events | grep -v 'DEVLINKS=[^=]*mapper/' | grep -v ' remove ' | cut -d' ' -f3- | sed 's/SEQNUM=[0-9]*//; s/DM_COOKIE=[0-9]*//; s/SYNTH_UUID=[^ ]*/SYNTH/; s/diskseq.[0-9]*//g; s/dm-uuid[^ ]*//g; s/by-uuid.[^ ]*//g' | sort | uniq -c | sort -rn | head -n 12
exit 1
