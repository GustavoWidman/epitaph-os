# The properties of what a unit has used, as `systemctl show` writes them, with
# either manager: the same names, each with a value written the same way. Where
# Epitaph counts nothing it says what systemd says without accounting.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
units=/run/systemd/system
bin=/run/current-system/sw/bin
fail() {
    echo "$*"
    exit 1
}
trap 'systemctl stop acct.service acct.socket acct.timer || true
    rm -f $units/acct.*
    systemctl daemon-reload' EXIT
mkdir -p $units
printf '[Service]\nExecStart=%s/sleep 600\nMemoryMax=64M\n' $bin > $units/acct.service
printf '[Socket]\nListenStream=/run/acct.sock\n' > $units/acct.socket
printf '[Timer]\nOnActiveSec=1h\nUnit=acct.service\n' > $units/acct.timer
systemctl daemon-reload
systemctl start acct.service acct.socket acct.timer

number='[0-9]+'
unset_='[0-9]+|\[not set\]'
counted='[0-9]+|\[no data\]'
flag='yes|no'
table="IOAccounting $flag
IOReadBytes $unset_
IOReadOperations $unset_
IOWriteBytes $unset_
IOWriteOperations $unset_
IPAccounting $flag
IPEgressBytes $counted
IPEgressPackets $counted
IPIngressBytes $counted
IPIngressPackets $counted
ManagedOOMKills $number
MemoryAvailable $unset_
MemorySwapCurrent $unset_
MemorySwapPeak $unset_
MemoryZSwapCurrent $unset_
OOMKills $number"
all=$(echo "$table" | cut -d' ' -f1 | tr '\n' ,)
for unit in acct.service acct.socket; do
    echo "$table" | while read -r name values; do
        line=$(systemctl show -p "$name" $unit)
        echo "$line" | grep -Eqx "$name=($values)" || fail "$unit: '$line' is not $name=($values)"
    done
done
said=$(systemctl show -p "$all" acct.timer)
[ -z "$said" ] || fail "a timer has: $said"

# What the running service may still take is below its limit.
left=$(systemctl show -P MemoryAvailable acct.service)
[ "$left" -le 67108864 ] && [ "$left" -gt 0 ] || fail "available: $left"
# The bus has numbers and flags of the same types.
path=/org/freedesktop/systemd1/unit/acct_2eservice
for property in IOReadBytes:t IPIngressBytes:t MemorySwapCurrent:t OOMKills:t IOAccounting:b; do
    said=$(busctl get-property org.freedesktop.systemd1 $path \
        org.freedesktop.systemd1.Service "${property%:*}")
    [ "${said%% *}" = "${property#*:}" ] || fail "$property: $said"
done
