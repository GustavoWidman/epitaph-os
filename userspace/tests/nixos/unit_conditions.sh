# What `systemctl show` and the bus say of the last check of a unit's
# conditions, with either manager.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
units=/run/systemd/system
bin=/run/current-system/sw/bin
fail() {
    echo "$*"
    exit 1
}
trap 'systemctl stop cond.service cond.socket cond.timer cond-keeper.service || true
    rm -f $units/cond.* $units/cond-*
    systemctl daemon-reload' EXIT
mkdir -p $units
conditions='[Unit]
ConditionPathExists=/dev/null
ConditionPathExists=|/nowhere
ConditionPathExists=|!/nowhere-else
ConditionKernelVersion=>=1
AssertPathIsDirectory=/tmp'
printf '%s\n[Service]\nExecStart=%s/sleep 600\n' "$conditions" $bin > $units/cond.service
printf '%s\n[Socket]\nListenStream=/run/cond.sock\n' "$conditions" > $units/cond.socket
printf '%s\n[Timer]\nOnActiveSec=1h\nUnit=cond.service\n' "$conditions" > $units/cond.timer
printf '[Unit]\nConditionPathExists=/dev/null\nConditionPathExists=/nowhere\nConditionPathExists=/proc\nAssertPathExists=/nowhere\n[Service]\nExecStart=%s/sleep 600\n' \
    $bin > $units/cond-unmet.service
printf '[Unit]\nAssertPathExists=/nowhere\n[Service]\nExecStart=%s/sleep 600\n' $bin > $units/cond-assert.service
# What comes after the two that do not start keeps them loaded.
printf '[Unit]\nAfter=cond-unmet.service cond-assert.service\n[Service]\nExecStart=%s/sleep 600\n' \
    $bin > $units/cond-keeper.service
systemctl daemon-reload
systemctl start cond-keeper.service

names=ConditionResult,AssertResult,Conditions,Asserts,ConditionTimestamp,AssertTimestamp,StateChangeTimestamp,ConditionTimestampMonotonic,AssertTimestampMonotonic,StateChangeTimestampMonotonic
# The values without the moments, which differ from run to run.
shape() {
    systemctl show -p $names "$1" |
        sed -E 's/^(.*Monotonic)=[1-9][0-9]*$/\1=some/
            s/^(.*Timestamp)=[A-Z][a-z]{2} [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9:]{8} [^ ]+$/\1=some/' |
        sort | tr '\n' ' '
}
conditions_of() {
    name=$(echo "${1%.*}" | sed 's/-/_2d/g')_2e${1##*.}
    busctl get-property org.freedesktop.systemd1 /org/freedesktop/systemd1/unit/"$name" \
        org.freedesktop.systemd1.Unit "$2"
}
same() {
    [ "$2" = "$3" ] || fail "$1: '$2' is not '$3'"
}

checked='AssertResult=yes AssertTimestamp=some AssertTimestampMonotonic=some Asserts=[unprintable] ConditionResult=yes ConditionTimestamp=some ConditionTimestampMonotonic=some Conditions=[unprintable] StateChangeTimestamp=some StateChangeTimestampMonotonic=some '
for unit in cond.service cond.socket cond.timer; do
    systemctl start $unit
    same $unit "$(shape $unit)" "$checked"
    same "$unit conditions" "$(conditions_of $unit Conditions)" \
        'a(sbbsi) 4 "ConditionVersion" false false ">=1" 1 "ConditionPathExists" true true "/nowhere-else" 1 "ConditionPathExists" true false "/nowhere" -1 "ConditionPathExists" false false "/dev/null" 1'
    same "$unit asserts" "$(conditions_of $unit Asserts)" \
        'a(sbbsi) 1 "AssertPathIsDirectory" false false "/tmp" 1'
    # A socket does not start while its service runs.
    systemctl stop $unit
done

systemctl start cond-unmet.service
same unmet "$(shape cond-unmet.service)" \
    'AssertResult=no AssertTimestamp= AssertTimestampMonotonic=0 Asserts=[unprintable] ConditionResult=no ConditionTimestamp=some ConditionTimestampMonotonic=some Conditions=[unprintable] StateChangeTimestamp= StateChangeTimestampMonotonic=0 '
same "unmet conditions" "$(conditions_of cond-unmet.service Conditions)" \
    'a(sbbsi) 3 "ConditionPathExists" false false "/proc" 1 "ConditionPathExists" false false "/nowhere" -1 "ConditionPathExists" false false "/dev/null" 0'
same "asserts not looked at" "$(conditions_of cond-unmet.service Asserts)" \
    'a(sbbsi) 1 "AssertPathExists" false false "/nowhere" 0'

systemctl start cond-assert.service && fail "a failed assert let the unit start"
same assert "$(systemctl show -P AssertResult cond-assert.service)" no
same "failed assert" "$(conditions_of cond-assert.service Asserts)" \
    'a(sbbsi) 1 "AssertPathExists" false false "/nowhere" -1'
