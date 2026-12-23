# What `systemctl show` says a unit's processes are given: their limits, their
# streams and records, and how often and when they are started again. The
# names and the form of each value are the same with either manager, and so is
# the value of everything the unit sets.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
units=/run/systemd/system
bin=/run/current-system/sw/bin
fail() {
    echo "$*"
    exit 1
}
trap 'systemctl stop given.service given.socket given.timer || true
    rm -f $units/given.*
    systemctl daemon-reload' EXIT
mkdir -p $units
exec_settings='LimitNOFILE=100:200
LimitCORE=infinity
Nice=5
SyslogIdentifier=given
SyslogFacility=local0
SyslogLevel=err
SyslogLevelPrefix=no'
printf '[Unit]\nStartLimitIntervalSec=30\nStartLimitBurst=3\nStartLimitAction=none\n[Service]\nExecStart=%s/sleep 600\n%s\nRestart=on-failure\nRestartSec=2\nRestartSteps=3\nRestartMaxDelaySec=20\nRestartPreventExitStatus=7 SIGHUP 1\nRestartForceExitStatus=9\nRestartKillSignal=SIGINT\nStandardInputText=hello\nStandardOutput=null\n' \
    $bin "$exec_settings" > $units/given.service
printf '[Socket]\nListenStream=/run/given.sock\n%s\n' "$exec_settings" > $units/given.socket
printf '[Timer]\nOnActiveSec=1h\nUnit=given.service\n' > $units/given.timer
systemctl daemon-reload
systemctl start given.service given.socket given.timer

limits=''
for limit in CPU FSIZE DATA STACK CORE RSS NPROC NOFILE MEMLOCK AS LOCKS SIGPENDING MSGQUEUE NICE RTPRIO RTTIME; do
    limits="$limits Limit$limit Limit${limit}Soft"
done
for unit in given.service given.socket; do
    for name in $limits; do
        line=$(systemctl show -p $name $unit)
        echo "$line" | grep -Eqx "$name=([0-9]+|infinity)" || fail "$unit: '$line'"
    done
done

same() {
    said=$(systemctl show -p "$2" "$1" | sort | tr '\n' ';')
    [ "$said" = "$3" ] || fail "$1: '$said' is not '$3'"
}
given=LimitNOFILE,LimitNOFILESoft,LimitCORE,LimitCORESoft,Nice,SyslogIdentifier,SyslogFacility,SyslogLevel,SyslogPriority,SyslogLevelPrefix
expected='LimitCORE=infinity;LimitCORESoft=infinity;LimitNOFILE=200;LimitNOFILESoft=100;Nice=5;SyslogFacility=16;SyslogIdentifier=given;SyslogLevel=3;SyslogLevelPrefix=no;SyslogPriority=131;'
same given.service $given "$expected"
same given.socket $given "$expected"
streams=StandardInput,StandardInputData,StandardOutput,StandardError,StandardInputFileDescriptorName,StandardOutputFileDescriptorName,StandardErrorFileDescriptorName
same given.service $streams 'StandardError=inherit;StandardErrorFileDescriptorName=;StandardInput=data;StandardInputData=aGVsbG8K;StandardInputFileDescriptorName=;StandardOutput=null;StandardOutputFileDescriptorName=;'
same given.socket StandardInput,StandardOutput,StandardError 'StandardError=inherit;StandardInput=null;StandardOutput=journal;'
starts=StartLimitIntervalUSec,StartLimitBurst,StartLimitAction
restarts=Restart,RestartMode,RestartUSec,RestartSteps,RestartMaxDelayUSec,RestartUSecNext,RestartKillSignal,RestartPreventExitStatus,RestartForceExitStatus
same given.service $starts 'StartLimitAction=none;StartLimitBurst=3;StartLimitIntervalUSec=30s;'
same given.service $restarts 'Restart=on-failure;RestartForceExitStatus=9;RestartKillSignal=2;RestartMaxDelayUSec=20s;RestartMode=normal;RestartPreventExitStatus=1 7 HUP;RestartSteps=3;RestartUSec=2s;RestartUSecNext=2s;'
for unit in given.socket given.timer; do
    for name in StartLimitIntervalUSec StartLimitBurst StartLimitAction; do
        line=$(systemctl show -p $name $unit)
        echo "$line" | grep -Eqx "$name=([0-9]+|[0-9a-z ]+|none)" || fail "$unit: '$line'"
    done
done
# A timer runs no process.
said=$(systemctl show -p LimitNOFILE,Nice,StandardOutput,SyslogFacility,Restart given.timer)
[ -z "$said" ] || fail "a timer has: $said"

path=/org/freedesktop/systemd1/unit/given_2eservice
for property in LimitNOFILE:t Nice:i SyslogPriority:i RestartPreventExitStatus:'(aiai)' StandardInputData:ay StartLimitBurst:u RestartUSecNext:t; do
    name=${property%:*}
    interface=org.freedesktop.systemd1.Service
    [ "$name" != StartLimitBurst ] || interface=org.freedesktop.systemd1.Unit
    said=$(busctl get-property org.freedesktop.systemd1 $path $interface "$name")
    [ "${said%% *}" = "${property#*:}" ] || fail "$name: $said"
done
