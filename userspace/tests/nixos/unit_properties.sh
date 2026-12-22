# What the bus and `systemctl show` say of a unit, with either manager. The
# expected words are those that systemd prints for the same units.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
sleep=/run/current-system/sw/bin/sleep
units=/run/systemd/system
fail() {
    echo "$*"
    exit 1
}
same() { [ "$2" = "$3" ] || fail "$1: '$2' is not '$3'"; }
show() { systemctl show -P "$1" "$2"; }
trap 'systemctl stop props.timer props-late.timer props.socket props.service props-user.service props-exec.service || true
    rm -rf $units/props* /run/systemd/system-preset/00-a-props.preset
    systemctl daemon-reload' EXIT

mkdir -p $units /run/systemd/system-preset
printf '[Service]\nExecStart=%s 600\n[Install]\nWantedBy=multi-user.target\n' $sleep > $units/props.service
printf '[Service]\nExecStart=%s 600\nUser=nobody\n' $sleep > $units/props-user.service
printf '[Socket]\nListenStream=/run/props.sock\nListenDatagram=127.0.0.1:4711\n' > $units/props.socket
printf '[Service]\nExecStart=%s 600\n' $sleep > $units/props-idle.service
cat > $units/props.timer <<'UNIT'
[Timer]
Unit=props-idle.service
OnBootSec=1h
OnUnitActiveSec=2h
OnCalendar=Sat,Sun,Mon 2099-1/3-3..7 5:*
OnCalendar=2099-01-02 03:04:05 UTC
RandomizedDelaySec=90s
FixedRandomDelay=yes
AccuracySec=1s
UNIT
echo 'disable props.service' > /run/systemd/system-preset/00-a-props.preset
systemctl daemon-reload
systemctl start props.service props-user.service

# Whether a unit file is enabled is what `is-enabled` finds on the disk.
systemctl list-units --all --plain --no-legend | cut -d' ' -f1 > /tmp/props-units
xargs systemctl show -p Id,UnitFileState,FragmentPath -- < /tmp/props-units |
    awk -F= '
        { value[$1] = $2 }
        /^$/ { row() }
        END { row() }
        function row() {
            if (value["FragmentPath"]) print value["Id"], value["UnitFileState"]
            delete value
        }' | sort -u > /tmp/props-states
[ "$(wc -l < /tmp/props-states)" -gt 50 ] || fail "few unit files: $(cat /tmp/props-states)"
cut -d' ' -f1 /tmp/props-states > /tmp/props-ids
xargs systemctl is-enabled -- < /tmp/props-ids > /tmp/props-enabled || true
paste -d' ' /tmp/props-ids /tmp/props-enabled > /tmp/props-expected
cmp /tmp/props-states /tmp/props-expected || {
    diff /tmp/props-states /tmp/props-expected
    fail "UnitFileState is not what is-enabled says"
}
same "not enabled" "$(show UnitFileState props.service)" disabled
same "a slice without a file" "$(show UnitFileState props-none.slice)" ""
printf '[Service]\nExecStart=%s 600\n' $sleep > $units/props-gone.service
systemctl daemon-reload
systemctl start props-gone.service
rm $units/props-gone.service
same "a file that is gone" "$(show UnitFileState props-gone.service)" bad
systemctl stop props-gone.service
systemctl enable --runtime props.service
same enabled "$(show UnitFileState props.service)" enabled-runtime
systemctl disable --runtime props.service

same "the preset" "$(show UnitFilePreset props.service)" disabled
same "the preset of NixOS" "$(show UnitFilePreset props-user.service)" ignored

same "the user" "$(show UID props-user.service) $(show GID props-user.service)" \
    "$(id -u nobody) $(id -g nobody)"
same "no user" "$(show UID props.service) $(show GID props.service)" "[not set] [not set]"
same "a user on the bus" "$(busctl get-property org.freedesktop.systemd1 \
    /org/freedesktop/systemd1/unit/props_2duser_2eservice \
    org.freedesktop.systemd1.Service UID)" "u $(id -u nobody)"

same "as read" "$(show NeedDaemonReload props.service)" no
echo '# more' >> $units/props.service
same "a file written" "$(show NeedDaemonReload props.service)" yes
systemctl daemon-reload
same "read again" "$(show NeedDaemonReload props.service)" no
mkdir $units/props.service.d
printf '[Service]\nRestartSec=5\n' > $units/props.service.d/more.conf
same "a new drop-in" "$(show NeedDaemonReload props.service)" yes
systemctl daemon-reload
same "the drop-in read" "$(show NeedDaemonReload props.service)" no

systemctl stop props.service
systemctl start props.socket
same "the addresses" "$(show Listen props.socket)" "/run/props.sock (Stream)
127.0.0.1:4711 (Datagram)"

# Each command says how its last run went.
cat > $units/props-exec.service <<UNIT
[Service]
Type=oneshot
RemainAfterExit=yes
ExecCondition=/run/current-system/sw/bin/true
ExecStartPre=-/run/current-system/sw/bin/bash -c 'exit 3'
ExecStart=/run/current-system/sw/bin/true one two
ExecStart=:/run/current-system/sw/bin/bash -c 'kill -TERM \$\$' \$HOME
SuccessExitStatus=SIGTERM
ExecStop=/run/current-system/sw/bin/true
UNIT
systemctl daemon-reload
systemctl start props-exec.service
show ExecStart props-exec.service > /tmp/props-exec
cat /tmp/props-exec
# Without the times and the PIDs, which are checked against the bus below.
plain() { sed -E 's/_time=\[[^]/]+\]/_time=[at]/g; s/pid=[1-9][0-9]*/pid=N/' /tmp/props-exec; }
bin=/run/current-system/sw/bin
same "the commands" "$(plain)" \
    "{ path=$bin/true ; argv[]=$bin/true one two ; ignore_errors=no ; start_time=[at] ; stop_time=[at] ; pid=N ; code=exited ; status=0 }
{ path=$bin/bash ; argv[]=$bin/bash -c kill -TERM \$\$ \$HOME ; ignore_errors=no ; start_time=[at] ; stop_time=[at] ; pid=N ; code=killed ; status=15/TERM }"
show ExecStartPreEx props-exec.service > /tmp/props-exec
same "a command that may fail" "$(plain)" \
    "{ path=$bin/bash ; argv[]=$bin/bash -c exit 3 ; flags=ignore-failure ; start_time=[at] ; stop_time=[at] ; pid=N ; code=exited ; status=3 }"
show ExecStop props-exec.service > /tmp/props-exec
same "a command that did not run" "$(plain)" \
    "{ path=$bin/true ; argv[]=$bin/true ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
# The last seven fields are those of the last command: when it began and
# ended on both clocks, its PID and its end.
busctl get-property org.freedesktop.systemd1 \
    /org/freedesktop/systemd1/unit/props_2dexec_2eservice \
    org.freedesktop.systemd1.Service ExecStart > /tmp/props-exec
awk -v now="$(cut -d' ' -f1 /proc/uptime)" -v date="$(date +%s)" '{
    began = $(NF - 5) / 1e6; ended = $(NF - 3) / 1e6
    exit !(began <= ended && ended <= now + 0.1 && now - began < 60 &&
        date - $(NF - 6) / 1e6 < 60 && $(NF - 4) >= $(NF - 6) &&
        $(NF - 1) == 2 && $NF == 15)
}' /tmp/props-exec || fail "the last run: $(cat /tmp/props-exec)"
systemctl stop props-exec.service

systemctl start props.timer
timer() {
    busctl get-property org.freedesktop.systemd1 "/org/freedesktop/systemd1/unit/${2:-props}_2etimer" \
        org.freedesktop.systemd1.Timer "$1"
}
same "the monotonic timers" "$(timer TimersMonotonic)" \
    'a(stt) 2 "OnUnitActiveUSec" 7200000000 0 "OnBootUSec" 3600000000 3600000000'
same "the monotonic timers in words" "$(show TimersMonotonic props.timer)" \
    "{ OnUnitActiveUSec=2h ; next_elapse=0 }
{ OnBootUSec=1h ; next_elapse=1h }"
case $(timer TimersCalendar) in
'a(sst) 2 "OnCalendar" "2099-01-02 03:04:05 UTC" 4071006245000000 "OnCalendar" "Mon,Sat,Sun 2099-01/3-03..07 05:*:00" 4071099600000000') ;;
*) fail "the calendars: $(timer TimersCalendar)" ;;
esac
same "what it starts" "$(show Unit props.timer)" props-idle.service
same "its result" "$(show Result props.timer)" success
for setting in OnClockChange=no OnTimezoneChange=no AccuracyUSec=1s RandomizedDelayUSec="1min 30s" \
    RandomizedOffsetUSec=0 FixedRandomDelay=yes Persistent=no WakeSystem=no RemainAfterElapse=yes \
    DeferReactivation=no; do
    same "${setting%%=*}" "$(show "${setting%%=*}" props.timer)" "${setting#*=}"
done

# A time since the epoch is a date, one that is not set is empty, and other
# times are spans.
date_is() {
    said=$(show "$1" "$2")
    case $said in
    [MTWFS][a-z][a-z]\ 20[0-9][0-9]-[0-9][0-9]-[0-9][0-9]\ [0-9][0-9]:[0-9][0-9]:[0-9][0-9]\ *) ;;
    *) fail "$1 of $2 is no date: '$said'" ;;
    esac
    same "$1 of $2" "$(date -d "$said" +%s)" "$3"
    same "the weekday of $1 of $2" "${said%% *}" "$(LC_ALL=C date -d "@$3" +%a)"
}
seconds() { echo $(($(timer "$1" "${2:-props}" | cut -d' ' -f2) / 1000000)); }
date_is NextElapseUSecRealtime props.timer "$(seconds NextElapseUSecRealtime)"
same "a timer that never elapsed" "$(show LastTriggerUSec props.timer)" ""
printf '[Service]\nExecStart=/run/current-system/sw/bin/true\nRestartSec=1500ms\nTimeoutStopSec=61s 500us\n' > $units/props-late.service
printf '[Timer]\nOnActiveSec=1us\nOnBootSec=2h\nAccuracySec=1ms\n' > $units/props-late.timer
systemctl daemon-reload
systemctl start props-late.timer
for _ in $(seq 100); do
    [ "$(show NextElapseUSecMonotonic props-late.timer)" != 2h ] || break
    sleep 0.1
done
same "the next time on the other clock" "$(show NextElapseUSecMonotonic props-late.timer)" 2h
same "a timer without a calendar" "$(show NextElapseUSecRealtime props-late.timer)" ""
date_is LastTriggerUSec props-late.timer "$(seconds LastTriggerUSec props_2dlate)"
same "a span with a fraction" "$(show TimeoutStopUSec props-late.service)" "1min 1.000500s"
same "a span of seconds" "$(show RestartUSec props-late.service)" 1.500000s

# What a unit asks for its processes, with what one setting brings with it
# for another. It says so without having run.
cat > $units/props-box.service <<UNIT
[Service]
ExecStart=$sleep 600
Environment=ONE=1 "TWO=2 two" ONE=3
EnvironmentFile=-/run/props.env
PassEnvironment=PASSED
UnsetEnvironment=UNSET
User=nobody
SupplementaryGroups=users
WorkingDirectory=-/tmp
UMask=0027
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_SYSLOG
AmbientCapabilities=CAP_NET_BIND_SERVICE
CoredumpFilter=default shared-file-backed
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateUsers=identity
ProtectSystem=strict
ProtectHome=read-only
ProtectClock=yes
ProtectControlGroups=private
ProtectHostname=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectProc=invisible
ProcSubset=pid
ReadWritePaths=-/var/tmp -+/srv
InaccessiblePaths=/root
BindPaths=/var:/mnt
BindReadOnlyPaths=-/etc:/opt:norbind
TemporaryFileSystem=/home:ro
MountFlags=slave
StateDirectory=props:props-link
RuntimeDirectory=props
RuntimeDirectoryMode=0700
RestrictNamespaces=~user net
RestrictAddressFamilies=AF_UNIX AF_NETLINK
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
SystemCallArchitectures=native
SystemCallFilter=~@raw-io reboot:1
SystemCallErrorNumber=EPERM
IPAddressDeny=any
IPAddressAllow=10.1.2.3/8
DeviceAllow=/dev/null rw
UNIT
while IFS= read -r line; do
    same "${line%%=*}" "$(show "${line%%=*}" props-box.service)" "${line#*=}"
done <<'LINES'
Environment=ONE=3 "TWO=2 two"
EnvironmentFiles=/run/props.env (ignore_errors=yes)
PassEnvironment=PASSED
UnsetEnvironment=UNSET
User=nobody
Group=
SupplementaryGroups=users
DynamicUser=no
WorkingDirectory=!/tmp
UMask=0027
CapabilityBoundingSet=cap_net_bind_service
AmbientCapabilities=cap_net_bind_service
CoredumpFilter=0x3b
SecureBits=0
NoNewPrivileges=yes
KeyringMode=private
NotifyAccess=none
PrivateTmp=yes
PrivateTmpEx=connected
PrivateDevices=yes
PrivateUsers=yes
PrivateUsersEx=identity
PrivateMounts=no
PrivateNetwork=no
PrivateIPC=no
PrivatePIDs=no
ProtectSystem=strict
ProtectHome=read-only
ProtectClock=yes
ProtectControlGroups=yes
ProtectControlGroupsEx=private
ProtectHostname=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectProc=invisible
ProcSubset=pid
RootDirectory=
MountAPIVFS=no
BindLogSockets=no
ReadWritePaths=-/var/tmp -+/srv
ReadOnlyPaths=
InaccessiblePaths=/root
BindPaths=/var:/mnt:rbind
BindReadOnlyPaths=-/etc:/opt
TemporaryFileSystem=/home:ro
MountFlags=slave
StateDirectory=props
StateDirectoryMode=0755
StateDirectorySymlink=props:props-link
RuntimeDirectory=props
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=no
RestrictNamespaces=cgroup ipc mnt pid uts time
RestrictAddressFamilies=AF_NETLINK AF_UNIX
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
SystemCallArchitectures=native
SystemCallFilter=~ioperm iopl pciconfig_iobase pciconfig_read pciconfig_write reboot:EPERM s390_pci_mmio_read s390_pci_mmio_write
SystemCallErrorNumber=1
IPAddressAllow=10.0.0.0/8
DevicePolicy=closed
LINES
same "the devices" "$(show DeviceAllow props-box.service | sort)" "/dev/null rw
char-rtc r"
# systemd's own judge of a sandbox finds in it what it finds with systemd.
# The filter leaves `modify_ldt` in reach, which only x86_64 has.
case $(uname -m) in
    x86_64) exposed=3.1 ;;
    *) exposed=3.0 ;;
esac
exposure() {
    systemd-analyze security --no-pager "$1" > /tmp/props-security
    sed -n 's/.*Overall exposure level.*: \([0-9.]*\) .*/\1/p' /tmp/props-security
}
same "the exposure of a sandbox" "$(exposure props-box.service)" $exposed
same "the exposure without one" "$(exposure props.service)" 9.6

# The processes of a unit have the filter of core dumps that it asks for.
cat > $units/props-core.service <<UNIT
[Service]
Type=oneshot
User=nobody
CoredumpFilter=elf-headers shared-anonymous
ExecStart=/run/current-system/sw/bin/cat /proc/self/coredump_filter
StandardOutput=truncate:/run/props-core
UNIT
systemctl daemon-reload
systemctl start props-core.service
same "the filter of core dumps" "$(cat /run/props-core)" 00000012
own=$(cat /proc/1/coredump_filter)
same "without a filter" "$(show CoredumpFilter props.service)" "$(printf '%#x' "0x$own")"
