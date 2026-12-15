# How long a service takes from the manager's fork to its program, with the
# hardening that nixpkgs gives nginx and with none.
. /usr/lib/epitaph/lib

measure() {
    printf '%s\n' '[Unit]' 'StartLimitIntervalSec=0' '[Service]' 'Type=oneshot' \
        'ExecStart=/usr/lib/epitaph/probe now' 'StandardOutput=truncate:/run/said' "$2" \
        > /run/systemd/system/bench.service
    systemctl daemon-reload
    for _ in $(seq 15); do
        systemctl start bench.service || fail "bench.service did not start with $2"
        echo $(($(cat /run/said) - $(systemctl show -P ExecMainStartTimestampMonotonic bench.service)))
    done | sort -n > /run/times
    echo "bench service_start_$1 $(sed -n 8p /run/times) us" > /dev/console
}

files='PrivateDevices=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectProc=invisible
ProcSubset=pid
ProtectControlGroups=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
CacheDirectory=bench'
calls='NoNewPrivileges=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
SystemCallArchitectures=native
SystemCallFilter=~@cpu-emulation @debug @keyring @mount @obsolete @privileged @setuid'
measure bare ""
measure files "$files"
measure calls "$calls"
measure hardened "User=user
ProtectClock=yes
ProtectHostname=yes
RemoveIPC=yes
$files
$calls"
