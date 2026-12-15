# A service cannot change the kernel's settings where its unit says so.
. /usr/lib/epitaph/lib

sees() {
    same "with $1" "$(as_service "$1" "$2" 2>&1)" "$3"
}
try='(echo > /proc/sys/kernel/domainname) 2> /dev/null && echo tunable
(mkdir /sys/fs/cgroup/try && rmdir /sys/fs/cgroup/try) 2> /dev/null && echo group
probe hostname clock log'
name=$(hostname)
sees "" "$try" "tunable group ok ok ok"
hostname "$name"
sees ProtectKernelTunables=yes "$try; cat /proc/kallsyms 2> /dev/null; writes /sys
hostname $name" "group ok ok ok"
sees ProtectControlGroups=yes "$try; hostname $name" "tunable ok ok ok"
sees ProtectHostname=yes "$try" "tunable group EPERM ok ok"
sees "ProtectHostname=yes
PrivateMounts=yes" "$try" "group EPERM ok ok"
sees ProtectClock=yes "$try; hostname $name" "tunable group ok EPERM ok"
sees ProtectKernelLogs=yes "$try; stat -c %a /proc/kmsg /dev/kmsg 2> /dev/null | grep -v '^0\$'; hostname $name" \
    "tunable group ok ok EPERM"
sees ProtectKernelModules=yes 'probe module' EPERM

# A name and a tree of control groups of its own.
sees ProtectHostname=private:other 'hostname; probe hostname; hostname' "other ok probe"
same "the machine's name" "$(hostname)" "$name"
sees ProtectControlGroups=private 'cat /proc/self/cgroup; writes_group() { mkdir /sys/fs/cgroup/in && echo made; }; writes_group' \
    "0::/ made"
sees ProtectControlGroups=strict 'cat /proc/self/cgroup; mkdir /sys/fs/cgroup/in 2> /dev/null || echo no' \
    "0::/ no"

# The capabilities for it are gone too, and a user cannot get them back.
capabilities='sed -n "s/^CapBnd:.//p; s/^NoNewPrivs:.//p" /proc/self/status'
full=$(as_service "" "$capabilities")
lacks() {
    set -- "$1" "$2" "$(as_service "$1" "$capabilities")"
    same "what $1 takes" "$(printf %x $((0x${full% *} & ~0x${3% *})))" "$2"
}
lacks PrivateDevices=yes 8020000
lacks ProtectKernelModules=yes 10000
lacks ProtectKernelLogs=yes 400000000
lacks ProtectClock=yes 802000000
same "new privileges" "${full#* }" 0
implied() {
    same "new privileges with $1" "$(as_service "User=user
$1" 'sed -n "s/^NoNewPrivs:.//p" /proc/self/status')" "$2"
}
implied "" 0
implied ProtectKernelLogs=yes 0
implied "ProtectKernelLogs=yes
SystemCallFilter=~capset" 1
implied ProtectSystem=strict 0

# What is left of /dev and /proc.
sees PrivateDevices=yes 'ls -d /dev/null /dev/zero /dev/full /dev/random /dev/urandom /dev/tty /dev/ptmx /dev/pts /dev/shm /dev/fd /dev/stdin 2>&1 | wc -l
ls -d /dev/kmsg /dev/console /dev/mem 2> /dev/null
echo > /dev/null && mknod /tmp/null c 1 3 2> /dev/null || echo no
echo > /dev/shm/file && rm /dev/shm/file && writes /dev' "11 no"
processes='[ -e /proc/1 ] && echo others; [ -e /proc/self/status ] && echo itself; [ -e /proc/meminfo ] && echo machine; true'
sees "User=user
ProtectProc=default" "$processes" "others itself machine"
sees "User=user
ProtectProc=invisible" "$processes" "itself machine"
sees "User=user
ProtectProc=ptraceable" "$processes" "itself machine"
sees "User=user
ProtectProc=noaccess" "$processes; cat /proc/1/status 2> /dev/null || echo no" "others itself machine no"
sees ProcSubset=pid "$processes" "others itself"
