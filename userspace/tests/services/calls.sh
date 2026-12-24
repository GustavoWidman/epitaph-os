# A service cannot make the calls that its unit takes from it.
. /usr/lib/epitaph/lib

try() {
    [ -z "$1" ] || same "$2 without $1" "$(as_service "" "probe $2")" "$(echo "$2" | sed 's/[^ ]*/ok/g')"
    same "$2 with $1" "$(as_service "$1" "probe $2" | sed 's/EACCES/EPERM/g; s/ENOMEM/EPERM/g')" "$3"
}
# The bits are those of a UTS namespace and an IPC namespace.
try RestrictNamespaces=yes "unshare:4000000 unshare:8000000 clone:4000000 setns" \
    "EPERM EPERM EPERM EPERM"
try RestrictNamespaces=uts "unshare:4000000 unshare:8000000 clone:4000000 clone:8000000 unshare:c000000" \
    "ok EPERM ok EPERM EPERM"
try RestrictNamespaces=~uts "unshare:4000000 unshare:8000000" "EPERM ok"
# Unix, IPv4 and IPv6.
try "RestrictAddressFamilies=AF_UNIX AF_INET6" "socket:1 socket:2 socket:10" "ok EAFNOSUPPORT ok"
try RestrictAddressFamilies=~AF_INET "socket:1 socket:2 socket:10" "ok EAFNOSUPPORT ok"
try RestrictAddressFamilies=none "socket:1 socket:2" "EAFNOSUPPORT EAFNOSUPPORT"
# The kernel or the filter refuses such memory, and the C library has its own
# name for the latter.
try MemoryDenyWriteExecute=yes "mmap mprotect" "EPERM EPERM"
try RestrictRealtime=yes realtime EPERM
try RestrictSUIDSGID=yes "setuid:/run/script" EPERM
try LockPersonality=yes personality EPERM
# They hold for a user too, who then gets no new privileges if the filter does
# not let it give up what loading it takes.
same "what a user may" "$(as_service 'User=user
RestrictNamespaces=yes
RestrictAddressFamilies=AF_UNIX' 'probe unshare:10000000 socket:2 socket:1; sed -n "s/^NoNewPrivs:.//p; s/^CapEff:.//p" /proc/self/status')" \
    "EPERM EAFNOSUPPORT ok 0000000000000000 0"
same "a user that may not" "$(as_service 'User=user
RestrictNamespaces=yes
SystemCallFilter=~capset
SystemCallErrorNumber=EPERM' 'probe unshare:10000000; sed -n "s/^NoNewPrivs:.//p" /proc/self/status')" "EPERM 1"
# A filter has no names for the calls of a queue. Linux has no queues.
case $(uname -r) in
    *epitaph*) queue=ok ;;
    *) queue=ENOSYS ;;
esac
same "a queue" "$(as_service "" "probe queue")" "$queue"
same "a queue for what the filter allows anyway" \
    "$(as_service 'SystemCallFilter=@system-service
SystemCallFilter=~@privileged' 'probe queue')" "$queue"
same "a queue for what the filter refuses" \
    "$(as_service 'SystemCallFilter=@system-service
SystemCallFilter=~accept4' 'probe queue')" ENOSYS
same "the secure bits" "$(as_service 'SecureBits=noroot noroot-locked' 'probe securebits')" 0x3
