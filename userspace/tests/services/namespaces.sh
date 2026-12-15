# A service has the network, the IPC objects, the users and the processes of
# its own that its unit asks for, or those of another.
. /usr/lib/epitaph/lib

sees() {
    same "with $1" "$(as_service "$1" "$2" 2>&1)" "$3"
}
own='for kind in net ipc user pid mnt; do
    [ "$(readlink /proc/self/ns/$kind)" = "$(sed -n "s/$kind //p" /run/outside)" ] || echo $kind
done'
for kind in net ipc user pid mnt; do
    echo "$kind $(readlink /proc/self/ns/$kind)"
done > /run/outside
sees "" "$own" ""
sees PrivateNetwork=yes "$own; sed -n 's/:.*//p' /proc/net/dev; ip link show lo | grep -o LOOPBACK,UP" "net mnt lo LOOPBACK,UP"
sees PrivateIPC=yes "$own; probe leave ipc; rm /dev/shm/left" "ipc mnt ok 1 1 1"
same "IPC objects outside" "$(/usr/lib/epitaph/probe ipc)" "0 0 0"
sees PrivateUsers=yes "$own; tr -s ' ' < /proc/self/uid_map; id -u" "user 0 0 1 0"
sees "User=user
PrivateUsers=yes" "tr -s ' ' < /proc/self/uid_map; tr -s ' ' < /proc/self/gid_map; id -u; cat /proc/self/setgroups; stat -c %u /run/systemd/notify" \
    "0 0 1 1000 1000 1 0 0 1 1000 1000 1 1000 deny 0"
sees PrivateUsers=identity "tr -s ' ' < /proc/self/uid_map; id -u" "0 0 65536 0"
sees PrivatePIDs=yes "$own; echo \$\$ /proc/[0-9]*" "pid mnt 1 /proc/1"

# One that runs lends its own, through the settings for that and by name.
cat > /run/systemd/system/lender.service << END
[Service]
PrivateNetwork=yes
PrivateIPC=yes
PrivateUsers=yes
ExecStart=/bin/sleep 1000
END
systemctl daemon-reload
systemctl start lender.service || fail "lender.service did not start"
pid=$(systemctl show -P MainPID lender.service)
until_ grep -q /sleep "/proc/$pid/cmdline"
lent() {
    set -- "$1" "$2" "$(readlink "/proc/$pid/ns/$2")"
    sees "$1" "readlink /proc/self/ns/$2" "$3"
}
lent "NetworkNamespacePath=/proc/$pid/ns/net" net
lent "IPCNamespacePath=/proc/$pid/ns/ipc" ipc
lent "UserNamespacePath=/proc/$pid/ns/user" user
lent "PrivateNetwork=yes
[Unit]
JoinsNamespaceOf=lender.service" net
lent "PrivateIPC=yes
[Unit]
JoinsNamespaceOf=lender.service" ipc
systemctl stop lender.service
sees NetworkNamespacePath=/nowhere : "status 225"

# The objects a user leaves behind go with the service that says so.
sees User=user 'probe leave' ok
same "IPC objects that stay" "$(/usr/lib/epitaph/probe ipc) $(ls /dev/shm)" "1 1 1 left"
rm /dev/shm/left
sees "User=user
RemoveIPC=yes" 'probe leave' ok
are_gone() {
    [ "$(/usr/lib/epitaph/probe ipc) $(ls /dev/shm)" = "0 0 0 " ]
}
until_ are_gone
