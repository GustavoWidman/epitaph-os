# Services run with the hardening that nixpkgs gives them.
PATH=$PATH:/run/current-system/sw/bin
same() {
    [ "$2" = "$3" ] || { echo "$1: got '$2', want '$3'"; exit 1; }
}
pid=$(cat /run/nginx/nginx.pid) || exit 1
field() {
    sed -n "s/^$1:[[:space:]]*//p" "/proc/$pid/status"
}
same "nginx's privileges" "$(field NoNewPrivs) $(field Seccomp) $(field CapBnd)" "1 2 0000000001000400"
own=
for kind in cgroup ipc mnt net pid user uts; do
    [ "$(readlink "/proc/$pid/ns/$kind")" = "$(readlink "/proc/1/ns/$kind")" ] || own="$own $kind"
done
same "nginx's namespaces" "$own" " mnt uts"

# Root writes to what is not read-only, whoever it belongs to.
inside() {
    nsenter --mount --target "$pid" "$@"
}
writes=
for directory in / /etc /nix/store /var /var/lib /home /root /dev /tmp /var/tmp \
    /run/nginx /var/cache/nginx /var/log/nginx; do
    inside touch "$directory/.written" 2> /dev/null || continue
    inside rm "$directory/.written"
    writes="$writes $directory"
done
same "where nginx can write" "$writes" " /tmp /var/tmp /run/nginx /var/cache/nginx /var/log/nginx"
touch /tmp/outside
hidden=$(inside ls -A /home /root /run/credentials | grep -v '^/.*:$')
same "what nginx sees of others" "$(echo $hidden)" ""
inside [ -e /tmp/outside ] && { echo "nginx sees the machine's /tmp"; exit 1; }
inside [ -e /proc/sys ] && { echo "nginx sees more than processes in /proc"; exit 1; }
same "the processes nginx sees" "$(inside setpriv --reuid nginx --regid nginx --clear-groups \
    ls /proc | grep -c '^1$')" 0

# What the manager names as `Not applied` is no more than what needs BPF
# programs, memory protection floors, login records and virtual terminals, and
# a few options of sockets. `-.mount` would be taken for an option.
units=$(systemctl list-units --all --plain --no-legend | sed 's/ .*//' | grep -v '^-')
systemctl status --no-pager $units > /tmp/said 2>&1
grep -q '● nginx.service' /tmp/said || { echo "no status of nginx"; exit 1; }
missing=$(sed -n 's/^ *Not applied: //p' /tmp/said | tr -s ', ' '\n' | sort -u | grep -vxE \
    'DeviceAllow|DevicePolicy|IPAddressDeny|MemoryLow|MemoryMin|TTYVTDisallocate|UtmpIdentifier|DeferTrigger|MaxConnectionsPerSource|XAttr(Accept|EntryPoint|Listen)')
same "what else is not applied" "$(echo $missing)" ""
