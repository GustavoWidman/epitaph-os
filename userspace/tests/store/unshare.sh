# util-linux's unshare, nsenter and lsns: a shell in namespaces of its own,
# and the way back into them.
. /libexec/store/setup.sh
dir=$(mktemp -d)
trap 'umount $dir/uts 2>/dev/null || true; rm -rf $dir' EXIT
mkdir $dir/mnt
chmod 755 $dir
host=$(hostname)

cat > $dir/inside.sh <<'SH'
set -eu
hostname inside
mount -t tmpfs none $1/mnt
ip link set lo up
ping -c 1 127.0.0.1 > /dev/null
set -- /proc/[0-9]*
echo "$(hostname) $$ $* $(id -u)"
echo $(cat /proc/self/uid_map)
ip -o link | cut -d : -f 2
lsns -n -o TYPE -p $$ | sort | xargs
SH
out=$(unshare --user --map-root-user --mount --pid --fork --mount-proc --uts --ipc --net \
    --cgroup sh $dir/inside.sh $dir) || fail "unshare: $out"
is "a shell in new namespaces" "$out" "inside 1 /proc/1 0
0 0 1
 lo
cgroup ipc mnt net pid time user uts"
is "the host" "$(hostname)" $host
mountpoint -q $dir/mnt && fail "the host has the mount"

up=$(unshare --time --boottime 1000000 cut -d . -f 1 /proc/uptime)
[ $up -ge 1000000 ] || fail "up for $up s in a time namespace ahead"

touch $dir/uts
unshare --uts=$dir/uts hostname kept
is "nsenter" "$(nsenter --uts=$dir/uts hostname)" kept
is "the host" "$(hostname)" $host

is "an ordinary user's unshare" "$(/bin/su user -s /bin/sh -c "
    PATH=/nix/profile/bin:/bin
    unshare --user --map-root-user --mount \
        sh -c 'mount -t tmpfs none $dir/mnt; id -u; stat -c %u /etc'
")" "0
65534"
