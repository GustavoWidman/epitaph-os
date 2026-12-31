# NixOS's own units start the NFS server, and a client reads what it exports.
PATH=$PATH:/run/current-system/sw/bin
set -e
at=/tmp/nfs-client
serves() {
    systemctl is-active --quiet nfs-server nfs-mountd nfsdcld nfs-idmapd
    [ "$(cat /proc/fs/nfsd/threads)" = 8 ]
}
reads() {
    timeout 60 mount -t nfs4 -o "$1" 127.0.0.1:/srv/shared "$at"
    [ "$(cat "$at/greeting")" = "over the network" ]
    cmp "$at/numbers" /srv/shared/numbers
    # The names of the directory go through several answers.
    [ "$(ls "$at/many" | wc -l)" = 2000 ]
}
# Whoever may not read a file is told so, and so is who wants to change one.
refuses() {
    if setpriv --reuid=65534 --regid=65534 --clear-groups cat "$at/secret"; then
        echo "a file with mode 0600 was read by another user"
        exit 1
    fi
    if touch "$at/new"; then
        echo "a file was made in a directory that is exported for reading"
        exit 1
    fi
}
trap 'umount -l "$at" 2>/dev/null || true' EXIT
mkdir -p "$at" /srv/shared/many
echo "over the network" > /srv/shared/greeting
seq 200000 > /srv/shared/numbers
echo hidden > /srv/shared/secret
chmod 600 /srv/shared/secret
(cd /srv/shared/many && seq 2000 | xargs touch)

serves
exportfs -v | grep -q /srv/shared
for version in 4.2 4.1; do
    reads "vers=$version"
    refuses
    umount "$at"
done

# A client that stays goes on with the server that the unit starts again.
reads vers=4.2
systemctl restart nfs-server
serves
echo 3 > /proc/sys/vm/drop_caches
timeout 200 cmp "$at/numbers" /srv/shared/numbers
umount "$at"

# What a client changes is there, on the disk. A lock stays with it when the
# unit starts the server again, as nfsdcld knows the client.
is_locked() {
    # The client's own lock is in the list, too, with another device.
    device=$(stat -c '%Hd %Ld %i' /srv/changed/lock)
    grep -q " $(printf '%02x:%02x:%d' $device) " /proc/locks
}
timeout 60 mount -t nfs4 -o vers=4.2 127.0.0.1:/srv/changed "$at"
rm -rf "$at"/*
seq 200000 > "$at/numbers"
cmp /srv/changed/numbers /srv/shared/numbers
mkdir "$at/new"
mv "$at/numbers" "$at/new/moved"
ln "$at/new/moved" "$at/again"
chmod 640 "$at/again"
[ "$(stat -c '%a %h' /srv/changed/new/moved)" = "640 2" ]
exec 9> "$at/lock"
flock -n 9
is_locked
systemctl restart nfs-server
serves
timeout 200 sh -c 'echo "after the restart" > "$1/after"' sh "$at"
[ "$(cat /srv/changed/after)" = "after the restart" ]
is_locked
exec 9>&-
rm -r "$at/new" "$at/again"
[ "$(ls /srv/changed | tr '\n' ' ')" = "after lock " ]
umount "$at"

# Nobody is served what is exported no more.
exportfs -u 127.0.0.1:/srv/shared
if timeout 60 mount -t nfs4 -o vers=4.2 127.0.0.1:/srv/shared "$at"; then
    echo "a directory was mounted that is not exported"
    exit 1
fi
exportfs -r
reads vers=4.2
umount "$at"
