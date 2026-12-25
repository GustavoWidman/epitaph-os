# A name of `services.autofs` with mounts only below it, one in another.
set -eu
PATH=$PATH:/run/current-system/sw/bin
names="/run/automount-hidden /run/automount-shown"
hidden=/run/automount-hidden/tree
told() {
    echo "$*"
    systemctl status --no-pager autofs.service || true
    journalctl --no-pager -u autofs.service | tail -n 40 || true
    grep automount- /proc/self/mountinfo || true
    exit 1
}
mounted() { grep " $1 " /proc/mounts | grep -qv " autofs "; }
gone() {
    for _ in $(seq 100); do
        if ! mounted "$1"; then return; fi
        sleep 0.1
    done
    told "$1 stays mounted"
}
# All mounts but those that systemd makes for a service as it starts.
mounts() { grep -v " /run/credentials/" /proc/self/mountinfo; }
# Goes to everything in the tree at $1.
visit() {
    [ "$(cat "$1/one/file")" = inside ] || told "$1/one/file is missing"
    [ "$(cat "$1/two/three/four/file")" = inside ] || told "nothing three deep in $1"
    for at in "$1/one" "$1/two" "$1/two/three" "$1/two/three/four"; do
        mounted "$at" || told "$at is not mounted"
    done
}

mounts > /run/automount-before
# In the first second after the boot the daemon takes each name for one that
# has just failed.
while [ "$(cut -d. -f1 /proc/uptime)" = 0 ]; do sleep 0.1; done
mkdir -p /run/automount-source
echo inside > /run/automount-source/file
trap 'systemctl stop autofs.service' EXIT
systemctl start autofs.service || told "it does not start"

for name in $names; do visit $name/tree; done
if mounted $hidden; then told "something is mounted at the name itself"; fi

# All of it stays while somebody is in one of them, and goes after that.
exec 3< $hidden/two/three/four/file
gone /run/automount-shown/tree/one
mounted $hidden/two/three/four || told "a mount goes while a file on it is open"
exec 3<&-
for at in two/three/four two/three two one; do gone $hidden/$at; done
visit $hidden

# A daemon that ends while the tree goes leaves the rest to the next.
gone $hidden/two/three/four
systemctl kill --signal=KILL autofs.service
while [ "$(systemctl show -P ActiveState autofs.service)" = active ]; do sleep 0.1; done
systemctl reset-failed autofs.service
systemctl start autofs.service || told "it does not start again"
for name in $names; do visit $name/tree; done

# A daemon that found a tree mounted removes its directories by paths from its
# working directory, which its threads share: two trees that go at once are in
# each other's way.
exec 3< $hidden/two/three/four/file
for _ in $(seq 100); do
    if ! grep -q " /run/automount-shown/" /proc/mounts; then break; fi
    sleep 0.1
done
if grep " /run/automount-shown/" /proc/mounts; then told "a tree does not go"; fi
exec 3<&-

systemctl stop autofs.service
trap - EXIT
mounts | diff /run/automount-before - || told "a stop leaves something"
