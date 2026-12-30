# Automounts: from files of their own and from /etc/fstab.
. /usr/lib/epitaph/lib

if ! grep -qw autofs /proc/filesystems; then
    # This initramfs carries no modules, and some Linux builds have it as one.
    echo "this kernel has no autofs"
    exit 77
fi

mounted() {
    grep -q " $1 tmpfs " /proc/mounts
}

# made <name> <settings of the automount> <settings of the mount>
made() {
    printf '%s\n' '[Automount]' "Where=/run/$1" "$2" > "/run/systemd/system/run-$1.automount"
    printf '%s\n' '[Unit]' 'StartLimitIntervalSec=0' '[Mount]' What=none "Where=/run/$1" Type=tmpfs \
        "$3" > "/run/systemd/system/run-$1.mount"
    systemctl daemon-reload
    systemctl start "run-$1.automount" || fail "run-$1.automount did not start"
}

# The mount of an entry of /etc/fstab comes with the first visitor and goes
# when nobody has been there for a while.
systemctl start run-visited.automount || fail "run-visited.automount did not start"
property run-visited.automount SubState waiting
property run-visited.automount TimeoutIdleUSec 1s
mounted /run/visited && fail "/run/visited is mounted before anybody came"
stat /run/visited > /dev/null
[ -d /run/visited ] || fail "/run/visited is no directory"
mounted /run/visited && fail "a look from outside mounts it"
touch /run/visited/file || fail "no visit"
mounted /run/visited || fail "a visit does not mount it"
property run-visited.automount SubState running
property run-visited.mount ActiveState active
until_ is run-visited.mount inactive
mounted /run/visited && fail "it is still mounted"
property run-visited.automount SubState waiting
ls /run/visited > /dev/null
property run-visited.mount ActiveState active

# One that is in use stays.
(cd /run/visited && sleep 4) &
sleep 0.2
user=$!
systemctl is-active -q run-visited.mount || fail "it is not mounted"
sleep 3
property run-visited.mount ActiveState active
wait $user
until_ is run-visited.mount inactive

# All who wait for one mount get it.
made many DirectoryMode=0700 ''
property run-many.automount Where /run/many
property run-many.automount Result success
for visitor in 1 2 3 4 5 6 7 8; do
    touch "/run/many/$visitor" &
done
wait
same "what the visitors left" "$(ls /run/many | wc -l)" 8

# A stop of the automount takes the mount along, and a stop of the mount
# leaves the automount.
systemctl stop run-many.mount
property run-many.automount SubState waiting
ls /run/many > /dev/null
systemctl stop run-many.automount || fail "run-many.automount did not stop"
grep -q ' /run/many ' /proc/mounts && fail "something is left at /run/many"
until_ is run-many.mount inactive
same "the mode of the directory" "$(stat -c %a /run/many)" 700
touch /run/many/below || fail "the directory is not free"
rm /run/many/below
systemctl start run-many.mount
systemctl start run-many.automount 2> /dev/null && fail "it starts over a mount"
property run-many.automount ActiveState inactive
systemctl stop run-many.mount

# A mount that fails is an error for who came, and the next one asks again.
made poor '' Options=size=nonsense
ls /run/poor 2> /dev/null && fail "it was mounted"
property run-poor.automount SubState waiting
property run-poor.mount ActiveState failed
sed -i s/nonsense/1m/ /run/systemd/system/run-poor.mount
systemctl daemon-reload
property run-poor.automount SubState waiting
touch /run/poor/file || fail "it is not mounted after a reload"
systemctl stop run-poor.automount

# The `mount` program goes to the place it mounts on, and does not wait for
# itself there.
mkdir /run/source
touch /run/source/file
printf '%s\n' '[Automount]' 'Where=/run/program' > /run/systemd/system/run-program.automount
printf '%s\n' '[Mount]' 'What=/run/source' 'Where=/run/program' 'Options=bind' 'TimeoutSec=5' \
    > /run/systemd/system/run-program.mount
systemctl daemon-reload
systemctl start run-program.automount || fail "run-program.automount did not start"
cat /run/program/file || fail "the mount program does not mount it"
property run-program.mount ActiveState active
systemctl stop run-program.automount

# The manager looks at paths below its own automounts without a wait.
made near '' ''
said=$(as_service '[Unit]
ConditionPathExists=!/run/near/file
ConditionDirectoryNotEmpty=!/run/near
[Service]' 'echo ran')
same "a service with conditions on the automount" "$said" ran
said=$(as_service 'ProtectSystem=strict
PrivateTmp=yes
ReadWritePaths=/run/near' 'echo ran')
same "a service with mounts of its own" "$said" ran
mounted /run/near && fail "a service that does not go there mounts it"
said=$(as_service 'WorkingDirectory=/run/near' pwd)
same "the working directory of a service" "$said" /run/near
mounted /run/near || fail "a service in it does not mount it"
systemctl stop run-near.automount

# A service that may only read there sees the mount with that flag, not one
# that comes without it when the service goes there.
made barred '' ''
said=$(as_service 'ReadOnlyPaths=/run/barred' 'writes /run/barred; echo ran')
same "a service that may only read below the automount" "$said" ran
mounted /run/barred || fail "it is not mounted for its flags"
systemctl stop run-barred.automount
made refused '' Options=size=nonsense
said=$(as_service 'ReadOnlyPaths=/run/refused' 'echo ran')
same "a service whose place cannot be mounted" "$said" "status 226"
systemctl stop run-refused.automount

# A mount that takes long keeps only its visitors waiting. A service with mounts
# of its own starts meanwhile, and its rules hold on the mounts around that one.
cat > /bin/mount.epitaph <<'SH'
#!/bin/sh
touch /run/begun
until [ -e /run/go ]; do sleep 0.05; done
mount -t tmpfs none "$2"
SH
chmod +x /bin/mount.epitaph
mkdir /run/before /run/after /run/open
mount -t tmpfs none /run/before
made slow '' Type=epitaph
mount -t tmpfs none /run/after
ls /run/slow > /dev/null &
visitor=$!
until_ test -e /run/begun
said=$(as_service 'ProtectSystem=strict
PrivateTmp=yes
ReadWritePaths=/run/open' 'writes /run /run/before /run/after /run/open /tmp')
same "a service beside a mount that takes long" "$said" "/run/open /tmp"
mounted /run/slow && fail "the mount did not take long"
touch /run/go
wait $visitor || fail "the visitor does not get the mount"
mounted /run/slow || fail "it is not mounted in the end"
systemctl stop run-slow.automount
umount /run/before /run/after
rm -r /run/before /run/after /run/open /run/begun /run/go /bin/mount.epitaph

# Somebody else unmounts it.
made lost '' ''
umount /run/lost
until_ is run-lost.automount failed
property run-lost.automount Result unmounted
systemctl reset-failed run-lost.automount
property run-lost.automount ActiveState inactive
rm -r /run/source /run/systemd/system/run-program.*
rm /run/systemd/system/run-many.* /run/systemd/system/run-poor.* \
    /run/systemd/system/run-near.* /run/systemd/system/run-lost.* \
    /run/systemd/system/run-barred.* /run/systemd/system/run-refused.* \
    /run/systemd/system/run-slow.*
systemctl daemon-reload
