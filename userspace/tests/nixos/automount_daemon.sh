# The maps of `services.autofs`, from the first visit to the end of the daemon.
set -eu
PATH=$PATH:/run/current-system/sw/bin
hidden=/run/automount-hidden
shown=/run/automount-shown
path=/run/automount-path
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

# In the first second after the boot the daemon takes each name for one that
# has just failed.
while [ "$(cut -d. -f1 /proc/uptime)" = 0 ]; do sleep 0.1; done
mkdir -p /run/automount-source
echo inside > /run/automount-source/file
trap 'systemctl stop autofs.service' EXIT
systemctl start autofs.service || told "it does not start"

# Whoever goes to a name has it mounted, and nobody else.
[ -z "$(ls $hidden)" ] || told "a name shows before a visit: $(ls $hidden)"
[ "$(ls $shown | sort | xargs)" = "broken scratch source tree" ] || told "names are missing: $(ls $shown)"
ls -l $shown > /dev/null
stat $path > /dev/null
for at in $shown/source $shown/scratch $path; do
    if mounted $at; then told "a look at $at mounts it"; fi
done
for at in $hidden/source $shown/source $path; do
    [ -f $at/file ] || told "$at/file is missing"
done
exec 4< $hidden/source/file 5< $shown/source/file 6< $path/file
for at in $hidden/source $shown/source $path; do
    [ "$(cat $at/file)" = inside ] || told "$at has another file"
    mounted $at || told "$at is not mounted"
done
[ "$(ls $hidden)" = source ] || told "other names show: $(ls $hidden)"
if stat $hidden/none 2> /dev/null; then told "a name that no map has is there"; fi
if ls $shown/broken/ 2> /dev/null; then told "a mount that fails is there"; fi
if mkdir $hidden/own 2> /dev/null; then told "somebody else makes a name"; fi
exec 4<&- 5<&- 6<&-

# Several come to one name at once.
for visitor in 1 2 3 4; do
    touch $hidden/scratch/$visitor &
done
wait
exec 3< $hidden/scratch/1
[ "$(ls $hidden/scratch | wc -l)" = 4 ] || told "not all got the same mount"

# What nobody uses goes, and comes back.
gone $hidden/source
gone $shown/source
gone $path
mounted $hidden/scratch || told "a mount goes while a file on it is open"
[ "$(ls $hidden)" = scratch ] || told "the name of an unmounted one stays"
[ -d $shown/source ] || told "a name that shows goes with its mount"
exec 3<&-
gone $hidden/scratch
[ -z "$(ls $hidden/scratch)" ] || told "the next visit finds the old files"

# A new daemon goes on with what the last one left.
exec 3< $hidden/source/file
systemctl kill --signal=KILL autofs.service
while [ "$(systemctl show -P ActiveState autofs.service)" = active ]; do sleep 0.1; done
mounted $hidden/source || told "a mount goes with the daemon"
systemctl reset-failed autofs.service
systemctl start autofs.service || told "it does not start again"
[ "$(cat $hidden/source/file)" = inside ] || told "a mount that was there is lost"
[ "$(cat $shown/source/file)" = inside ] || told "a visit after it fails"
exec 3<&-
gone $hidden/source

systemctl stop autofs.service
trap - EXIT
if grep " /run/automount-" /proc/mounts; then told "a stop leaves something"; fi
