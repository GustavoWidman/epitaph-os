# setfacl and getfacl, and what coreutils does with access control lists, on
# the disk, on a tmpfs and on an overlay of both.
. /libexec/store/setup.sh
dir=$(mktemp -d -p /)
trap 'umount $dir/over $dir/tmpfs 2>/dev/null || true; rm -rf $dir' EXIT
chmod 755 $dir
cd $dir
mkdir disk tmpfs over
mount -t tmpfs none tmpfs
mkdir tmpfs/upper tmpfs/work
umask 022
# What an ordinary user, whom only the lists let in, gets from a command.
as_user() { /bin/su user -s /bin/sh -c "PATH=$PATH; cd $dir; $1" 2>&1 || true; }
user=$(as_user "id -u")
# The lists of `$1` and what is in it.
lists() { (cd $1 && find . | sort | xargs getfacl -nE); }

# What a service does with a directory that others write to.
fill() {
    mkdir $1/shared
    echo one > $1/shared/one
    chmod 640 $1/shared/one
    setfacl -R -m u:user:rwX,g:1234:r-X $1/shared
    setfacl -R -d -m u:user:rwX,g:1234:r-X $1/shared
    echo two > $1/shared/two
    mkdir $1/shared/sub
    is "the lists on $1" "$(cd $1 && getfacl -nE shared shared/one shared/two)" "\
# file: shared
# owner: 0
# group: 0
user::rwx
user:$user:rwx
group::r-x
group:1234:r-x
mask::rwx
other::r-x
default:user::rwx
default:user:$user:rwx
default:group::r-x
default:group:1234:r-x
default:mask::rwx
default:other::r-x

# file: shared/one
# owner: 0
# group: 0
user::rw-
user:$user:rw-
group::r--
group:1234:r--
mask::rw-
other::---

# file: shared/two
# owner: 0
# group: 0
user::rw-
user:$user:rwx
group::r-x
group:1234:r-x
mask::rw-
other::r--"
    is "the mode on $1" "$(stat -c %a $1/shared $1/shared/one | xargs)" "775 660"
    is "ls on $1" "$(ls -ld $1/shared $1/shared/one | cut -d ' ' -f 1 | xargs)" \
        "drwxrwxr-x+ -rw-rw----+"
    is "the user on $1" "$(as_user "cat $1/shared/one; echo more >> $1/shared/one
        echo new > $1/shared/sub/new; cat $1/shared/sub/new")" "one
new"
}
fill disk
fill tmpfs

# Lists go along from one filesystem to another.
for way in "disk tmpfs" "tmpfs disk"; do
    set -- $way
    want=$(lists $1/shared)
    cp -a $1/shared $2/copy
    is "cp -a from $1 to $2" "$(lists $2/copy)" "$want"
    mv $2/copy $1/moved
    is "mv from $2 to $1" "$(lists $1/moved)" "$want"
    lists $1/moved > saved
    setfacl -R -b $1/moved
    is "setfacl -b on $1" "$(getfacl -Rs $1/moved)" ""
    (cd $1/moved && setfacl --restore=$dir/saved)
    is "setfacl --restore on $1" "$(lists $1/moved)" "$want"
    rm -r $1/moved
done

# chmod changes the mask, which takes the user's rights.
chmod g= disk/shared/one
is "a masked user" "$(as_user "cat disk/shared/one")" \
    "cat: disk/shared/one: Permission denied"
is "the list after chmod" "$(getfacl -cnE disk/shared/one)" "user::rw-
user:$user:rw-
group::r--
group:1234:r--
mask::---
other::---"
chmod g=rw disk/shared/one

# An overlay has the lists of its layers and copies them up.
mount -t overlay -o lowerdir=disk,upperdir=tmpfs/upper,workdir=tmpfs/work none over
want=$(lists disk/shared)
is "the lists on an overlay" "$(lists over/shared)" "$want"
is "the user on an overlay" "$(as_user "echo over >> over/shared/one && tail -n 1 over/shared/one")" over
is "the lists after copying up" "$(lists over/shared)" "$want"
is "those of the upper layer" "$(getfacl -cn tmpfs/upper/shared/one)" \
    "$(getfacl -cn disk/shared/one)"
setfacl -x u:user over/shared/one
is "the user without an entry" "$(as_user "cat over/shared/one")" \
    "cat: over/shared/one: Permission denied"
is "the layer below" "$(lists disk/shared)" "$want"
