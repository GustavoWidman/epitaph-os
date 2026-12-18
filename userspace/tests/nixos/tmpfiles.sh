# Compare the two implementations on the same filesystem and account database.
set -eu
base=/var/tmp/tmpfiles-test
mkdir -p "$base"
cd "$base"
cat > rules.conf <<RULES
d $base/dir 0750 9987 9987 -
q $base/sub 0710 9987 9988 -
Q $base/volume 0730 9987 9988 -
f+! $base/boot 0640 9987 9988 - "boot message"
L+ $base/force - 9987 9988 - dir
r! $base/lock
R! $base/locks
D $base/empty 0711 9987 9988 -
f $base/file 0640 9987 9988 - hello
f+ $base/replace 0600 9987 9988 - new
L $base/link - 9987 9988 - file
z $base/adjust 0601 9987 9988 -
Z $base/tree 0701 9987 9988 -
e $base/existing 0710 9987 9988 -
w $base/write 0600 9987 9988 - abc
C $base/copy - 9987 9988 - $base/source
p $base/pipe 0620 9987 9988 -
d $base/clean 0755 - - 0
x $base/clean/exclude - - - -
x $base/clean/private-*
X $base/clean/private-*/tmp
a+ $base/dir - - - - d:group::r-x,d:group:9988:r-x,group::r-x,group:9988:r-x
a $base/acl - - - - u:9987:rw-
A+ $base/acls - - - - d:group:9988:r-x,g:9988:r-X
h $base/flags - - - - +d
t $base/xattr - - - - user.origin=trial
RULES
trial() {
    mkdir -p existing tree acls locks clean/private-1/tmp
    touch lock locks/file clean/private-1/keep clean/private-1/tmp/removed
    ln -s file force
    touch tree/child acls/child adjust acl flags xattr
    ln -s ../source tree/link
    echo data > source
    echo old > replace
    echo long > write
    "$1" --boot --create "$base/rules.conf" || echo "status $?"
    stat -c '%n %F %a %u %g' dir empty file replace link adjust tree tree/* existing write copy pipe acl acls acls/* flags xattr
    stat -c '%n %F %a %u %g' sub volume boot force
    readlink force
    cat boot file replace write copy
    readlink link
    getfattr -d -m - dir acl acls acls/child xattr
    lsattr -d flags
    touch empty/removed clean/removed clean/exclude
    "$1" --boot --remove --clean "$base/rules.conf" || echo "cleanup status $?"
    ls -A empty clean clean/private-1 clean/private-1/tmp
    [ ! -e lock ] || echo "lock remains"
    [ ! -e locks ] || echo "locks remain"
    echo "d $base/invalid 0750 4294967295 9988 -" > invalid.conf
    "$1" --create "$base/invalid.conf" 2>/dev/null || echo "invalid status $?"
    [ ! -e invalid ] || { echo "created invalid"; rm -rf invalid; }
    rm -rf sub volume boot force lock locks clean dir empty file replace link adjust tree existing write copy pipe acl acls flags xattr source
}
trial /etc/reference-tmpfiles > reference
trial systemd-tmpfiles > actual
[ "$(cat reference)" = "$(cat actual)" ] || { cat reference actual; exit 1; }
