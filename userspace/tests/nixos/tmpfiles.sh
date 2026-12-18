# Compare the two implementations on the same filesystem and account database.
set -eu
base=/var/tmp/tmpfiles-test
mkdir -p "$base"
cd "$base"
cat > rules.conf <<RULES
d $base/dir 0750 9987 9987 -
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
a $base/acl - - - - u:9987:rw-
A+ $base/acls - - - - d:group:9988:r-x,g:9988:r-X
h $base/flags - - - - +d
t $base/xattr - - - - user.origin=trial
RULES
trial() {
    mkdir -p existing tree acls
    touch tree/child acls/child adjust acl flags xattr
    ln -s ../source tree/link
    echo data > source
    echo old > replace
    echo long > write
    "$1" --create "$base/rules.conf" || echo "status $?"
    stat -c '%n %F %a %u %g' dir empty file replace link adjust tree tree/* existing write copy pipe acl acls acls/* flags xattr
    cat file replace write copy
    readlink link
    getfattr -d -m - acl acls acls/child xattr
    lsattr -d flags
    touch empty/removed clean/removed clean/exclude
    "$1" --remove --clean "$base/rules.conf" || echo "cleanup status $?"
    ls -A empty clean
    echo "d $base/invalid 0750 4294967295 9988 -" > invalid.conf
    "$1" --create "$base/invalid.conf" 2>/dev/null || echo "invalid status $?"
    [ ! -e invalid ] || { echo "created invalid"; rm -rf invalid; }
    rm -rf clean dir empty file replace link adjust tree existing write copy pipe acl acls flags xattr source
}
trial /etc/reference-tmpfiles > reference
trial systemd-tmpfiles > actual
[ "$(cat reference)" = "$(cat actual)" ] || { cat reference actual; exit 1; }
