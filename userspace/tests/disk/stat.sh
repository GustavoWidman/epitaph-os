# The fixtures /etc/fixtures/stat lists have the fields mke2fs and debugfs
# gave them: inode number, mode, owner, size, links, blocks and an mtime
# with nanoseconds.
records=/etc/fixtures/stat
[ "$(wc -l < "$records")" -eq 7 ] || { echo "$records does not list 7 fixtures" >&2; exit 1; }
status=0
while read -r path want; do
    # %y is the mtime as "2023-11-14 22:13:20.123456789 +0000".
    set -- $(stat -c "%i %f %u %g %s %h %b %Y %y" "$path")
    got="$1 $2 $3 $4 $5 $6 $7 $8 ${10#*.}"
    if [ "$got" != "$want" ]; then
        echo "$path: inode mode uid gid size links blocks mtime ns are $got, recorded $want" >&2
        status=1
    fi
done < "$records"
exit $status
