# Every fixture /etc/fixtures/md5 lists, the 100 MiB /fixtures/random among
# them, reads back with the hash xtask recorded when it built the disk.
records=/etc/fixtures/md5
[ "$(wc -l < "$records")" -eq 7 ] || { echo "$records does not list 7 fixtures" >&2; exit 1; }
status=0
while read -r want path; do
    got=$(md5sum "$path") || exit 1
    if [ "${got%% *}" != "$want" ]; then
        echo "$path has md5 ${got%% *}, recorded $want" >&2
        status=1
    fi
done < "$records"
exit $status
