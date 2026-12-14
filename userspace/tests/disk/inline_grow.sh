# A file small enough to live in its inode, grown by truncate to less than
# a page and then written past its old end, still holds that write once it
# is synced and the page cache is dropped. Linux 7.0 reads zeros there.
PATH=/nix/profile/bin:/bin
fail() { echo "$*" >&2; exit 1; }
dir=/written-inline
mkdir -p $dir || fail "cannot create $dir"
for size in 50 100; do
    for grown in 300 3000; do
        file=$dir/f-$size-$grown
        head -c $size /fixtures/random > $file
        truncate -s $grown $file
        printf tail | dd of=$file bs=1 seek=$((grown + 100)) conv=notrunc 2>/dev/null
        want=$(md5sum < $file)
        sync
        echo 3 > /proc/sys/vm/drop_caches
        [ "$(md5sum < $file)" = "$want" ] || fail "$file: the write past the grown end is gone: $(tail -c 4 $file | od -An -c)"
    done
done
rm -r $dir
