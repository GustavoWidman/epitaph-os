# Blocks go from directories to files and back, with what the kernel holds in
# memory dropped or not, on the root and on images behind loop devices.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin

# make AT FROM TO: directories with a file in every tenth
make() {
    (cd "$1" && seq -f 'dir-%g' "$2" "$3" | xargs mkdir)
    for i in $(seq "$2" 10 "$3"); do
        echo "$i" > "$1/dir-$i/number"
    done
}

# check AT FROM TO: these directories are there and no others, and so is what
# is in them
check() {
    [ "$(find "$1" -mindepth 1 -type d | wc -l)" = $(($3 - $2 + 1)) ]
    seq "$2" 10 "$3" > /expected
    cat "$1"/dir-*/number | sort -n | cmp - /expected
}

# reuse AT DROP: does it below AT, with DROP after each step
reuse() {
    mkdir "$1/reused"
    at=$1/reused
    make "$at" 1 300
    sync
    $2
    check "$at" 1 300
    make "$at" 301 600
    $2
    (cd "$at" && seq -f 'dir-%g' 1 400 | xargs rm -r)
    sync
    for i in 1 2 3 4; do
        dd if=/fixtures/random of="$at/file-$i" bs=4096 count=100 skip="$i" conv=fsync
    done
    $2
    check "$at" 401 600
    for i in 1 2 3 4; do
        dd if=/fixtures/random bs=4096 count=100 skip="$i" | cmp - "$at/file-$i"
    done
    rm "$at"/file-*
    sync
    make "$at" 1 400
    sync
    $2
    check "$at" 1 600
}

drop() {
    echo 3 > /proc/sys/vm/drop_caches
}

for how in : drop; do
    reuse / "$how"
    rm -r /reused
    for block in 1024 4096; do
        truncate -s 64M /reused.img
        mkfs.ext4 -q -F -b "$block" /reused.img
        mkdir /reused
        mount -t ext4 -o loop /reused.img /reused
        reuse /reused "$how"
        umount /reused
        e2fsck -fn /reused.img
        mount -r -t ext4 -o loop /reused.img /reused
        check /reused/reused 1 600
        umount /reused
        rmdir /reused
        rm /reused.img
    done
done
rm /expected
