#!/usr/bin/env bash
# Builds mke2fs.img, the e2fsprogs-made image tests/mke2fs.rs reads.
# Needs mke2fs, e2fsck and debugfs (e2fsprogs); run from this directory.
set -euo pipefail

export E2FSPROGS_FAKE_TIME=1700000000
tree=$(mktemp -d)
trap 'rm -rf "$tree"' EXIT

printf 'hello, ext4\n' > "$tree/hello.txt"
awk 'BEGIN { for (i = 0; i < 4000; i++) printf "line %05d of a file that spans several blocks\n", i }' > "$tree/big.txt"
ln -s hello.txt "$tree/fast-link"
ln -s "$(printf 'long/%.0s' $(seq 1 20))target" "$tree/slow-link"
mkdir "$tree/many" "$tree/sub"
printf 'nested\n' > "$tree/sub/nested.txt"
for i in $(seq -w 0 299); do
  ln "$tree/sub/nested.txt" "$tree/many/name-$i"
done

rm -f mke2fs.img
mke2fs -q -t ext4 -b 4096 -N 64 -m 0 \
  -O metadata_csum,64bit,extents,huge_file,dir_index,inline_data,^has_journal,^resize_inode \
  -U 0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0 -E hash_seed=8c4f2a6e-1d3b-4c5a-9e7f-102132435465 \
  -L mke2fs -d "$tree" mke2fs.img 256k
# Index the directories, as e2fsck -D does for any directory over a block.
e2fsck -fyD mke2fs.img > /dev/null || [ $? -le 1 ]
printf 'a value long enough that it will not fit in the inode body, %s\n' "$(seq -s ' ' 1 40)" > "$tree/value"
debugfs -w -R "ea_set /hello.txt user.color blue" mke2fs.img
debugfs -w -R "ea_set -f $tree/value /big.txt user.long" mke2fs.img
e2fsck -fn mke2fs.img
