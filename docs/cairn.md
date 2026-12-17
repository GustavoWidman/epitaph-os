# Cairn

Cairn is a design for a filesystem of Epitaph's own. The [host prototype](#the-prototype) measures the tree, log and allocator. It misses the targets for writes and CPU time. The kernel uses ext4.

## What it is for

A filesystem knows things about files that programs spend their time finding out again. It checks every block, so it could say what a file contains. It decides where every write goes, so it could say what changed. It has a log, so it could change a file in many places at once or not at all. POSIX gives programs none of this, and so a synchronizing tool reads whole files to find a changed page, a build tool hashes what it hashed yesterday, and a database writes each page twice because it cannot trust the disk with one.

Cairn makes four promises that ext4 cannot:

1. **What a file contains.** A digest of any range, of a whole file, or of a directory, at the price of what changed since the last question.
2. **What changed.** The ranges of a file, or the files of a volume, that differ from an earlier moment, at the price of the differences.
3. **All or nothing.** One call replaces many ranges of a file and its length. After a power cut the file is the old one or the new one.
4. **No wrong data.** What a program reads is what was written, or an error.

and it has to keep one that others break to get there: files that are overwritten in place stay as fast as on ext4.

The first user is `/nix/store`: many small files that never change, whose loss costs a download. Then come the root of a system, and last its databases.

Left out: several disks in one volume, RAID, encryption, quotas. Nothing in the format rules them out.

## What a store looks like

Every 40th of the 79,594 paths in the store of one NixOS machine: 1,990 paths, with 149,764 files, 92,762 symlinks and 51,990 directories.

- Half the files have less than 1,558 bytes, three quarters less than 3,734, and 99 % less than 88 KiB. The 77 % that fit in one 4 KiB block hold 7 % of the bytes.
- The files hold 2.34 GB, and take 2.73 GB in 4 KiB blocks: rounding up adds 16 %.
- There is a symlink for every 1.6 files. Its target has 139 bytes on average, where ext4 keeps only targets shorter than 60 bytes in the inode and gives the others a block.
- Half the directories have one entry, and one in a hundred more than 45.
- 4.4 % of the files, and 4.9 % of the 4 KiB blocks, are found in another path of the same sample.
- Compressed with zstd, 83 % of the files take 2 KiB or less: 95 MB for the sample.

So most of what a store holds is small files and symlinks, each of which costs ext4 an inode and a block. Cairn keeps them in the tree, next to their directory.

## The volume

```
| superblocks | log (ring) | groups of 1 GiB: nodes and file data, 4 KiB blocks |
```

A volume is one B+ tree of **items** in nodes of 16 KiB, a **log** and a map of free space for each group. Everything that has to do with files is an item:

| Key | Value |
| --- | --- |
| object, `INODE` | kind, mode, owner, times, size, links, the generation of the last change |
| object, `PARENT`, parent | the names under which the object is in that directory |
| object, `NAME`, hash | entries of a directory: name, object, kind |
| object, `ATTRIBUTE`, hash | an extended attribute |
| object, `INLINE` | the content of a small file, or a symlink's target |
| object, `EXTENT`, offset | where a range of a file is, its length, its compression, its checksums, its generation |
| object, `DIGEST`, offset | digests somebody asked for |
| block, `SHARED` | how many extents use a range of blocks, if more than one |

Keys sort by object first, so an inode, its attributes, its content or its extents lie next to each other. A directory takes object numbers in runs and gives them to what is made in it, so the files of a directory are neighbours as well: a program that lists a directory and reads the small files in it reads a few nodes in a row. On ext4 each of those files costs a block of an inode table and a block of data. Object numbers have 64 bits and are never used twice.

A pointer to a node holds its checksum and the newest generation below it. The root is in the superblock, of which there are two, written in turn. So the root vouches for every byte of the volume, and a walk that looks for changes passes by all that is older.

### Writing

A change has four steps:

1. File data goes to free blocks, or to the log if it is small (see [overwriting](#overwriting)).
2. The items that change go to the log as one record: keys, new values, and what to remove. The record ends with a checksum over itself and the one before.
3. The nodes in memory take the change.
4. Later, at a **checkpoint**, changed nodes are written to free blocks, then a new superblock. What the log held before that is free.

`fsync` waits for the second step and one flush. Data and record go to the disk at the same time. The record holds the checksums of the data, so after a power cut a record whose data did not make it is recognized and is where the log ends. ext4 writes the data, waits, writes whole blocks of metadata to its journal, waits, flushes, and writes a commit block that is durable on its own (FUA) or flushed as well. Later it writes the same blocks of metadata once more to their place.

A checkpoint runs when the log is a third full, after 30 seconds, or when a program asks for it with `syncfs`. A log record of a new small file takes about 400 bytes, so a log of 256 MiB holds half a million of them.

### Overwriting

Copy on write is what makes such filesystems slow for databases: a page that is overwritten moves, the file falls into pieces, and each page written drags the path to it along. Cairn writes new data to new places only where that costs nothing:

- A write that covers a whole extent, or at least 64 KiB, goes to new blocks.
- A smaller overwrite goes to the log with its data. At the checkpoint the last version of each page goes to where the page was. A power cut in the middle of that does no harm, as the log still has it.
- If the old blocks are shared with another file or belong to a snapshot, the page goes to new blocks at the checkpoint.

So a file that is overwritten at random keeps its shape, a page that changes ten times between two checkpoints is written once to its place, and a write of up to 1 MiB is atomic. A database that knows that (`statx` says so with `STATX_WRITE_ATOMIC`) can stop writing page images to its own log. PostgreSQL calls that `full_page_writes = off`. The price is that such a page is written twice, once in a row with everything else.

### Free space

Each group has a list of free extents, kept as a base and the changes since, in blocks of its own outside the tree; otherwise a change of the tree would change the list which would change the tree. Blocks that a checkpoint sets free can be used once the next superblock is on the disk.

A removal needs room for new nodes. The volume keeps back what its log could need at worst, and says so in `statfs`, so that a full disk can always be emptied.

### Sharing

`FICLONE` and `FICLONERANGE` give a second file the same extents. The `SHARED` items count users, and only of ranges with more than one, so files that share nothing pay nothing.

A snapshot keeps an old root. Every extent and node has the generation it was made in, so when something is let go of, one comparison says whether the last snapshot still has it; if so, it goes on that snapshot's list of the dead instead of the free list. Taking a snapshot costs a superblock, and deleting one costs its list. This is how ZFS does it, and it needs no counts on nodes.

## Digests

The checksum of every block is CRC-32C, for which both architectures have an instruction: one core checks 24.5 GB/s of 4 KiB blocks on a Ryzen 7 5800U and 26 GB/s on an Apple M6, about 170 ns for a block that takes microseconds to read from an NVMe disk. It finds damage and nothing more.

For the question of what a file contains, Cairn uses BLAKE3, which is a tree by itself: the hash of a file is made from the hashes of its parts. Whoever asks for the digest of a file gets what `b3sum` would print. The digests of its 64 KiB parts are kept as items, with 32 bytes each, and a change of a part removes its digest. The next question hashes those parts alone. Files that nobody asks about cost nothing.

The digest of a part depends on its place in the file, which is how BLAKE3 works. A clone of a whole file takes the digests along. A range that is cloned to another offset has to be hashed there.

A program asks with one `ioctl`, for parts and for the whole, and may say that it wants only what is known without reading. The extended attribute `system.blake3` gives the whole one as text, so that tools which know nothing of Cairn can use it.

## Changes

`generation` counts checkpoints and log records in one number, and each inode and extent has the one it was last changed in. Two questions build on it:

- *Which ranges of this file are newer than g?* walks the extents of the file and skips nodes older than g.
- *Which objects of this volume are newer than g?* does so for the tree and gives object numbers, with their names from the `PARENT` items. A removal shows as a change of the directory.

With a snapshot of g, both trees can be walked side by side, and the answer has what was removed as well.

## Patches

`patch(fd, ranges, length, generation)` writes many ranges and the new length with one record in the log. With a generation it does so only if the file has not changed since, so a program can compute a patch without holding a lock.

Programs written for Linux get there by its own calls: clone a file, write to the clone, and swap the two with `XFS_IOC_EXCHANGE_RANGE`, which Cairn implements.

### Moving bytes

An insertion into the middle of a file moves everything behind it, unless extents can start at any byte. An extent has a field for how many bytes of its first block to skip, which is what `FALLOC_FL_INSERT_RANGE` with any offset needs. What it costs is paid by reads: each page of the moved part is put together from two blocks. Whether it is worth that is to be measured with files that tools really insert into, and it comes last.

## Compression

Extents of up to 128 KiB are compressed with zstd when a file is written back, if that saves a block. A checksum covers the compressed bytes. Parts of a file that are overwritten in small pieces are stored plain from then on, with a checksum for each 4 KiB, so a database never unpacks 128 KiB for a page.

On the same sample, with each file cut into groups and each group rounded up to 4 KiB blocks, the files take this share of the 2.73 GB they take plain:

| | 16 KiB | 64 KiB | 128 KiB | 256 KiB |
| --- | --- | --- | --- | --- |
| lz4 | 0.68 | 0.61 | 0.59 | 0.59 |
| zstd, level 1 | 0.60 | 0.52 | 0.51 | 0.50 |
| zstd, level 3 | 0.60 | 0.52 | 0.50 | 0.49 |

zstd at level 1 in groups of 128 KiB halves the store. A higher level or larger groups win one more point each; a read of one page then unpacks more. What reading compressed extents costs is still to be measured.

## What it costs

| | ext4 | Cairn |
| --- | --- | --- |
| New file of 1 KiB, made durable | 3.16 writes, 40,505 bytes and 2.11 flushes per file | one 4 KiB log write and one flush per file, then its share of a node at checkpoint |
| Append of 4 KiB, made durable | 3.04 writes, 26,164 bytes and 2.03 flushes per append | two 4 KiB writes, data and log, and one flush |
| Overwrite of 8 KiB in 1 GiB, durable every eighth | 8,192 bytes per overwrite, 8,194 including the final sync | 8,704 bytes in the log per overwrite, 16,761 including the checkpoint |
| Cold read of a small file whose directory is known | inode block, data block | one node, which its neighbours share |
| Digest of a file of 1 GiB with one changed page | read 1 GiB | read 64 KiB |

The first three rows are averages from the [prototype](#the-prototype). A durability barrier rounds the tail of the log up to a whole block. Cold reads and digests remain estimates.

## Keeping it right

- The `cairn` crate has no `unsafe` code, no locks and no clock, and asks for blocks through a trait, like the `ext4` crate. The prototype uses a file or a simulated disk. A kernel implementation would use the disk's page cache.
- A simulated disk keeps writes in any order between flushes, tears them at any sector, and cuts the power after each one. Every state it can leave has to mount, and hold every change that was made durable and none in part.
- Bytes are flipped at random in every block of a volume: reads either give the right data or an error.
- A fuzzer feeds the parsers of nodes, log records and superblocks.
- The checker is a program of its own that shares the description of the format and no code. It rebuilds free space, counts and digests from the items and compares.
- A model in memory takes the same operations at random and has to agree.

## The prototype

**Keep Cairn out of the kernel.** A durable 1 KiB file takes a single write. A 4 KiB append takes two, more than half the ext4 count. All 10,000 database updates fit in the log, but writing the pages back takes the total just over twice the bytes ext4 writes. CPU time alone rules out the prototype.

Cairn goes into the kernel if

- durable small writes take at most half of ext4's writes and one flush,
- the database load writes no more than twice what ext4 writes and takes no longer,
- an operation costs less than 3 µs of CPU time, and
- removing a store path costs no more than making it.

If the second does not hold, Cairn stays a filesystem for stores, which needs none of it.

### Results against the four criteria

1. **Durable small writes fail for appends.** For each file Cairn issues one write and one flush, 31.6 % of ext4's writes. The directory adds one flush at the end. For each append it issues two writes and one flush, 65.8 % of ext4's writes. Pooling the two gives 30,000 writes against 62,034 (48.4 %), which hides the difference.
2. **The database passes through the last `fdatasync` and fails on bytes with writeback included.** Through the last barrier Cairn writes 1.0625 times the bytes and takes 118.376 ms against 385.653 ms. Including the final checkpoint it takes 329.301 ms against 385.964 ms and writes 167,612,416 bytes against 81,936,384. That is 2.046 times as much, 3,739,648 bytes over the limit.
3. **CPU time fails.** An append costs 25.933 µs and a small file 13.796 µs. Only removal falls below 3 µs among the five loads.
4. **Store removal passes.** Removing just the store path through a checkpoint takes 2.083 ms and 1.998 ms of CPU against 24.139 and 22.153 ms to unpack it. It costs 5 writes and 344,064 bytes against 1,187 and 51,867,648, with two flushes each.

### How to repeat it

Run `nix develop -c cargo xtask bench cairn --arch aarch64 --rounds 3`. These are medians by column on an Apple M6, with three fresh host files for Cairn and three boots per Linux filesystem. Linux 7.3.9 runs under QEMU with HVF, four CPUs and 2 GiB of memory. Its only disk is a fresh 2 GiB virtio-blk device. The flake supplies e2fsprogs 1.47.4, xfsprogs 7.2.1 and btrfs-progs 7.3. Each formats the disk with its defaults. The [test instructions](testing.md#cairn) describe the logs and the power cuts.

The two programs run the same Rust functions in `userspace/tests/cairn-loads`. Each table counts one operation per entry, append or overwrite, including the stated barriers in the time. Linux counts the differences in writes completed, sectors written times 512 and flushes completed in `/sys/block/vda/stat`. Cairn counts each call to write contiguous blocks and each POSIX `fsync` on its backing file. These are file barriers on macOS. They do not establish that a physical device survived power loss.

Wall time includes waiting. CPU time is the calling process's user and system time. Linux also spends CPU in kernel workers and QEMU, outside that clock. Cairn runs directly on the host and pays for the host filesystem. These timings cannot predict the speed of Cairn in the kernel. Runs varied, especially on Linux. The database with writeback took 318–350 ms on Cairn and 367–901 ms on ext4. A separate run to check the combined totals reversed that order (395 ms against 372 ms) with the same byte counts. Outside the timings the host mounts the file anew, compares every name, kind, executable bit, symlink target and byte, and checks for extra entries.

The prototype keeps the leaves in memory, splits them by byte count and packs the upper levels of the 16 KiB B+ tree at each checkpoint. A group has a bitmap for each superblock. The 256 MiB ring holds records chained by CRC-32C, one per batch of changes through a barrier. A checkpoint runs at one third full or on request. Files below 4 KiB and symlink targets are inline. New extents hold up to 1 MiB each. The prototype has no background writeback, sparse files, full-volume reserve, compression or sharing.

### Unpack a store path

The flake's `aarch64-linux.vim.out`, `/nix/store/m30vkipq8lhrmhrq2f5vmym58kqc3wj6-vim-9.2.1252`, has 2,464 files, 106 symlinks and 242 directories counting the root. Both programs decode the same NAR before timing the creation of its 2,812 entries and a volume sync.

| Filesystem | Writes | Bytes written | Flushes | Wall ms | CPU ms | CPU µs/op |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ext4 | 183 | 55,382,016 | 4 | 32.071 | 14.412 | 5.125 |
| XFS | 231 | 52,901,888 | 3 | 42.476 | 16.050 | 5.708 |
| btrfs | 1,606 | 53,063,680 | 2 | 285.158 | 29.525 | 10.500 |
| Cairn | 1,187 | 51,867,648 | 2 | 24.139 | 22.153 | 7.878 |

### Small durable files

Create 10,000 numbered 1 KiB files in one directory. Call `fsync` on each file and once on the directory. The log holds the contents and the name together.

| Filesystem | Writes | Bytes written | Flushes | Wall ms | CPU ms | CPU µs/op |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ext4 | 31,649 | 405,049,344 | 21,085 | 4,003.960 | 288.321 | 28.832 |
| XFS | 20,240 | 259,888,128 | 20,003 | 1,975.934 | 213.677 | 21.368 |
| btrfs | 86,904 | 1,136,869,376 | 20,012 | 3,473.666 | 613.943 | 61.394 |
| Cairn | 10,000 | 40,960,000 | 10,001 | 257.442 | 137.961 | 13.796 |

### Durable appends

Append 4 KiB to one file 10,000 times, each followed by `fdatasync`. Each generated buffer starts with its sequence number in little endian. The remaining bytes repeat its low byte.

| Filesystem | Writes | Bytes written | Flushes | Wall ms | CPU ms | CPU µs/op |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ext4 | 30,385 | 261,640,192 | 20,251 | 2,964.654 | 143.649 | 14.365 |
| XFS | 20,062 | 93,340,160 | 20,000 | 1,629.282 | 92.066 | 9.207 |
| btrfs | 117,813 | 1,520,279,552 | 20,018 | 5,233.792 | 889.149 | 88.915 |
| Cairn | 20,000 | 81,920,000 | 10,000 | 565.221 | 259.325 | 25.933 |

### Database

Write 1 GiB in 1 MiB chunks and sync the volume before timing 10,000 overwrites of 8 KiB. Choose pages with replacement by the low 17 bits of xorshift64 (left 13, right 7, left 17), seeded with `0xca17202601234567`. Call `fdatasync` every eighth write.

The first four rows end at the last `fdatasync`. The next four include a volume sync before removal can discard the dirty pages. They sum both intervals within each run before taking medians. The last four show setup separately, per 1 MiB chunk. The host checks the full GiB both before and after the checkpoint.

| Filesystem | Writes | Bytes written | Flushes | Wall ms | CPU ms | CPU µs/op |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ext4 | 11,250 | 81,920,000 | 1,250 | 385.653 | 92.094 | 9.209 |
| XFS | 11,250 | 81,920,000 | 1,250 | 294.211 | 23.446 | 2.345 |
| btrfs | 26,398 | 454,844,416 | 2,504 | 859.098 | 254.361 | 25.436 |
| Cairn | 1,250 | 87,040,000 | 1,250 | 118.376 | 86.710 | 8.671 |
| ext4, with writeback | 11,253 | 81,936,384 | 1,252 | 385.964 | 92.123 | 9.212 |
| XFS, with writeback | 11,251 | 81,926,144 | 1,252 | 294.452 | 23.486 | 2.349 |
| btrfs, with writeback | 26,864 | 462,454,784 | 2,506 | 875.192 | 262.203 | 26.220 |
| Cairn, with writeback | 10,231 | 167,612,416 | 1,253 | 329.301 | 188.848 | 18.885 |
| ext4, setup | 268 | 1,073,909,760 | 4 | 659.151 | 128.842 | 125.823 |
| XFS, setup | 259 | 1,073,757,696 | 2 | 554.622 | 111.037 | 108.435 |
| btrfs, setup | 573 | 1,078,763,520 | 2 | 783.410 | 331.929 | 324.150 |
| Cairn, setup | 2,475 | 1,098,645,504 | 2 | 478.790 | 322.736 | 315.172 |

The 10,000 writes touch 9,589 different pages. The log takes 87,040,000 bytes. The checkpoint writes 78,553,088 bytes of data in place and 2,019,328 bytes of metadata. Its 8,981 requests and three flushes take a median 207.026 ms.

### Removal

Remove all 12,815 entries and sync the volume. For the store criterion, unpack the same NAR again, sync, then measure removal of those 2,812 entries alone through another volume sync.

| Filesystem | Writes | Bytes written | Flushes | Wall ms | CPU ms | CPU µs/op |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ext4 | 14 | 6,725,632 | 2 | 48.789 | 45.331 | 3.537 |
| XFS | 104 | 3,401,216 | 3 | 85.783 | 28.674 | 2.238 |
| btrfs | 29 | 434,176 | 2 | 186.673 | 169.531 | 13.229 |
| Cairn | 5 | 1,691,648 | 2 | 8.323 | 7.941 | 0.620 |
| ext4, store alone | 8 | 1,511,424 | 2 | 9.052 | 8.093 | 2.878 |
| XFS, store alone | 38 | 1,553,920 | 6 | 19.617 | 7.057 | 2.510 |
| btrfs, store alone | 27 | 401,408 | 2 | 15.193 | 14.429 | 5.131 |
| Cairn, store alone | 5 | 344,064 | 2 | 2.083 | 1.998 | 0.711 |

## Stages

1. The prototype and its numbers in this document.
2. The crate: format, log, checkpoints, allocator, checker, simulator. No compression, no sharing.
3. The kernel: mount, page cache, `fsync`, a NixOS system with its store on it, `crash` and `fsbench` beside ext4.
4. Compression, clones, snapshots.
5. Digests, changes, patches, with a program that uses each.
6. Extents that start at any byte, if the numbers are for it.
