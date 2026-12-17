# Cairn

Cairn is the design of a filesystem of Epitaph's own. None of it is built. This document says what it is for, how it works and why, what was measured, and what a prototype has to show before kernel code is written. ext4 stays the default.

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
| New file of 1 KiB, made durable | three waits, a flush and a FUA write; inode, directory, two bitmaps, group descriptor and data block, all but the last twice | one wait and a flush; one record of about 1.5 KiB, and later its share of a node |
| Append of 4 KiB, made durable | three waits, a flush and a FUA write; data, inode twice | one wait and a flush; data and a record of 300 bytes |
| Overwrite of 8 KiB in a file of 10 GiB, made durable | 1 write in place, and the inode's times once a second | one record of 8.3 KiB, and later once in place |
| Cold read of a small file whose directory is known | inode block, data block | one node, which its neighbours share |
| Digest of a file of 1 GiB with one changed page | read 1 GiB | read 64 KiB |

These are claims. The [prototype](#the-prototype) has to make them numbers.

## Keeping it right

- The `cairn` crate has no `unsafe` code, no locks and no clock, and asks for blocks through a trait, like the `ext4` crate. The kernel gives it the disk's page cache, host tests a vector.
- A simulated disk keeps writes in any order between flushes, tears them at any sector, and cuts the power after each one. Every state it can leave has to mount, and hold every change that was made durable and none in part.
- Bytes are flipped at random in every block of a volume: reads either give the right data or an error.
- A fuzzer feeds the parsers of nodes, log records and superblocks.
- The checker is a program of its own that shares the description of the format and no code. It rebuilds free space, counts and digests from the items and compares.
- A model in memory takes the same operations at random and has to agree.

## The prototype

A host program with the tree, the log and the allocator over a file, and nothing of the kernel. It runs five loads: unpack a store path, create and make durable 10,000 small files, append and make durable, overwrite 8 KiB pages at random with a durable write every eighth, and remove everything. It counts writes, bytes and flushes, and time spent on a CPU. The same loads run on Linux 7.3 in a virtual machine on ext4, XFS and btrfs, counted by `/sys/block/*/stat`.

Cairn goes into the kernel if

- durable small writes take at most half of ext4's writes and one flush,
- the database load writes no more than twice what ext4 writes and takes no longer,
- an operation costs less than 3 µs of CPU time, and
- removing a store path costs no more than making it.

If the second does not hold, Cairn stays a filesystem for stores, which needs none of it.

## Stages

1. The prototype and its numbers in this document.
2. The crate: format, log, checkpoints, allocator, checker, simulator. No compression, no sharing.
3. The kernel: mount, page cache, `fsync`, a NixOS system with its store on it, `crash` and `fsbench` beside ext4.
4. Compression, clones, snapshots.
5. Digests, changes, patches, with a program that uses each.
6. Extents that start at any byte, if the numbers are for it.
