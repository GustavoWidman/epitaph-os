# Cairn

Cairn is a design for a filesystem of Epitaph's own. The [host prototype](#the-prototype) measures the tree, log and allocator. It meets all four targets on the three-run medians. The kernel uses ext4.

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

A checkpoint runs when the log is a third full, after 30 seconds, or when a program asks for it with `syncfs`. A 1 KiB file synced on its own takes three 512-byte sectors of log space, so about 58,000 fit before a 256 MiB log reaches that threshold.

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
| New file of 1 KiB, made durable | 3.17 writes, 40,563 bytes and 2.11 flushes per file | one 1,536-byte log write and one flush per file, then its share of a node at checkpoint |
| Append of 4 KiB, made durable | 3.04 writes, 26,164 bytes and 2.03 flushes per append | one 4,608-byte log write and one flush, then 4 KiB and a share of metadata at checkpoint |
| Overwrite of 8 KiB in 1 GiB, durable every eighth | 8,192 bytes per overwrite, 8,194 including the final sync | 8,256 bytes in the log per overwrite, 16,313 including the checkpoint |
| Cold read of a small file whose directory is known | inode block, data block | one node, which its neighbours share |
| Digest of a file of 1 GiB with one changed page | read 1 GiB | read 64 KiB |

The first three rows are averages from the [prototype](#the-prototype). A durability barrier rounds the tail of the log up to a whole 512-byte sector. Cold reads and digests remain estimates.

## Keeping it right

- The `cairn` crate has no `unsafe` code, no locks and no clock, and asks for blocks through a trait, like the `ext4` crate. The prototype uses a file or a simulated disk. A kernel implementation would use the disk's page cache.
- A simulated disk keeps writes in any order between flushes, tears them at any sector, and cuts the power after each one. Every state it can leave has to mount, and hold every change that was made durable and none in part.
- Bytes are flipped at random in every block of a volume: reads either give the right data or an error.
- A fuzzer feeds the parsers of nodes, log records and superblocks.
- The checker is a program of its own that shares the description of the format and no code. It rebuilds free space, counts and digests from the items and compares.
- A model in memory takes the same operations at random and has to agree.

## The prototype

**Proceed with Cairn.** All four criteria hold on the medians, including the database with writeback. The database result is close on bytes and uncertain on time. The next stage is the checker and simulator before kernel integration.

Cairn goes into the kernel if

- durable small writes take at most half of ext4's writes and one flush,
- the database load writes no more than twice what ext4 writes and takes no longer,
- an operation costs less than 3 µs of CPU time, and
- removing a store path costs no more than making it.

If the second does not hold, Cairn stays a filesystem for stores, which needs none of it.

### Results against the four criteria

1. **Durable small writes pass.** Each file and each append takes one write and one flush. The 10,000 files take 31.6 % of ext4's 31,651 writes, with one extra directory flush. The 10,000 appends take 32.9 % of ext4's 30,385 writes.
2. **The database passes on both medians.** Through the last `fdatasync` Cairn writes 82,560,000 bytes in 290.738 ms against 81,920,000 in 874.262 ms. Including writeback it writes 163,132,416 bytes against 81,936,384, or 1.991 times as much and 740,352 bytes below the limit. It takes 642.280 ms against 874.434 ms. The three totals in round order are 11,071, 642 and 426 ms for Cairn and 359, 874 and 883 ms for ext4. The ranges overlap and the order reverses in the first round. These runs establish no reliable speed advantage.
3. **CPU time passes.** On the vector, one store entry costs 2.872 µs, a small file 0.743 µs, an append 1.029 µs, an overwrite 1.744 µs (2.244 µs with writeback) and a removal 0.520 µs. The 1 MiB writes that prepare the database cost 72.157 µs each and are outside the five loads.
4. **Store removal passes.** Removing the store path through a checkpoint takes 1.679 ms against 20.874 ms to unpack it. CPU time on the vector is 1.670 ms against 8.077 ms. Removal takes 4 writes and 86,016 bytes against 397 and 49,545,216, with two flushes each.

### How to repeat it

Run `nix develop -c cargo xtask bench cairn --arch aarch64 --rounds 3`. These are medians by column on an Apple M6, with three runs of Cairn on each backing device and three boots per Linux filesystem. Linux 7.3.9 runs under QEMU with HVF, four CPUs and 2 GiB of memory. Its only disk is a fresh 2 GiB virtio-blk device. The flake supplies e2fsprogs 1.47.4, xfsprogs 7.2.1 and btrfs-progs 7.3. Each formats the disk with its defaults. The [test instructions](testing.md#cairn) describe the logs and the power cuts.

Both programs run the same Rust functions in `userspace/tests/cairn-loads`. Each table counts one operation per entry, append or overwrite, including the stated barriers in the time. Linux reads completed requests and sectors written from `/sys/block/vda/stat`, with 512 bytes per sector. Cairn counts each call to the device. Requests per operation include reads, writes and flushes. Verification and NAR decoding are outside the timings. After each load the host mounts the device afresh and compares every name, kind, executable bit, symlink target and byte. It also checks for extra entries.

Wall time for Cairn comes from a fresh 2 GiB file and POSIX `fsync` on macOS. These barriers do not establish that a physical device survived power loss. CPU time is process user plus system time. On Linux this leaves out kernel workers and QEMU. The file-backed host process pays for the host filesystem.

For the CPU criterion the same single thread runs Cairn on a 2 GiB vector touched before timing. Its clock includes generating the inputs, copying bytes to memory and counting requests. A kernel would also pay to hand each request to the block layer and the device. The vector has no such cost and its flush only increments a counter. Its wall time does not measure durability.

A separate run of the vector example under macOS `sample` at 1 ms intervals shows time going to CRC-32C, copies, tree lookups and updates, and allocation. Sampling spans verification too, so the counts include reading and comparing the two GiB checked around database writeback. The host uses hardware CRC-32C where available. The checksum of the record covers the data it carries, and each file block has its own checksum for later reads. Changing those checksums edits the resident extent in place. The log and the page cache share a run of data until a barrier needs a contiguous buffer.

The prototype keeps the leaves in memory, splits them by byte count and packs the upper levels of the 16 KiB B+ tree at each checkpoint. A group has a bitmap for each superblock. The 256 MiB ring holds records chained by CRC-32C, one per batch of changes through a file barrier. A record that crosses the end of the ring takes two requests. This format requires a device that accepts 512-byte writes. A device with 4 KiB logical sectors would need to round each record up to 4 KiB.

Files below 4 KiB and symlink targets are inline. For writes below 64 KiB to new blocks, Cairn reserves the blocks and keeps the bytes in memory with the pending changes. A file barrier writes them together. Replay recovers the reservation and bytes from the record alone. A read sees the latest version of each block. A checkpoint writes adjacent blocks together, even across records. It can commit fresh blocks directly through the new root. Before overwriting existing blocks in place it writes and flushes the log that can repair them. Checkpoints run at one third full or on request. New extents hold up to 1 MiB each. The prototype has no background writeback, sparse files, full-volume reserve, compression or sharing.

### Unpack a store path

The flake's `aarch64-linux.vim.out`, `/nix/store/m30vkipq8lhrmhrq2f5vmym58kqc3wj6-vim-9.2.1252`, has 2,464 files, 106 symlinks and 242 directories counting the root. Both programs decode the same NAR before timing the creation of its 2,812 entries and a volume sync.

| Filesystem | Writes | Bytes written | Flushes | Requests/op | Wall ms | CPU ms | CPU µs/op |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| ext4 | 182 | 55,394,304 | 4 | 0.0686 | 47.764 | 22.985 | 8.174 |
| XFS | 232 | 52,900,864 | 3 | 0.0928 | 592.490 | 12.599 | 4.480 |
| btrfs | 1,608 | 53,293,056 | 2 | 0.5725 | 410.642 | 33.159 | 11.792 |
| Cairn, file | 397 | 49,545,216 | 2 | 0.1419 | 20.874 | 12.987 | 4.618 |
| Cairn, vector | 397 | 49,545,216 | 2 | 0.1419 | 8.081 | 8.077 | 2.872 |

### Small durable files

Create 10,000 numbered 1 KiB files in one directory. Call `fsync` on each file and once on the directory. The log holds the contents and the name together. The final directory flush adds no write.

| Filesystem | Writes | Bytes written | Flushes | Requests/op | Wall ms | CPU ms | CPU µs/op |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| ext4 | 31,651 | 405,626,880 | 21,087 | 5.2738 | 11,474.197 | 226.352 | 22.635 |
| XFS | 20,237 | 259,640,832 | 20,003 | 4.0240 | 7,906.645 | 207.169 | 20.717 |
| btrfs | 86,918 | 1,137,098,752 | 20,012 | 10.6930 | 3,544.696 | 456.340 | 45.634 |
| Cairn, file | 10,000 | 15,360,000 | 10,001 | 2.0001 | 513.726 | 105.282 | 10.528 |
| Cairn, vector | 10,000 | 15,360,000 | 10,001 | 2.0001 | 7.465 | 7.427 | 0.743 |

### Durable appends

Append 4 KiB to one file 10,000 times, each followed by `fdatasync`. Each generated buffer starts with its sequence number in little endian. The remaining bytes repeat its low byte. Each append after the first has 4,096 bytes of data, 84 bytes of framing and metadata, and 428 bytes of sector padding. The first also records the new name and removes the empty inline item. It still fits in nine sectors. The following database setup ends with a volume sync that writes the appended 40,960,000 bytes to their reserved blocks and checkpoints both durable loads.

| Filesystem | Writes | Bytes written | Flushes | Requests/op | Wall ms | CPU ms | CPU µs/op |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| ext4 | 30,385 | 261,636,096 | 20,253 | 5.0638 | 2,710.826 | 108.904 | 10.890 |
| XFS | 20,061 | 93,327,872 | 20,000 | 4.0061 | 2,089.626 | 108.474 | 10.847 |
| btrfs | 117,823 | 1,520,443,392 | 20,018 | 13.7841 | 3,434.659 | 580.921 | 58.092 |
| Cairn, file | 10,000 | 46,080,000 | 10,000 | 2.0000 | 702.205 | 147.199 | 14.720 |
| Cairn, vector | 10,000 | 46,080,000 | 10,000 | 2.0000 | 10.338 | 10.292 | 1.029 |

### Database

Write 1 GiB in 1 MiB chunks and sync the volume before timing 10,000 overwrites of 8 KiB. Choose pages with replacement by the low 17 bits of xorshift64 (left 13, right 7, left 17), seeded with `0xca17202601234567`. Call `fdatasync` every eighth write.

The first five rows end at the last `fdatasync`. The next five include a volume sync before removal can discard the dirty pages. They sum both intervals within each run before taking medians. The last five show setup separately, per 1 MiB chunk. The host checks the full GiB both before and after the checkpoint.

| Filesystem | Writes | Bytes written | Flushes | Requests/op | Wall ms | CPU ms | CPU µs/op |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| ext4 | 11,250 | 81,920,000 | 1,250 | 1.2500 | 874.262 | 74.580 | 7.458 |
| XFS | 11,250 | 81,920,000 | 1,250 | 1.2500 | 371.332 | 37.383 | 3.738 |
| btrfs | 26,707 | 458,055,680 | 2,504 | 2.9211 | 659.622 | 168.146 | 16.815 |
| Cairn, file | 1,250 | 82,560,000 | 1,250 | 0.2500 | 290.738 | 59.007 | 5.901 |
| Cairn, vector | 1,250 | 82,560,000 | 1,250 | 0.2500 | 17.445 | 17.444 | 1.744 |
| ext4, with writeback | 11,253 | 81,936,384 | 1,252 | 1.2505 | 874.434 | 74.609 | 7.461 |
| XFS, with writeback | 11,251 | 81,922,560 | 1,252 | 1.2503 | 371.429 | 37.418 | 3.742 |
| btrfs, with writeback | 27,175 | 465,600,512 | 2,506 | 2.9681 | 671.643 | 173.860 | 17.386 |
| Cairn, file, with writeback | 10,231 | 163,132,416 | 1,253 | 1.1484 | 642.280 | 136.602 | 13.660 |
| Cairn, vector, with writeback | 10,231 | 163,132,416 | 1,253 | 1.1484 | 22.475 | 22.436 | 2.244 |
| ext4, setup | 268 | 1,073,909,760 | 4 | 0.2656 | 1,224.038 | 120.873 | 118.040 |
| XFS, setup | 259 | 1,073,755,648 | 2 | 0.2549 | 1,530.242 | 124.675 | 121.753 |
| btrfs, setup | 571 | 1,078,829,056 | 2 | 0.5625 | 1,435.393 | 124.133 | 121.224 |
| Cairn, file, setup | 2,476 | 1,138,479,104 | 2 | 2.4199 | 1,463.834 | 169.318 | 165.350 |
| Cairn, vector, setup | 2,476 | 1,138,479,104 | 2 | 2.4199 | 73.992 | 73.889 | 72.157 |

Eight overwrites put 65,536 data bytes in one record. Each overwrite has a 21-byte key and length for the run and a 39-byte inode change. With 20 bytes for the length, generation and checksum chain, the overhead is 500 bytes. Rounding the record to 512-byte sectors adds 12 bytes, for 66,048 bytes per batch or 8,256 per overwrite. Rounding to a 4 KiB block instead would add 3,596 bytes, giving 8,704 per overwrite and costing another 4,480,000 bytes across 1,250 barriers.

The 10,000 writes touch 9,589 different pages. The log takes 82,560,000 bytes. The checkpoint writes 78,553,088 bytes of data in place and 2,019,328 bytes of metadata. Its 8,981 writes and three flushes take a median 351.542 ms on the backing file.

### Removal

Remove all 12,815 entries and sync the volume. For the store criterion, unpack the same NAR again, sync, then measure removal of those 2,812 entries alone through another volume sync.

| Filesystem | Writes | Bytes written | Flushes | Requests/op | Wall ms | CPU ms | CPU µs/op |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| ext4 | 14 | 6,725,632 | 2 | 0.0012 | 44.008 | 40.893 | 3.191 |
| XFS | 104 | 3,389,440 | 3 | 0.0083 | 92.180 | 34.098 | 2.661 |
| btrfs | 31 | 466,944 | 2 | 0.0051 | 128.637 | 117.874 | 9.198 |
| Cairn, file | 4 | 86,016 | 2 | 0.0005 | 8.792 | 8.655 | 0.675 |
| Cairn, vector | 4 | 86,016 | 2 | 0.0005 | 6.672 | 6.669 | 0.520 |
| ext4, store alone | 9 | 1,527,808 | 2 | 0.0039 | 8.491 | 7.558 | 2.688 |
| XFS, store alone | 24 | 768,000 | 3 | 0.0096 | 27.459 | 7.019 | 2.496 |
| btrfs, store alone | 27 | 401,408 | 2 | 0.0103 | 10.178 | 9.353 | 3.326 |
| Cairn, file, store alone | 4 | 86,016 | 2 | 0.0021 | 1.679 | 1.572 | 0.559 |
| Cairn, vector, store alone | 4 | 86,016 | 2 | 0.0021 | 1.677 | 1.670 | 0.594 |

## Stages

1. The prototype and its numbers in this document.
2. The crate: format, log, checkpoints, allocator, checker, simulator. No compression, no sharing.
3. The kernel: mount, page cache, `fsync`, a NixOS system with its store on it, `crash` and `fsbench` beside ext4.
4. Compression, clones, snapshots.
5. Digests, changes, patches, with a program that uses each.
6. Extents that start at any byte, if the numbers are for it.
