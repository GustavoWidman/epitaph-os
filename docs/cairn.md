# Cairn

Cairn is a design for a filesystem of Epitaph's own. The [host prototype](#the-prototype) measures the tree, log and allocator. Its results support the store workload. Database write amplification depends on the logical sector size, and kernel CPU cost remains unmeasured. The kernel [mounts it](architecture.md#cairn) beside ext4.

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
| object, `PARENT`, hash | a directory that the object is in, and its name there |
| object, `NAME`, hash | an entry of a directory: name, object, kind |
| object, `ATTRIBUTE`, hash | an extended attribute |
| 0, `ORPHAN`, object | an object without a name that was in use, or a file on its way to a smaller size |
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

A checkpoint runs when the log is a third full, when changes take much memory, or after 30 seconds. The kernel begins one before the log is that full, so that changes need not wait for it. One that finds no memory for its copies of bitmaps is put off before it changes anything. The log goes on, and only once it is a third full do changes fail until there is memory. A 1 KiB file synced on its own takes three 512-byte sectors of log space, so about 58,000 fit before a 256 MiB log reaches that threshold.

### Overwriting

Copy on write is what makes such filesystems slow for databases: a page that is overwritten moves, the file falls into pieces, and each page written drags the path to it along. Cairn writes new data to new places only where that costs nothing:

- A write that covers a whole extent, or at least 64 KiB, goes to new blocks.
- A smaller overwrite goes to the log with its data. At the checkpoint the last version of each page goes to where the page was. A power cut in the middle of that does no harm, as the log still has it. So it may also go there earlier, once a flush has made its record durable. A checkpoint comes first if a large write put those blocks in new places since the last one: a replay compares them with the checksums of that write, so they have to stay as they are until then.
- If the old blocks are shared with another file or belong to a snapshot, the page goes to new blocks at the checkpoint.

So a file that is overwritten at random keeps its shape, a page that changes ten times between two checkpoints is written once to its place, and what goes to the volume in one call, up to 1 MiB, is there whole after a power cut or not at all. Programs get that for writes with `O_DIRECT` of 4 KiB to 64 KiB whose length is a power of two and whose offset is a multiple of it: `statx` says so with `STATX_WRITE_ATOMIC`, and `RWF_ATOMIC` has the kernel refuse any other. A database that writes its pages that way can stop writing them twice, as InnoDB does with its doublewrite buffer. **Writes to the page cache are not atomic.** A writeback takes whatever pages are dirty, also in the middle of a write. A database that writes through the page cache, as PostgreSQL does, has to go on writing page images to its own log (`full_page_writes`). The price is that such a page is written twice, once in a row with everything else.

### Free space

Each group has a list of free extents, kept as a base and the changes since, in blocks of its own outside the tree; otherwise a change of the tree would change the list which would change the tree. Blocks that a checkpoint sets free can be used once the next superblock is on the disk.

A removal needs room for new nodes, four blocks in a row for each. So nodes start at multiples of four blocks, and the volume counts the places that are left for them. Data may use any block but not the last such places: as many as the next checkpoint could write, plus eight. Those do for the leaves of one removal, or of one overwrite of up to 1 MiB, and the checkpoint after it gives them back. `statfs` leaves these out of what is available.

Whatever can add an item, or bytes to one, leaves the places for a removal: a new name, also by a rename, an attribute, the hole that cuts an extent in two, and the rest of a file that a truncation moves from a block into the tree. An item makes one new leaf at most. A removal, a truncation and a change in place need only the places for the leaves that they touch, and the next checkpoint frees as many as it writes. So a full disk can always be emptied, however its free space is scattered.

Data that waits in memory can be promised its room. Storing it adds a leaf at most for each row of blocks that follow each other in a file, one for each 8 blocks, and those that the extents fill, of 37 bytes at most for a block. A new leaf always has room for 2,014 bytes before it splits again. Whatever else grows the tree finds only the room beyond that.

Data takes shorter runs when there is no long one, and an overwrite that finds no new blocks stays in its place.

A trim tells the disk which blocks are free: those that the bitmaps in memory have free. No durable root and no record of the log needs them, as blocks that a file or the tree gave up become free only with the checkpoint after that. While the disk discards a run, nobody else gets it. A checkpoint in the meantime saves it as free all the same, so a power cut leaves nothing behind. A change that finds too little room, or a checkpoint that needs places for nodes, waits for the disk and takes the runs back.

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

Programs written for Linux would get there by its own calls: clone a file, write to the clone, and swap the two with `XFS_IOC_EXCHANGE_RANGE`. Cairn clones files, but does not have that call.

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
| New file of 1 KiB, made durable | 3.16 writes, 37,353 bytes and 2.11 flushes per file | one 1,536-byte log write and one flush per file, then its share of a node at checkpoint |
| Append of 4 KiB, made durable | 3.04 writes, 26,166 bytes and 2.03 flushes per append | one 4,608-byte log write and one flush, then 4 KiB and a share of metadata at checkpoint |
| Overwrite of 8 KiB in 1 GiB, durable every eighth | 8,192 bytes per overwrite, 8,194 including the final sync | 8,256 bytes in the log per overwrite, 16,308 including the checkpoint |
| Cold read of a small file whose directory is known | inode block, data block | one node, which its neighbours share |
| Digest of a file of 1 GiB with one changed page | read 1 GiB | read 64 KiB |

The first three rows are averages from the [prototype](#the-prototype). A durability barrier rounds the tail of the log up to a whole 512-byte sector. Cold reads and digests remain estimates.

## The format

This section specifies version `CAIRN006`. Integers are unsigned, little endian, with widths in bits. Fields are consecutive without alignment. Checksums are CRC-32C (iSCSI, reflected polynomial 0x82f63b78, initial and final XOR 0xffffffff). Block and sector numbers start at zero. A block is 4,096 bytes and a sector 512 bytes.

### Checkpoint

Blocks 0 and 1 each contain a superblock, both the same unless something was cut off. All meaningful bytes fit in the first sector. Read both and use the greater generation. If one cannot be read or is not valid, use the other. Two of one generation have to be equal.

A checkpoint first flushes all that its root needs, writes one of the two superblocks and flushes it. Then it writes the other, which is durable with the next flush, whatever that is for. It begins with the one that is not known to be durable, so a power cut spoils at most one at a time. If that is the first of a new root, the volume has the root before, and nothing that this one needs has changed: blocks that the new root sets free are given to nobody before its superblock is durable, each bitmap page has two homes, and overwrites in place are repaired by the log. If it is the second, the first is good.

Files can change while the disk makes a checkpoint durable. Its nodes and bitmaps go to free places first, for which nobody has to wait. From then on changes follow the new root. Until its superblock is durable the disk still has the old one, so the blocks that the new one sets free stay taken, no record goes to the log, and data for a block in place of other data waits for a record after the new root. A change that finds no room without those blocks, or fills the log, waits for the end of the checkpoint. After a power cut in between, the volume has the old root with its log or the new one, and none of the changes since, which no `fsync` has reported as durable.

Without two of them, a sector that goes bad would take the volume along: the superblock before the last is no help then, as its blocks may have been used again.

| Byte | Width | Field |
| ---: | ---: | --- |
| 0 | 64 | ASCII `CAIRN006` |
| 8 | 64 | Positive checkpoint generation |
| 16 | 64 | Next unused object number, at least 2 |
| 24 | 32 | First log sector relative to sector 16, below 524,288 |
| 28 | 32 | Length of the volume in blocks, no more than the device has |
| 32 | 128 | Tree pointer |
| 48 | 64 | Free-space index link |
| 56 | 128 | UUID |
| 72 | 512 | Label, filled up with zeros |
| 136 | 128 | Secret of the hashes |
| 152 | 32 | Features, a bit each |
| 156 | 2,816 | Zero |
| 508 | 32 | Checksum of bytes 0 through 507 |

The rest of each superblock is zero.

A feature is something that a volume may use and that not every program that reads this version knows: a field in the bytes that are zero here, another kind of item, or another meaning of what is there. No feature has a bit yet. If a superblock with a good checksum has a bit that is not known, refuse the volume and say which one, whatever the other superblock has. A field in the zero bytes comes with a feature, as nobody else would keep it.

A block that begins with `CAIRN` and has other characters after it is a superblock of another version. There is no way from one version to another but to make the volume again.

A tree pointer is a block (32), checksum (32) of the whole four-block node and generation (64), positive and at most that of its parent. A map link is a block (32) and checksum (32) of one whole block.

### Allocation

Blocks 2 through 65,537 form the log. Groups start at block 65,538 and every 262,144 blocks thereafter. Ignore a final fragment of 18 blocks or fewer. The first group must hold at least 22 blocks. Blocks 0 through 17 relative to each group are reserved. Each node and data extent fits wholly within the remaining blocks of one group. A node starts at a multiple of four blocks from the start of its group.

For group g, bitmap page p (0 through 7) occupies either relative block 2p or 2p + 1. It describes group blocks 32,768p through 32,768p + 32,767, low bit first in each byte. A bit is one exactly for a free block. Reserved and out-of-range bits are zero. The checkpoint map accounts for the checkpoint tree and its file data, before replay.

Number bitmap pages in group order, including all eight for a short group. Pack their links into index pages of 512 links, zeroing unused bytes. Repeat with links to those pages until one page remains. Number the index pages consecutively from zero, bottom level first, left to right within each level. Index page i occupies relative block 16 or 17 of group i. The superblock holds the link to the last page. Each changed page switches homes at checkpoint.

### Tree and items

A node begins with level (8, 0 for leaves through 7) and used byte count (32, including these five bytes, at most 16,384). One or more entries exactly fill the used area. Only the first leaf of a tree with several may have none, which a reader accepts and Cairn does not write. The rest is zero. Keys are triples (object 64, tag 8, argument 64), strictly increasing in numeric tuple order. An internal entry is a key and tree pointer to the level below. The key is an inclusive lower bound, the next key an exclusive upper bound. The first bound equals the parent's lower bound and the last range inherits its upper bound. The root spans (0,0,0) through the end of key space. Leaf keys may start above their lower bound.

A leaf entry is a key, length (32, at most 4,096) and that many value bytes. Object numbers start at 1 (the root directory) and stay below the next unused number. Kinds are directory 0, regular file 1, symlink 2, character device 3, block device 4, FIFO 5 and socket 6.

| Tag | Argument | Value |
| --- | --- | --- |
| 1 INODE | 0 | 71 bytes, below |
| 2 NAME | Name hash and slot | Child object (64), kind (8), name bytes |
| 3 INLINE | 0 | Exactly the file bytes or symlink target |
| 4 EXTENT | Logical block number in the file | First physical block (32), birth generation (64), then one checksum (32) per consecutive block, 1 through 256 checksums |
| 5 PARENT | Hash of the value, and slot | Parent object (64), name bytes |
| 6 ATTRIBUTE | Hash of the attribute's name, and slot | Length of the name (8), name bytes, value bytes |
| 7 ORPHAN | Object | Empty, or a size (64) that the object is being truncated to. The key's object is 0 |

| Byte of INODE | Width | Field |
| ---: | ---: | --- |
| 0 | 8 | Kind |
| 1 | 16 | Permissions with set-user-ID, set-group-ID and sticky, at most 07777 |
| 3 | 32 | Flags of `FS_IOC_SETFLAGS` |
| 7 | 32 | User |
| 11 | 32 | Group |
| 15 | 32 | Device number as Linux encodes it, zero for all but device nodes |
| 19 | 32 | Links |
| 23 | 64 | Size in bytes, below 2⁶³ |
| 31 | 64 | Change generation |
| 39 | 64 | Access time |
| 47 | 64 | Modification time |
| 55 | 64 | Change time |
| 63 | 64 | Birth time |

Times are signed nanoseconds since 1970, which reach from 1677 to 2262.

The hash is SipHash-2-4 with the secret of the superblock as its key, random bits from when the volume was made. So nobody can find 128 names that share a hash with another and keep it out of a directory. An argument made of one holds its upper 55 bits in bits 7 through 61 and a slot in bits 0 through 6. Items whose hashes agree have different slots, and an item keeps its slot while it exists, though others may go. So the argument of a NAME item is the position of the name in its directory: `readdir` can go on from one after any change to the others, and it leaves two values of a file offset free for `.` and `..`.

Names contain 1 through 255 bytes, exclude slash and NUL and cannot be `.` or `..`. They are unique within a directory. Names of attributes contain 1 through 255 bytes, exclude NUL and are unique for their object. Every NAME item has a PARENT item of the child that names the same directory and name, and the other way round. A directory has no more than one link and one name, and one that is an orphan has nothing in it. The root has one link, no name and no PARENT item. The links of any other object are its names. An object other than the root has no names exactly if it is an orphan, and then it has an empty ORPHAN item. One with a size belongs to a regular file that has a name and is larger than that. The parent chain of every named object reaches the root. Only directories hold NAME items.

Symlinks and files below 4,096 bytes have one INLINE item, even when empty. Larger files have only extents, without overlaps, none of which reaches past the size rounded up to blocks. What no extent covers is a hole and reads as zeros. Unused bytes in the last block are zero and covered by its checksum. All other kinds have size zero and no content items. Generations cannot exceed the containing node or record generation. Only the root inode may have generation zero. An extent keeps its birth generation when sliced.

### Log and recovery

Start at the checkpoint's log sector with predecessor checksum zero. Records wrap at the end of the ring. Read at most one ring. Each starts on a sector boundary and contains length (32, including header and final checksum), generation (64, one greater than its predecessor or the checkpoint), predecessor checksum (32), a sequence of changes and a checksum (32) over everything from length through the last change. Bytes after the checksum to the sector boundary lie outside length and checksum and carry nothing. Old generations beyond the live prefix are stale. Once the log has gone round the ring, the live prefix can also end in the middle of an old record, whose bytes can look like anything. A torn record or missing direct data ends recovery before that record. Without a separate durable tail pointer a damaged last record and an interrupted write can look identical.

Each change has leaf entry framing. Length 0xffffffff deletes the key and carries no bytes. Tags 1 through 7 replace or delete ordinary items. The following operations carry values and apply in sequence.

| Tag | Key object, argument | Value and effect |
| --- | --- | --- |
| 8 NEW | File, logical block | EXTENT value for newly allocated blocks already written to the device. Verify all their checksums before accepting the record |
| 9 FREE | 0, physical block | Block count (32). Retire the run and discard any cached pages for it |
| 10 PAGE | File, logical block | One or more whole blocks within a single extent. Overlay them on the device bytes and replace their checksums |
| 11 LOGGED | File, logical block | Physical block (32) and 1 through 1,048,576 data bytes. Allocate, pad with zeros to whole blocks and derive the EXTENT with the record generation and checksums |

NEW and LOGGED claim free blocks. FREE makes blocks reusable only after the next checkpoint. Ordinary EXTENT edits can keep slices of existing allocations. Each complete record must leave the allocations and items in agreement. INODE changes raise the next object number past the object if needed. A record has the last version of an inode only, in the place of the first. Apply all changes in a record together. Check the final data through the overlay because a checkpoint may have written any subset of PAGE blocks in place before publishing its superblock.

### Orphans

An object whose last name goes while a program has it open gets an ORPHAN item with the same record, and so does a file made without a name (`O_TMPFILE`). Once nothing uses it, a record frees its blocks and items. After a crash the items say what is left to free. A mount for writing frees it, one for reading leaves the volume as it is.

A file whose extents are in more than 256 leaves, which is one of 4 GiB or more, becomes an orphan when it is removed, even if it is not in use. It loses the extents of up to 256 leaves with each record, from its end on, so neither memory nor the log has to take more than that at once, and others can change the volume in between. A large hole is made in the same steps.

A file that loses as much by a truncation becomes shorter in such steps. The record of each but the last gives it an ORPHAN item with the size that it is to have, and that of the last takes the item away. After a crash a mount for writing does the rest, and leaves the times of the file as the truncation set them. One for reading shows the size in between. A file that loses its last name meanwhile gets an empty item in the place of this one. If a step fails, as when a leaf cannot be read, the item goes and the file keeps the size it has: what is written to it later is none of the truncation's business.

### A volume at rest

After a checkpoint with nothing in the log, the disk has all of a volume that is mounted. Another program or kernel can go on with it there, given what tells the disk (the checksum of the superblock and its generation) and the numbers of the objects without a name that somebody has open. It reads what a mount reads and writes nothing, but does not free those objects. If the power goes before its first change, the next mount finds what it finds after an unmount, and frees them.

Somebody else who mounts the volume meanwhile and calls `fsync` leaves both superblocks as they are, and only a record in the log tells of it. So whoever goes on looks for one, and takes none of the disk if it is there. Who leaves the volume reads the superblocks, the bitmaps and the nodes above the leaves once more and compares them with what it knows, as it may have read them long ago, and nobody could go on without them. The leaves are not read: a damaged one costs what is in it, before and after.

## What Linux asks of a filesystem

| | Cairn |
| --- | --- |
| Owners, permissions, times with nanoseconds, creation time, file flags | in the inode |
| Hard links | any number, also within a directory |
| Symbolic links | up to 4,095 bytes, as on Linux |
| Device nodes, FIFOs, sockets | a kind each, and a device number |
| Extended attributes, access control lists | any number, each up to 4 KiB with its name |
| Stable positions in a directory | the key of a name |
| Sparse files, `FALLOC_FL_PUNCH_HOLE`, `SEEK_HOLE` | what no extent covers |
| Open files without a name | orphans |
| `renameat2` with exchange, no replacement and whiteouts | one record each |
| `statfs` | counters for blocks: those of files as they change, those of nodes as the last checkpoint wrote them. So a checkpoint can change what is free though no file changed. The number of objects has no limit |
| UUID and label | in the superblock |

What is missing:

- **Unwritten extents.** `fallocate` cannot promise blocks that have no data yet. The library functions that use it write zeros where a filesystem says so.
- **Attributes above 4 KiB.** Linux allows 64 KiB. ext4 has the limit of a block for all of a file's attributes together.
- **Disks with 4 KiB logical sectors.** The log needs sectors of 512 bytes.
- **Growing a volume.** A volume is as long as the device was when it was made, which its superblock says. On a longer device it stays that long, and on a shorter one it cannot be mounted.
- **A tree of more than some 40 times the memory.** A mount reads the levels above the leaves, and each leaf comes when somebody needs it. The leaves in memory [come and go](architecture.md#cairn), but some 100 bytes stay for each: where it is and its first key. No process or control group is charged for either. An empty file takes some 0.3 KiB of a leaf, one of 1,000 bytes 1.5 KiB and one of 4,000 bytes 5.5 KiB; a larger file needs its extents only, some 1.2 KiB for each 1 MiB in one piece. So what stays is 1 to 35 bytes for a file. For all volumes together it may take a quarter of memory. After that new names and data that grows a file fail with `ENOSPC`, while removals and overwrites work. A mount fails with `ENOMEM` once it would take half.
- **Quotas**, compression, clones and snapshots.

## Programs

`userspace/cairn` has two programs that need nothing but the system calls of a file:

```sh
cargo build --release -p cairn-tools --target aarch64-unknown-linux-musl
mkfs-cairn -L root -d files.cpio /dev/vdb
fsck-cairn /dev/vdb
```

`mkfs.cairn` makes an empty volume, or one with the files of a `newc` archive, with their owners, modes, times and hard links. It refuses a device that has something in its first 128 KiB, unless `-f` says to overwrite it, and one that is mounted. `fsck.cairn` is `cairn-check` with the options and the exit status that `fsck` expects: 0 for a good volume, 4 for a damaged one. It changes nothing, unless `-r` has it recover the volume from a crash first, as a mount does. A record at the end of the log that is not whole is reported and is no fault, since every crash may leave one, and so is one bad superblock beside a good one, which `-r` mends.

There is nothing that repairs a damaged volume.

## Keeping it right

- The `cairn` crate has no `unsafe` code, no locks and no clock, and asks for blocks through a trait, like the `ext4` crate. The prototype uses a file or a simulated disk. The kernel sends the requests straight to the disk, with an index of the tree in memory and file data in the page cache of each file.
- The simulated disk cuts power before and after every write and at each flush. At each cut it tries losing all unflushed writes, retaining all in order and two random subsets in shuffled order. A torn request can lose any combination of 512-byte sectors. Each image must mount, and every name, size and byte read back must match one complete state of an independent model from the last completed barrier through the operation in flight.
- The [power-cut tests](testing.md#cairn) mix creates from 0 to 135 KiB, appends, unaligned overwrites both in the log and in new blocks, removals, file barriers and checkpoints. The data areas have 600 or 2,048 blocks (about 2.4 or 8 MiB). One run splits a record across the end of the ring. Another resumes writing on the recovered volume. A smaller full volume forces reuse of retired blocks. The separate 20,000-write test checks the entire durable create and append loads and catches rewrites of flushed sectors.
- A second random load works on hard links, exchanges between names of one file, writes past the end, punched ranges, attributes and files without a name, and compares which names share an object as well.
- In two runs of that load another one [goes on](#a-volume-at-rest) with the volume after every fifth operation, with the files that have no name, and the cuts go on as well.
- A third trims the volume at the same time. The simulated disk overwrites what it is told to discard: any part of it before the discard ends, and all or nothing after that until the next flush. It fails the test if anybody reads or writes a block that it is discarding.
- The publish test moves a temporary file within a directory and into another, exchanges two names and replaces a file. Cuts during truncation cover growth, shrinkage, zero length and both directions across the inline boundary. The model compares the complete namespace and contents, including zeros in newly exposed ranges.
- The read-only `cairn-check` library and command follow [the format](#the-format). They share the device interface with Cairn. They decode both superblocks, walk the live tree and the map index, verify checksums, bounds, generations, node levels, key order and item framing, and rebuild the allocation bitmap from all reachable nodes and extents. Each block has at most one owner. The checker matches names and kinds to inodes and parent entries, counts links, matches orphans to objects without any, follows paths to the root and checks hashes, attributes, lengths, extent bounds and tail padding.
- The checker independently replays the log, verifies the checksum chain and direct data, checks ownership and affected files after every record and verifies file data with logged pages overlaid. It reports an interrupted tail separately from errors in the recoverable prefix. The command fails on either. The cut tests require a clean prefix even when a record is torn. They reuse verified prefixes only in the append-only simulation. Hand-built images test each class of error, with enclosing checksums recomputed to expose structural faults.

- The [damaged-volume test](testing.md#cairn) damages copies of clean volumes spanning five data-area sizes (176, 320 and 2,048 single-group blocks, a two-group volume of 262,144 + 128 blocks, and a volume with an ignored 12-block trailing fragment) across empty, partly full and wrapped logs built from the store, small-file, append, database, rename, exchange, truncate and block-reuse patterns. Each case flips a single bit, zeroes 1, 2 or 8 sectors, fills 1, 2 or 8 sectors with pseudo-random bytes, swaps two blocks, or rolls one superblock slot back to an earlier recorded header. It runs 10,000 cases with a fixed seed in the host tests and asserts that neither `Volume::mount` nor `cairn-check` panics, reads outside the device, writes or flushes, or returns data that fails to match a complete model state. When a damaged volume mounts and reads back cleanly, it matches the latest barrier state unless the damage touched the active log or a direct block referenced by it, and is never older than the last checkpoint: whatever happens to one superblock, the other has it. Whenever `cairn-check` reports a clean image, `Volume::mount` and full readback succeed with a valid model state.
- Five `cargo fuzz` (libFuzzer) targets in `crates/cairn/fuzz` fuzz the `cairn` superblock, tree-node (single-node and multi-node `Tree::load`), log-record (raw change framing and full replay plus readback) and map-index (1-, 2- and 65-group three-level index plus allocation check) parsers, as well as `cairn-check` on compact whole small images cross-checked against `Volume::mount`. A seed generator builds initial inputs from real test volumes, and targets cover both raw inputs and inputs with recomputed CRC-32C checksums to reach deep parser logic. CI checks that they compile, and does not run them.

Still not covered: `Volume::mount` does not perform full semantic namespace, extent-overlap, or bitmap-vs-tree reconciliation on mount (unlike `cairn-check`), so a crafted image with valid CRC-32C checksums and inconsistent item semantics can mount until rejected on read or by `cairn-check`; multi-group images larger than two groups in `cairn_check` fuzzing and multi-terabyte sparse devices are not fuzzed; bit-level fuzzing does not exercise subsequent read-write mutations after mounting a semantically inconsistent volume; and the prototype stores no digests.

## The prototype

**Cairn goes on as a filesystem for stores. The database case is open.** Small durable writes and store removal meet their targets. Database bytes exceed the limit with 4 KiB sectors, the timing comparison is inconclusive and the CPU criterion needs a kernel measurement.

Cairn goes into the kernel if

- durable small writes take at most half of ext4's writes and one flush,
- the database load writes no more than twice what ext4 writes and takes no longer,
- an operation costs less than 3 µs of CPU time, and
- removing a store path costs no more than making it.

If the second does not hold, Cairn stays a filesystem for stores, which needs none of it.

### Results against the four criteria

1. **Durable small writes pass.** Each file and append costs one write and one flush, plus a single directory flush for all the files. Cairn issues 10,000 writes per load against ext4's 31,635 and 30,387. Subtracting one empty write per file or append from ext4 gives 21,635 and 20,387. Cairn uses 46.2 % and 49.1 % of those counts.
2. **The database case is open.** Including writeback, Cairn writes 163,083,264 bytes against ext4's 81,936,384. That is 1.990×, only 789,504 bytes below the limit. Rounding the same records to 4 KiB logical sectors gives 167,563,264 bytes, or 2.045×, which fails. In the three index runs the totals are 276, 251 and 243 ms for Cairn and 581, 366 and 425 ms for ext4. A separate sample gave 291, 318 and 338 ms for Cairn and 326, 346 and 319 ms for ext4, with overlapping ranges. Another sample included an 11,071 ms Cairn total. Plain host `fsync` on macOS and Linux inside QEMU give different durability paths. Stage 3 needs repeated runs on the same device and kernel with the same barriers, including writeback.
3. **The tests do not establish the CPU criterion.** A store entry costs 2.958 µs on the resident vector and 4.485 µs on the host file, leaving only 1.4 % headroom on the vector. The vector omits the system call, path lookup, page cache and block layer. In stage 3 run the five loads through Epitaph's filesystem calls and charge user and kernel CPU time, including writeback workers through the final sync, per operation. The mean CPU time per operation in each load must stay below 3 µs. The 1 MiB writes that prepare the database are outside the five loads.
4. **Store removal passes.** Removing the store path through a checkpoint takes 1.899 ms against 19.032 ms to unpack it. CPU time on the vector is 1.714 ms against 8.319 ms. Removal takes 4 writes and 28,672 bytes against 397 and 49,487,872, with two flushes each.

### How to repeat it

Run `nix develop -c cargo xtask bench cairn --arch aarch64 --rounds 3`. These are medians by column on an Apple M6, with three runs of Cairn on each backing device and three boots per Linux filesystem. Linux 7.3.9 runs under QEMU with HVF, four CPUs and 2 GiB of memory. Its only disk is a fresh 2 GiB virtio-blk device. The flake supplies e2fsprogs 1.47.4, xfsprogs 7.2.1 and btrfs-progs 7.3. The formatters use their defaults except for `mkfs.ext4 -E lazy_itable_init=0,lazy_journal_init=0`, which finishes inode table and journal initialization before timing. The [test instructions](testing.md#cairn) describe the logs and the power cuts.

The tables retain a measurement unless the median of the three index runs differs by more than their full range (maximum minus minimum). Apply this per column, so a row may include measurements from different samples. The index changes checkpoint traffic on the two-group device. Two 32 KiB bitmap writes become one 4 KiB write per changed page and one for the index root. Unpack and store removal each write two pages, saving 57,344 bytes. Database writeback writes four, saving 49,152 bytes at the cost of two extra requests. Setup and full removal write ten, saving 24,576 bytes at the cost of eight extra requests. The durable creates and appends do no checkpoint I/O during measurement.

Wall and CPU times vary even in the unchanged Linux guests. File-backed database setup spans 199 to 3,217 ms in these three runs. The timings cannot isolate the cost of the index. The new name and size operations are outside these loads.

Both programs run the same Rust functions in `userspace/tests/cairn-loads`. Each table counts one operation per entry, append or overwrite, including the stated barriers in the time. Linux reads completed requests and sectors written from `/sys/block/vda/stat`, with 512 bytes per sector. Cairn counts each call to the device. Requests per operation include reads, writes and flushes. Verification and NAR decoding are outside the timings. After each load the host mounts the device afresh and compares every name, kind, executable bit, symlink target and byte. It also checks for extra entries.

The counters differ in three ways. On ext4 and XFS, a flush with no data counts as a write as well as a flush. The database load shows 10,000 data writes plus 1,250 empty writes, one per `fdatasync`. The guest virtio-blk device lacks Force Unit Access (FUA), so a journal commit with a preflush and a durable commit block needs two flushes. Cairn counts a contiguous checkpoint request once even if a device would split it at its maximum transfer size. The tables retain the raw counts. They have one superblock for each checkpoint, so the second one, 4,096 bytes in one write, comes on top of them. Discounting empty writes narrows the small-write margin without changing the verdict. Neither empty writes nor request splitting changes the database byte count.

Wall time for Cairn comes from a fresh 2 GiB file and POSIX `fsync` on macOS. These barriers do not establish that a physical device survived power loss. CPU time is process user plus system time. On Linux this leaves out kernel workers and QEMU. The file-backed host process pays for the host filesystem.

To isolate the prototype's CPU cost, the same single thread runs Cairn on a 2 GiB vector touched before timing. Its clock includes generating the inputs, copying bytes to memory and counting requests. A kernel would also pay to hand each request to the block layer and the device. The vector has no such cost and its flush only increments a counter. Its wall time does not measure durability.

A separate run of the vector example under macOS `sample` at 1 ms intervals shows time going to CRC-32C, copies, tree lookups and updates, and allocation. Sampling spans verification too, so the counts include reading and comparing the two GiB checked around database writeback. The host uses hardware CRC-32C where available. The checksum of the record covers the data it carries, and each file block has its own checksum for later reads. That of the record is put together from those of its whole blocks, so the data is read once for both. Changing those checksums edits the resident extent in place. The volume holds each block of data once, in memory of the device. The record takes a copy, as it has data at any byte, and the write to the block needs none.

The index in memory has the first key of each leaf and where on the disk it is, with its checksum. A mount fills it from the levels above the leaves. A leaf is read when an operation needs it, up to 64 at a time where a range of keys does. The caller says when leaves should go, and those that nobody used for longest and that the disk has too do.

An operation that only reads can share the volume with others. It fails with `Absent`, which says what keys it lacks, and is tried again once the leaves are there. They can be read and checked without the volume, and one that a checkpoint wrote anew meanwhile stays out. A change first asks for all leaves that it is about to touch, and takes no block and makes no record before they are there, so it can be tried again too. One that touches many, as a removal of a large file does, is made of parts that each do so. A leaf that cannot be read or has a wrong checksum fails what needs it, with nothing changed, and the rest of the volume goes on. A leaf without items keeps its place in the index until a checkpoint if the one before it is not in memory, as that one would take over its keys.

A leaf in memory is the 16 KiB node that goes to the disk. An item that comes goes behind the others, and one that goes leaves a hole. Beside the node are where its items start and 32 bits of each key, both in the order of the keys, so a search reads these and one item in most cases. A leaf without room behind its last item closes the holes, or splits: in the middle, or, for an item that comes last, so that the left part keeps up to 88 % of a node, as what is made in order never comes back to it. A checkpoint writes the leaves that changed. It joins one that is less than half full with a neighbour if the two fit in 88 % of a node, for which it reads the neighbours that are not in memory, and packs the levels above. The superblock selects the live copy of each bitmap page through the index. The 256 MiB ring holds records chained by CRC-32C, one per batch of changes through a file barrier. A record that crosses the end of the ring takes two requests. This format requires a device that accepts 512-byte writes. A device with 4 KiB logical sectors would need to round each record up to 4 KiB.

Files below 4 KiB and symlink targets are inline. For writes below 64 KiB to new blocks, Cairn reserves the blocks and keeps the bytes in memory with the pending changes. A file barrier writes them together. Replay recovers the reservation and bytes from the record alone. A read sees the latest version of each block. A checkpoint writes adjacent blocks together, even across records. It can commit fresh blocks directly through the new root. Before overwriting existing blocks in place it writes and flushes the log that can repair them, unless they have been overwritten ahead of it. Checkpoints run at one third full or on request. New extents hold up to 1 MiB each. Rename moves a name across directories, replaces a compatible destination or takes `RENAME_NOREPLACE` or `RENAME_EXCHANGE`. Truncate allocates zeros on extension and clears a retained partial block on shrink. The prototype has no background writeback, sparse files, full-volume reserve, compression or sharing. It accepts `fsync` on an issued object number after unlink. A failed device write, flush or checkpoint blocks further changes until remount. Names with the same directory hash share one item, limited to 4 KiB.

The device holds at most 2³² − 1 blocks of 4 KiB, one block short of 16 TiB including the superblocks and log. Each group reserves two homes for each of eight bitmap pages and one index page. The superblock points at the root of a checksummed index with 512 children per page. A checkpoint writes each changed bitmap page and each ancestor once, to its other home. A page whose changes cancel costs no write.

### Unpack a store path

The flake's `aarch64-linux.vim.out`, `/nix/store/m30vkipq8lhrmhrq2f5vmym58kqc3wj6-vim-9.2.1252`, has 2,464 files, 106 symlinks and 242 directories counting the root. Both programs decode the same NAR before timing the creation of its 2,812 entries and a volume sync.

| Filesystem | Writes | Bytes written | Flushes | Requests/op | Wall ms | CPU ms | CPU µs/op |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| ext4 | 185 | 55,390,208 | 4 | 0.0697 | 38.023 | 13.020 | 4.630 |
| XFS | 228 | 52,900,864 | 3 | 0.0914 | 36.821 | 12.287 | 4.370 |
| btrfs | 1,611 | 52,998,144 | 2 | 0.5736 | 275.997 | 27.261 | 9.694 |
| Cairn, file | 397 | 49,487,872 | 2 | 0.1419 | 19.032 | 12.611 | 4.485 |
| Cairn, vector | 397 | 49,487,872 | 2 | 0.1419 | 8.321 | 8.319 | 2.958 |

### Small durable files

Create 10,000 numbered 1 KiB files in one directory. Call `fsync` on each file and once on the directory. The log holds the contents and the name together. The final directory flush adds no write.

| Filesystem | Writes | Bytes written | Flushes | Requests/op | Wall ms | CPU ms | CPU µs/op |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| ext4 | 31,635 | 373,526,528 | 21,082 | 5.2711 | 1,881.440 | 156.232 | 15.623 |
| XFS | 20,235 | 259,659,264 | 20,003 | 4.0238 | 2,090.567 | 236.148 | 23.615 |
| btrfs | 86,908 | 1,136,934,912 | 20,012 | 10.6920 | 4,671.305 | 418.097 | 41.810 |
| Cairn, file | 10,000 | 15,360,000 | 10,001 | 2.0001 | 229.325 | 114.287 | 11.429 |
| Cairn, vector | 10,000 | 15,360,000 | 10,001 | 2.0001 | 6.446 | 6.443 | 0.644 |

### Durable appends

Append 4 KiB to one file 10,000 times, each followed by `fdatasync`. Each generated buffer starts with its sequence number in little endian. The remaining bytes repeat its low byte. Each append after the first has 4,096 bytes of data, 84 bytes of framing and metadata, and 428 bytes of sector padding. The first also records the new name and removes the empty inline item. It still fits in nine sectors. The following database setup ends with a volume sync that writes the appended 40,960,000 bytes to their reserved blocks and checkpoints both durable loads.

| Filesystem | Writes | Bytes written | Flushes | Requests/op | Wall ms | CPU ms | CPU µs/op |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| ext4 | 30,387 | 261,660,672 | 20,254 | 5.0641 | 1,652.545 | 94.533 | 9.453 |
| XFS | 20,020 | 56,776,704 | 20,000 | 4.0020 | 1,310.180 | 113.381 | 11.338 |
| btrfs | 117,879 | 1,521,360,896 | 20,018 | 13.7897 | 3,684.773 | 586.214 | 58.621 |
| Cairn, file | 10,000 | 46,080,000 | 10,000 | 2.0000 | 275.004 | 156.031 | 15.603 |
| Cairn, vector | 10,000 | 46,080,000 | 10,000 | 2.0000 | 11.398 | 11.371 | 1.137 |

### Database

Write 1 GiB in 1 MiB chunks and sync the volume before timing 10,000 overwrites of 8 KiB. Choose pages with replacement by the low 17 bits of xorshift64 (left 13, right 7, left 17), seeded with `0xca17202601234567`. Call `fdatasync` every eighth write.

The first five rows end at the last `fdatasync`. The next five include a volume sync before removal can discard the dirty pages. They sum both intervals within each run before taking medians. The last five show setup separately, per 1 MiB chunk. The host checks the full GiB both before and after the checkpoint.

| Filesystem | Writes | Bytes written | Flushes | Requests/op | Wall ms | CPU ms | CPU µs/op |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| ext4 | 11,250 | 81,920,000 | 1,250 | 1.2500 | 325.992 | 58.472 | 5.847 |
| XFS | 11,250 | 81,920,000 | 1,250 | 1.2500 | 337.104 | 24.470 | 2.447 |
| btrfs | 26,455 | 455,827,456 | 2,504 | 2.8959 | 801.544 | 197.916 | 19.792 |
| Cairn, file | 1,250 | 82,560,000 | 1,250 | 0.2500 | 76.557 | 60.761 | 6.076 |
| Cairn, vector | 1,250 | 82,560,000 | 1,250 | 0.2500 | 17.099 | 17.080 | 1.708 |
| ext4, with writeback | 11,253 | 81,936,384 | 1,252 | 1.2505 | 326.177 | 58.497 | 5.850 |
| XFS, with writeback | 11,251 | 81,927,680 | 1,252 | 1.2503 | 337.220 | 24.488 | 2.449 |
| btrfs, with writeback | 26,906 | 463,175,680 | 2,506 | 2.9412 | 818.430 | 208.119 | 20.812 |
| Cairn, file, with writeback | 10,233 | 163,083,264 | 1,253 | 1.1486 | 251.336 | 146.913 | 14.691 |
| Cairn, vector, with writeback | 10,233 | 163,083,264 | 1,253 | 1.1486 | 22.530 | 22.484 | 2.248 |
| ext4, setup | 268 | 1,073,909,760 | 4 | 0.2656 | 357.896 | 126.622 | 123.654 |
| XFS, setup | 259 | 1,073,754,112 | 2 | 0.2549 | 311.353 | 106.804 | 104.301 |
| btrfs, setup | 585 | 1,078,992,896 | 2 | 0.5781 | 361.233 | 118.874 | 116.088 |
| Cairn, file, setup | 2,484 | 1,138,454,528 | 2 | 2.4277 | 282.815 | 162.863 | 159.046 |
| Cairn, vector, setup | 2,484 | 1,138,454,528 | 2 | 2.4277 | 74.949 | 79.636 | 77.770 |

Eight overwrites put 65,536 data bytes in one record. Each overwrite has a 21-byte key and length for the run and a 39-byte inode change. With 20 bytes for the length, generation and checksum chain, the overhead is 500 bytes. Rounding the record to 512-byte sectors adds 12 bytes, for 66,048 bytes per batch or 8,256 per overwrite. Rounding to a 4 KiB block instead would add 3,596 bytes, giving 8,704 per overwrite and costing another 4,480,000 bytes across 1,250 barriers.

The 10,000 writes touch 9,589 different pages. The log takes 82,560,000 bytes. The checkpoint writes 78,553,088 bytes of data in place and 1,970,176 bytes of metadata. Its 8,983 writes and three flushes take a median 174.779 ms on the backing file.

### Removal

Remove all 12,815 entries and sync the volume. For the store criterion, unpack the same NAR again, sync, then measure removal of those 2,812 entries alone through another volume sync.

| Filesystem | Writes | Bytes written | Flushes | Requests/op | Wall ms | CPU ms | CPU µs/op |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| ext4 | 14 | 6,725,632 | 2 | 0.0012 | 41.471 | 38.406 | 2.997 |
| XFS | 104 | 3,397,120 | 3 | 0.0083 | 79.451 | 27.210 | 2.123 |
| btrfs | 27 | 401,408 | 2 | 0.0050 | 171.374 | 151.839 | 11.849 |
| Cairn, file | 12 | 61,440 | 2 | 0.0011 | 10.626 | 10.259 | 0.801 |
| Cairn, vector | 12 | 61,440 | 2 | 0.0011 | 9.458 | 9.409 | 0.734 |
| ext4, store alone | 8 | 1,511,424 | 2 | 0.0036 | 8.848 | 7.890 | 2.806 |
| XFS, store alone | 24 | 775,168 | 3 | 0.0096 | 13.858 | 4.895 | 1.741 |
| btrfs, store alone | 23 | 335,872 | 2 | 0.0089 | 11.826 | 10.546 | 3.750 |
| Cairn, file, store alone | 4 | 28,672 | 2 | 0.0021 | 1.721 | 1.845 | 0.656 |
| Cairn, vector, store alone | 4 | 28,672 | 2 | 0.0021 | 1.716 | 1.714 | 0.610 |

## Stages

1. The prototype and its numbers in this document.
2. The crate: format, log, checkpoints, allocator, checker, simulator. No compression, no sharing.
3. The kernel: mount, page cache, `fsync`, a NixOS system with its store on it, `crash` and `fsbench` beside ext4.
4. Compression, clones, snapshots.
5. Digests, changes, patches, with a program that uses each.
6. Extents that start at any byte, if the numbers are for it.
