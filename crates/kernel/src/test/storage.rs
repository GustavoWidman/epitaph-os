//! Storage: a split virtqueue over kernel frames against a device played
//! in software, request merging in the block layer, and ext4 mounted from
//! a disk in memory, crafted to hold an htree directory, extent and inline
//! files and symlinks, then damaged to check that bad metadata is an error
//! and never a panic.

use alloc::{boxed::Box, format, string::String, sync::Arc, vec, vec::Vec};
use core::{
    ptr::NonNull,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::Duration,
};

use abi::{Errno, FallocFlags};
use ext4::craft::{Builder, DirFormat, Options, Piece, ROOT};
use vfs::{ahead::Nearby, Dev, FileOps, FileSystem, FileType, Page, PAGE_SIZE};
use virtio::{Descriptor, Layout, Segment as Buffer, SplitQueue, DESC_F_NEXT, DESC_F_WRITE};

use super::{check, mm::in_single_frames, sched::Join, Test, TestResult};
use crate::{
    block::{
        cache::{page_address, store, Cache},
        loop_device::carry_out,
        pages::Pages,
        Batch, BlockDevice, BlockFile, Disk, Driver, Features, Limits, Op, Request, Segment,
        SECTOR_SIZE,
    },
    cgroup::memory,
    dma::Shared,
    fs::ext4 as ext4fs,
    mm::{self, frame, PhysAddr},
    pci::Function,
    sched,
    sync::IrqSpinLock,
    time,
    virtio_pci::{self, Transport},
};

pub(super) const TESTS: &[Test] = &[
    ("virtqueue_round_trip", virtqueue_round_trip),
    ("unplugged_virtio", unplugged_virtio),
    ("disk_links", disk_links),
    ("batch_merges", batch_merges),
    ("batch_by_the_page", batch_by_the_page),
    ("pages_outlive_reads", pages_outlive_reads),
    ("immediate_read_error", immediate_read_error),
    ("device_short_of_memory", device_short_of_memory),
    ("reads_beside_writes", reads_beside_writes),
    ("direct_in_single_frames", direct_in_single_frames),
    ("ext4_htree_lookups", ext4_htree_lookups),
    ("ext4_extents_and_holes", ext4_extents_and_holes),
    ("ext4_mapped_pages", ext4_mapped_pages),
    ("ext4_failing_disk", ext4_failing_disk),
    ("ext4_read_only", ext4_read_only),
    ("ext4_read_write", ext4_read_write),
    ("ext4_commit_under_way", ext4_commit_under_way),
    ("ext4_sync_beside_commits", ext4_sync_beside_commits),
    ("ext4_unlinked_while_open", ext4_unlinked_while_open),
    ("ext4_room_beside_others", ext4_room_beside_others),
    ("ext4_inode_beside_others", ext4_inode_beside_others),
    ("ext4_names_beside_others", ext4_names_beside_others),
    ("ext4_names_beside_a_remount", ext4_names_beside_a_remount),
    ("ext4_lookup_beside_create", ext4_lookup_beside_create),
    ("ext4_handle_beside_removal", ext4_handle_beside_removal),
    ("ext4_commit_beside_names", ext4_commit_beside_names),
    ("ext4_claim_beside_names", ext4_claim_beside_names),
    ("ext4_promise_beside_names", ext4_promise_beside_names),
    ("ext4_names_in_the_last_room", ext4_names_in_the_last_room),
    ("ext4_too_large_for_a_commit", ext4_too_large_for_a_commit),
    ("ext4_short_of_memory", ext4_short_of_memory),
    ("kernel_waits_for_memory", kernel_waits_for_memory),
    ("loop_short_of_memory", loop_short_of_memory),
    ("ext4_corrupt_metadata", ext4_corrupt_metadata),
];

const PAGE: u64 = PAGE_SIZE as u64;

/// The device half of a split queue, reading and writing the rings where
/// the driver put them.
struct Device {
    size: u16,
    base: u64,
    layout: Layout,
    used_at: usize,
    seen: u16,
    used: u16,
}

impl Device {
    fn available(&self, index: usize) -> u16 {
        let at = self.base as usize + self.layout.descriptors + 2 * index;
        // SAFETY: the field lies in the available ring.
        unsafe { (at as *const u16).read_volatile() }
    }

    /// Takes every chain the driver published and hands back, for each,
    /// its head and its descriptors.
    fn take(&mut self, queue: &SplitQueue) -> Vec<(u16, Vec<Descriptor>)> {
        let mut chains = Vec::new();
        let published = self.available(1);
        while self.seen != published {
            let head = self.available(2 + usize::from(self.seen % self.size));
            let mut chain = vec![queue.descriptor(head)];
            while chain.last().unwrap().flags & DESC_F_NEXT != 0 {
                let next = chain.last().unwrap().next;
                chain.push(queue.descriptor(next));
            }
            chains.push((head, chain));
            self.seen = self.seen.wrapping_add(1);
        }
        chains
    }

    /// Returns chain `head`, saying the device wrote `len` bytes.
    fn give(&mut self, head: u16, len: u32) {
        let element =
            self.base as usize + self.used_at + 4 + 8 * usize::from(self.used % self.size);
        self.used = self.used.wrapping_add(1);
        // SAFETY: the element and the index lie in the used ring.
        unsafe {
            (element as *mut u32).write_volatile(u32::from(head));
            ((element + 4) as *mut u32).write_volatile(len);
            core::sync::atomic::fence(Ordering::SeqCst);
            ((self.base as usize + self.used_at + 2) as *mut u16).write_volatile(self.used);
        }
    }
}

/// A virtio device that was unplugged fails its reset in time, and reaches no
/// memory from then on.
fn unplugged_virtio() -> TestResult {
    let config = &*Box::leak(Box::new(Shared::new(PAGE_SIZE)?));
    let function = Function::simulated(config);
    let transport = Transport::unplugged(function).ok_or("no PCI")?;
    check(transport.function.is_bus_master(), "no bus master at first")?;
    let result = transport.negotiate(virtio_pci::F_VERSION_1);
    check(result.is_err(), "a device that is gone was reset")?;
    check(!transport.function.is_bus_master(), "it reaches memory")
}

/// A queue of 8 entries over a frame: chains go out with their buffers in
/// order and their direction, come back with what the device wrote, and
/// free their descriptors, many times around the rings.
fn virtqueue_round_trip() -> TestResult {
    const SIZE: u16 = 8;
    let layout = Layout::new(SIZE);
    let used_at = (layout.descriptors + layout.available).next_multiple_of(Layout::ALIGN[2]);
    let memory = frame::alloc_zeroed_frames(0).ok_or("no frame for the queue")?;
    let base = memory.to_virt().as_u64();
    let at = |offset: usize| NonNull::new((base as usize + offset) as *mut u8).unwrap();
    // SAFETY: the areas lie in a frame only this test uses, aligned as the
    // layout says.
    let mut queue = unsafe {
        SplitQueue::new(
            SIZE,
            at(0).cast(),
            at(layout.descriptors),
            at(used_at),
            true,
        )
    };
    let mut device = Device {
        size: SIZE,
        base,
        layout,
        used_at,
        seen: 0,
        used: 0,
    };
    let result = (|| {
        for round in 0..40u32 {
            let buffers = [
                Buffer {
                    addr: 0x1000 + u64::from(round),
                    len: 16,
                    device_writes: false,
                },
                Buffer {
                    addr: 0x2000,
                    len: 512,
                    device_writes: true,
                },
                Buffer {
                    addr: 0x3000,
                    len: 1,
                    device_writes: true,
                },
            ];
            let head = queue.add(&buffers).ok_or("a free queue refused a chain")?;
            queue.publish();
            let chains = device.take(&queue);
            check(
                chains.len() == 1,
                "the device did not see exactly one chain",
            )?;
            let (seen, chain) = &chains[0];
            check(*seen == head, "the device saw another head")?;
            check(chain.len() == 3, "the chain lost or gained buffers")?;
            for (descriptor, buffer) in chain.iter().zip(&buffers) {
                check(
                    descriptor.addr == buffer.addr && descriptor.len == buffer.len,
                    "a descriptor names another buffer",
                )?;
                check(
                    (descriptor.flags & DESC_F_WRITE != 0) == buffer.device_writes,
                    "a descriptor has the wrong direction",
                )?;
            }
            check(
                queue.free() == SIZE - 3,
                "the chain's descriptors are not taken",
            )?;
            device.give(head, 513);
            check(
                queue.pop_used() == Some((head, 513)),
                "the used chain did not come back",
            )?;
            check(queue.pop_used().is_none(), "a chain came back twice")?;
            check(
                queue.free() == SIZE,
                "the chain's descriptors were not freed",
            )?;
        }
        // A head the device never got back is ignored, not freed twice.
        device.give(3, 0);
        check(queue.pop_used().is_none(), "a head not in flight came back")?;
        check(queue.free() == SIZE, "a stray head changed the free count")
    })();
    frame::free_frames(memory, 0);
    result
}

/// A disk in memory, which records every request it serves.
pub(super) struct RamDisk {
    bytes: IrqSpinLock<Vec<u8>>,
    limits: spin::Once<Limits>,
    served: IrqSpinLock<Vec<(Op, u64, u64, usize)>>,
}

/// Panics if `request` is larger than a disk with `limits` takes, or its
/// memory lies as the disk does not take it.
pub(super) fn assert_within(request: &Request, limits: &Limits) {
    let most = match request.op {
        Op::Read | Op::Write => limits.max_sectors,
        Op::Flush => 0,
        Op::Discard => limits.max_discard_sectors,
        Op::WriteZeroes => limits.max_write_zeroes_sectors,
    };
    let (op, sectors, segments) = (request.op, request.sectors, &request.segments);
    assert!(sectors <= most, "{op:?} of {sectors} sectors, not {most}");
    assert!(segments.len() <= limits.max_segments, "{op:?} {segments:?}");
    let len: u64 = segments.iter().map(|segment| u64::from(segment.len)).sum();
    if matches!(op, Op::Read | Op::Write) {
        assert_eq!(len, sectors * SECTOR_SIZE, "{op:?} {segments:?}");
    }
    let fits = |segment: &Segment| segment.len <= limits.max_segment_bytes;
    assert!(segments.iter().all(fits), "{op:?} {segments:?}");
    let on_page = |at: u64| at.is_multiple_of(PAGE);
    let meets =
        |pair: &[Segment]| on_page(pair[0].phys + u64::from(pair[0].len)) && on_page(pair[1].phys);
    assert!(
        !limits.whole_pages || segments.windows(2).all(meets),
        "{op:?} {segments:?}"
    );
}

impl Driver for RamDisk {
    fn submit(&self, requests: Vec<Request>) {
        for request in requests {
            if let Some(limits) = self.limits.get() {
                assert_within(&request, limits);
            }
            self.served.lock().push((
                request.op,
                request.sector,
                request.sectors,
                request.segments.len(),
            ));
            let mut bytes = self.bytes.lock();
            let mut at = (request.sector * SECTOR_SIZE) as usize;
            for segment in &request.segments {
                let memory = PhysAddr::new(segment.phys).to_virt().as_ptr::<u8>();
                let len = segment.len as usize;
                // SAFETY: the segment is memory the request's owner keeps
                // for the request, and the range lies inside the disk.
                unsafe {
                    match request.op {
                        Op::Read => core::ptr::copy_nonoverlapping(
                            bytes[at..at + len].as_ptr(),
                            memory,
                            len,
                        ),
                        _ => core::ptr::copy_nonoverlapping(
                            memory,
                            bytes[at..at + len].as_mut_ptr(),
                            len,
                        ),
                    }
                }
                at += len;
            }
            request.done.complete(true);
        }
    }
}

fn ram_device(image: Vec<u8>, max_segments: usize) -> (Arc<BlockDevice>, Arc<RamDisk>) {
    let size = image.len() as u64;
    ram_device_with(image, size, |disk| disk.limits.max_segments = max_segments)
}

/// A device of `size` bytes that is the whole of a disk in memory, after
/// `change`.
pub(super) fn ram_device_with(
    image: Vec<u8>,
    size: u64,
    change: impl FnOnce(&mut Disk),
) -> (Arc<BlockDevice>, Arc<RamDisk>) {
    let sectors = size / SECTOR_SIZE;
    let ram = Arc::new(RamDisk {
        bytes: IrqSpinLock::new(image),
        limits: spin::Once::new(),
        served: IrqSpinLock::new(Vec::new()),
    });
    let mut disk = Disk {
        name: String::from("ram"),
        sectors,
        sector_size: 512,
        physical_sector_size: 512,
        features: Features {
            read_only: false,
            flush: true,
            fua: false,
            discard: false,
            write_zeroes: false,
            rotational: false,
        },
        limits: Limits {
            max_segments: 128,
            max_segment_bytes: u32::MAX,
            max_sectors: 64,
            whole_pages: false,
            max_discard_sectors: 0,
            max_write_zeroes_sectors: 0,
            discard_granularity: 0,
        },
        driver: crate::block::Backend::Hardware(ram.clone()),
        stats: Default::default(),
        sequence: 0,
        users: Default::default(),
        wwid: None,
        namespace: None,
    };
    change(&mut disk);
    ram.limits.call_once(|| disk.limits);
    let device = Arc::new(BlockDevice {
        disk: Arc::new(disk),
        name: String::from("ram"),
        dev: Dev::new(254, 240),
        start: 0,
        sectors,
        partition: None,
        removed: Default::default(),
        swap: Default::default(),
        cache: Cache::new(),
        stats: Default::default(),
    });
    (device, ram)
}

/// A driver can fail a read before submit returns, for example if the
/// medium shrank while the cache was building its batch.
fn immediate_read_error() -> TestResult {
    /// Fails every request without queueing it.
    struct Failed;
    impl Driver for Failed {
        fn submit(&self, requests: Vec<Request>) {
            for request in requests {
                request.done.complete(false);
            }
        }
    }
    let (device, _) = ram_device_with(vec![0; PAGE_SIZE], PAGE, |disk| {
        disk.driver = crate::block::Backend::Hardware(Arc::new(Failed));
    });
    check(
        matches!(device.cache.page(&device, 0), Err(Errno::EIO)),
        "a failed cache read did not report EIO",
    )
}

/// Reads that continue each other on the disk merge into one request,
/// whose memory joins where it is contiguous, up to the disk's limits.
fn batch_merges() -> TestResult {
    let image: Vec<u8> = (0..64 * 1024).map(|i| (i / 512) as u8).collect();
    let (device, ram) = ram_device(image, 3);
    let buffer = frame::alloc_zeroed_frames(4).ok_or("no frames for the reads")?;
    let at = |offset: u64| Segment {
        phys: buffer.as_u64() + offset,
        len: 512,
    };
    let result = (|| {
        let mut batch = Batch::new(&device);
        // Sectors 0..2 into contiguous memory: one segment.
        batch.read(0, at(0)).map_err(|_| "a read was refused")?;
        batch.read(1, at(512)).map_err(|_| "a read was refused")?;
        // Sectors 2 and 3 elsewhere in memory: more segments, same request.
        batch.read(2, at(8192)).map_err(|_| "a read was refused")?;
        batch.read(3, at(4096)).map_err(|_| "a read was refused")?;
        // A fourth piece of memory would pass the limit of 3 segments.
        batch.read(4, at(16384)).map_err(|_| "a read was refused")?;
        // A gap on the disk starts a request too.
        batch
            .read(10, at(20480))
            .map_err(|_| "a read was refused")?;
        check(
            batch.read(128, at(0)) == Err(Errno::EIO),
            "a read past the disk's end was taken",
        )?;
        batch.submit().wait().map_err(|_| "the reads failed")?;
        let served = core::mem::take(&mut *ram.served.lock());
        check(
            served
                == [
                    (Op::Read, 0, 4, 3),
                    (Op::Read, 4, 1, 1),
                    (Op::Read, 10, 1, 1),
                ],
            "the reads did not merge as the limits allow",
        )?;
        let stats = device.stats().line();
        check(
            stats.split_whitespace().take(3).eq(["3", "3", "6"]),
            "wrong count of completed reads, merges or sectors",
        )?;
        check(
            device.stats().inflight() == [0, 0],
            "a completed request is still in flight",
        )?;
        let byte = |offset: u64| unsafe {
            PhysAddr::new(buffer.as_u64() + offset)
                .to_virt()
                .as_ptr::<u8>()
                .read()
        };
        check(
            byte(0) == 0
                && byte(512) == 1
                && byte(8192) == 2
                && byte(4096) == 3
                && byte(20480) == 10,
            "a merged read put a sector in the wrong place",
        )
    })();
    frame::free_frames(buffer, 4);
    result
}

/// On a disk with 4 KiB logical blocks that takes memory by the page, a
/// request off the block is refused, and memory off the page joins no
/// request it does not continue.
fn batch_by_the_page() -> TestResult {
    let (device, ram) = ram_device_with(vec![0; 64 * 1024], 64 * 1024, |disk| {
        disk.sector_size = 4096;
        disk.limits.whole_pages = true;
    });
    let buffer = frame::alloc_zeroed_frames(4).ok_or("no frames for the reads")?;
    let at = |offset: u64| Segment {
        phys: buffer.as_u64() + offset,
        len: 4096,
    };
    let result = (|| {
        let mut batch = Batch::new(&device);
        check(
            batch.read(4, at(0)) == Err(Errno::EIO),
            "a read off the logical block was taken",
        )?;
        let half = Segment { len: 2048, ..at(0) };
        check(
            batch.read(0, half) == Err(Errno::EIO),
            "a read of half a logical block was taken",
        )?;
        // Two pages apart, then one that starts inside a page and the one
        // that continues it, then a page again.
        for (block, offset) in [
            (0, 0),
            (1, 8192),
            (2, 20480 + 512),
            (3, 24576 + 512),
            (4, 0),
        ] {
            batch
                .read(block * 8, at(offset))
                .map_err(|_| "a read was refused")?;
        }
        batch.submit().wait().map_err(|_| "the reads failed")?;
        let served = core::mem::take(&mut *ram.served.lock());
        check(
            served
                == [
                    (Op::Read, 0, 16, 2),
                    (Op::Read, 16, 16, 1),
                    (Op::Read, 32, 8, 1),
                ],
            "the reads did not merge by the page",
        )
    })();
    frame::free_frames(buffer, 4);
    result
}

/// The pages of a file that goes while a disk reads into them stay the
/// disk's until it is done, whether the file goes or gives them up.
fn pages_outlive_reads() -> TestResult {
    let (device, _) = ram_device(vec![7; 2 * PAGE_SIZE], 4);
    let mut batch = Batch::new(&device);
    let done = batch.completion();
    let pages = Pages::new();
    let mut frames = Vec::new();
    for index in 0..2 {
        let page = Arc::new(Page::new().map_err(|_| "no page")?);
        check(
            pages.begin(index, &page, &done).is_ok(),
            "an empty slot was taken",
        )?;
        let segment = Segment {
            phys: page_address(&page, 0),
            len: PAGE as u32,
        };
        frames.push(frame::page_info(PhysAddr::new(segment.phys)));
        let added = batch.read(index * PAGE / SECTOR_SIZE, segment);
        added.map_err(|_| "a read of the disk was refused")?;
    }
    let owners = || frames.iter().map(|frame| frame.refcount()).sum::<u32>();
    pages.abandon(0, &done);
    drop(pages);
    check(owners() == 2, "a page was freed under a read")?;
    let read = batch.submit().wait();
    drop(done);
    check(read.is_ok(), "the read failed")?;
    check(owners() == 0, "a page stayed after its read")
}

/// Words of a file the tests can recognize at any offset.
pub(super) fn pattern(seed: u32, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| {
            (i as u32)
                .wrapping_mul(2_654_435_761)
                .wrapping_add(seed)
                .to_le_bytes()[1]
        })
        .collect()
}

const HTREE_ENTRIES: usize = 600;
/// Blocks smaller than a page, so a page gathers several, each where its
/// extent puts it.
const BLOCK: usize = 1024;
const BIG: usize = 3 * PAGE_SIZE + 100;

/// An image of 1 KiB blocks with an htree directory, a file of three
/// extents around holes, an inline file, a fast and a slow symlink.
fn image() -> Vec<u8> {
    let mut builder = Builder::new(Options {
        block_size: BLOCK as u32,
        blocks: 4096,
        inodes_per_group: 1024,
        ..Options::default()
    });
    let dir = builder.dir(ROOT, b"many", DirFormat::Htree { levels: 1 });
    for i in 0..HTREE_ENTRIES {
        builder.file(
            dir,
            format!("name-{i}").as_bytes(),
            format!("{i}").as_bytes(),
        );
    }
    let first = pattern(1, PAGE_SIZE);
    let second = pattern(2, BIG - 3 * PAGE_SIZE);
    builder.extent_file(
        ROOT,
        b"sparse",
        (BIG + 8 * PAGE_SIZE) as u64,
        &[
            Piece {
                block: 0,
                data: &first,
                unwritten: false,
            },
            Piece {
                block: (2 * PAGE_SIZE / BLOCK) as u32,
                data: &pattern(7, PAGE_SIZE),
                unwritten: true,
            },
            Piece {
                block: (3 * PAGE_SIZE / BLOCK) as u32,
                data: &second,
                unwritten: false,
            },
        ],
    );
    builder.inline_file(ROOT, b"inline", b"kept in the inode");
    builder.symlink(ROOT, b"fast", b"inline");
    builder.symlink(ROOT, b"slow", &[b'x'; 200]);
    builder.finish()
}

fn mount(image: Vec<u8>) -> Result<Arc<ext4fs::Ext4Fs>, Errno> {
    let (device, _) = ram_device(image, 128);
    ext4fs::mount(device, String::from("ram"), true)
}

/// Every name of an htree directory with an index level finds its own
/// file; names it does not hold find nothing; a listing has every name.
fn ext4_htree_lookups() -> TestResult {
    let fs = mount(image()).map_err(|_| "the crafted image did not mount")?;
    let dir = fs
        .root()
        .lookup(b"many")
        .map_err(|_| "no htree directory")?;
    for i in 0..HTREE_ENTRIES {
        let file = dir
            .lookup(format!("name-{i}").as_bytes())
            .map_err(|_| "an htree name was not found")?;
        let mut buf = [0u8; 8];
        let len = file
            .read_at(0, &mut buf)
            .map_err(|_| "a file did not read")?;
        check(
            buf[..len] == *format!("{i}").as_bytes(),
            "an htree name found another file",
        )?;
    }
    for missing in [&b"name-600"[..], b"name-", b"Name-1", b"name-01"] {
        check(
            matches!(dir.lookup(missing), Err(Errno::ENOENT)),
            "an htree directory found a name it does not hold",
        )?;
    }
    let mut listed = 0;
    dir.readdir(0, &mut |entry| {
        listed += usize::from(entry.name.starts_with(b"name-"));
        true
    })
    .map_err(|_| "the htree directory did not list")?;
    check(
        listed == HTREE_ENTRIES,
        "the listing missed or repeated names",
    )
}

/// A file of extents reads its data where the extents put it, zeros in
/// holes and unwritten extents, and nothing past its end.
fn ext4_extents_and_holes() -> TestResult {
    let fs = mount(image()).map_err(|_| "the crafted image did not mount")?;
    let file = fs.root().lookup(b"sparse").map_err(|_| "no sparse file")?;
    let size = file.metadata().size as usize;
    let mut data = vec![0xaau8; size + 100];
    let mut read = 0;
    while read < data.len() {
        let end = data.len().min(read + 1000);
        let got = file
            .read_at(read as u64, &mut data[read..end])
            .map_err(|_| "the file did not read")?;
        if got == 0 {
            break;
        }
        read += got;
    }
    check(read == size, "the file read past its end or stopped short")?;
    check(
        data[..PAGE_SIZE] == pattern(1, PAGE_SIZE),
        "the first extent read wrong",
    )?;
    check(
        data[PAGE_SIZE..3 * PAGE_SIZE].iter().all(|&byte| byte == 0),
        "a hole or an unwritten extent did not read as zeros",
    )?;
    check(
        data[3 * PAGE_SIZE..BIG] == pattern(2, BIG - 3 * PAGE_SIZE),
        "the last extent read wrong",
    )?;
    check(
        data[BIG..size].iter().all(|&byte| byte == 0),
        "the hole at the end did not read as zeros",
    )?;
    let inline = fs.root().lookup(b"inline").map_err(|_| "no inline file")?;
    let mut buf = [0u8; 64];
    let len = inline
        .read_at(0, &mut buf)
        .map_err(|_| "the inline file did not read")?;
    check(
        &buf[..len] == b"kept in the inode",
        "the inline file read wrong",
    )?;
    let fast = fs.root().lookup(b"fast").map_err(|_| "no fast symlink")?;
    check(
        fast.readlink().as_deref() == Ok(&b"inline"[..]),
        "the fast symlink reads wrong",
    )?;
    let slow = fs.root().lookup(b"slow").map_err(|_| "no slow symlink")?;
    check(
        slow.readlink().as_deref() == Ok(&[b'x'; 200][..]),
        "the slow symlink reads wrong",
    )?;
    check(
        fast.metadata().file_type == FileType::Symlink,
        "a symlink is not a symlink",
    )
}

/// A page a mapping needs is missing until loaded, which a fault does with
/// no lock held, and is then the page reads see.
fn ext4_mapped_pages() -> TestResult {
    let fs = mount(image()).map_err(|_| "the crafted image did not mount")?;
    let file = fs.root().lookup(b"sparse").map_err(|_| "no sparse file")?;
    check(
        file.with_page(0, false, &mut |_| {}) == Err(Errno::EAGAIN),
        "a page not yet read was handed out",
    )?;
    file.load_page(0, Nearby::Unknown)
        .map_err(|_| "the page did not load")?;
    let mut first = None;
    file.with_page(0, false, &mut |page| {
        first = page.map(|page| unsafe { page.as_ptr().read() });
    })
    .map_err(|_| "a loaded page is missing")?;
    check(
        first == Some(pattern(1, 1)[0]),
        "the loaded page holds other data",
    )?;
    let pages = (file.metadata().size).div_ceil(PAGE);
    check(
        file.with_page(pages, false, &mut |_| {}) == Err(Errno::ENXIO),
        "a page past the end was handed out",
    )
}

/// A page of a file that the disk fails to read, at once and every time,
/// fails its readers with `EIO` after a few tries, also when several want it
/// together, and reads again once the disk does.
fn ext4_failing_disk() -> TestResult {
    const READERS: usize = 8;
    const ROUNDS: usize = 50;
    /// Serves requests from memory, but for reads while it is told to fail
    /// them, up to a number that no reader has a use for.
    struct Failing {
        ram: Arc<RamDisk>,
        fails: AtomicBool,
        failed: AtomicUsize,
    }
    impl Driver for Failing {
        fn submit(&self, requests: Vec<Request>) {
            for request in requests {
                let fails = request.op == Op::Read
                    && self.fails.load(Ordering::Relaxed)
                    && self.failed.fetch_add(1, Ordering::Relaxed) < 100 * READERS * ROUNDS;
                match fails {
                    true => request.done.complete(false),
                    false => self.ram.submit(vec![request]),
                }
            }
        }
    }
    let image = image();
    let ram = Arc::new(RamDisk {
        bytes: IrqSpinLock::new(image.clone()),
        limits: spin::Once::new(),
        served: IrqSpinLock::new(Vec::new()),
    });
    let driver = Arc::new(Failing {
        ram,
        fails: AtomicBool::new(false),
        failed: AtomicUsize::new(0),
    });
    let size = image.len() as u64;
    let (device, _) = ram_device_with(image, size, |disk| {
        disk.driver = crate::block::Backend::Hardware(driver.clone());
        driver.ram.limits.call_once(|| disk.limits);
    });
    let fs = ext4fs::mount(device, String::from("ram"), true)
        .map_err(|_| "the crafted image did not mount")?;
    let file = fs.root().lookup(b"sparse").map_err(|_| "no sparse file")?;
    driver.fails.store(true, Ordering::Relaxed);
    let mut buf = [0u8; 64];
    check(
        file.read_at(0, &mut buf) == Err(Errno::EIO),
        "a read of a failing disk did not report EIO",
    )?;
    check(
        file.load_page(0, Nearby::Unknown) == Err(Errno::EIO),
        "a fault on a failing disk did not report EIO",
    )?;
    let readers = Join::new();
    for _ in 0..READERS {
        let file = file.clone();
        readers.spawn(move || {
            let mut buf = [0u8; 64];
            let mut reads = (0..ROUNDS).map(|_| file.read_at(0, &mut buf));
            check(
                reads.all(|read| read == Err(Errno::EIO)),
                "one of several readers did not get EIO",
            )
        })?;
    }
    readers.wait(READERS)?;
    // Each reads the page with its neighbours, and then alone.
    let most = 8 * (READERS * ROUNDS + 2);
    check(
        driver.failed.load(Ordering::Relaxed) <= most,
        "a page was read again and again",
    )?;
    driver.fails.store(false, Ordering::Relaxed);
    check(
        file.read_at(0, &mut buf) == Ok(buf.len()) && buf[..] == pattern(1, 64)[..],
        "a disk that works again reads something else",
    )
}

/// A block smaller than a logical sector fails with `EINVAL`. On a disk
/// with smaller sectors the same image takes changes only while writable.
fn ext4_read_only() -> TestResult {
    let bytes = image();
    let size = bytes.len() as u64;
    let (device, _) = ram_device_with(bytes, size, |disk| disk.sector_size = 4096);
    check(
        matches!(
            ext4fs::mount(device, String::from("ram"), false),
            Err(Errno::EINVAL)
        ),
        "a mount of 1 KiB blocks on 4 KiB sectors was taken",
    )?;
    let fs = mount(image()).map_err(|_| "the crafted image did not mount")?;
    let root = fs.root();
    check(fs.read_only(), "the filesystem says it takes changes")?;
    check(
        root.unlink(b"inline") == Err(Errno::EROFS) && root.rmdir(b"many") == Err(Errno::EROFS),
        "a name went away",
    )?;
    let stats = fs.stats().ok_or("no statfs counts")?;
    check(
        stats.magic == 0xef53 && stats.block_size == BLOCK as u64,
        "statfs reports another filesystem",
    )?;
    fs.remount(false).map_err(|_| "remount read-write failed")?;
    let file = root.lookup(b"sparse").map_err(|_| "no sparse file")?;
    let at = vfs::WriteAt::Offset(BLOCK as u64);
    check(
        file.write_at(at, b"x") == Ok((1, BLOCK as u64 + 1)),
        "1 KiB block write failed",
    )?;
    fs.remount(true).map_err(|_| "remount read-only failed")?;
    check(
        file.write_at(at, b"y") == Err(Errno::EROFS),
        "a write passed after remount read-only",
    )
}

/// An image of 4 KiB blocks, which mounts read-write.
fn writable_image() -> Vec<u8> {
    let mut builder = Builder::new(Options {
        blocks: 768,
        ..Options::default()
    });
    let dir = builder.dir(ROOT, b"many", DirFormat::Htree { levels: 1 });
    for i in 0..200 {
        builder.file(dir, format!("name-{i}").as_bytes(), b"x");
    }
    builder.inline_file(ROOT, b"inline", b"kept in the inode");
    builder.finish()
}

pub(super) fn new_node(kind: vfs::NodeKind<'_>) -> vfs::NewNode<'_> {
    vfs::NewNode {
        kind,
        perm: 0o644,
        uid: 0,
        gid: 0,
        acls: vfs::Acls::default(),
    }
}

/// Direct transfers of a disk and of a file find their data in a large
/// buffer that the heap made of single frames.
fn direct_in_single_frames() -> TestResult {
    const LEN: usize = 36 * PAGE_SIZE;
    let (old, new) = (pattern(5, LEN), pattern(6, LEN));
    let into = |back: &mut Vec<u8>, piece: &[u8]| {
        back.extend_from_slice(piece);
        Ok(piece.len())
    };

    let (device, ram) = ram_device(old.clone(), 128);
    let disk = BlockFile::open(device, false).map_err(|_| "the disk did not open")?;
    let mut back = Vec::with_capacity(LEN);
    in_single_frames(|| {
        let buffer = vec![0u8; LEN];
        check(mm::is_scattered(&buffer), "a buffer is a block")?;
        disk.start_direct_read(0, LEN)
            .and_then(|read| read.finish(&mut |piece| into(&mut back, piece)))
            .map_err(|_| "a direct read of the disk failed")?;
        disk.start_direct_write(0, LEN, &mut |buffer| {
            buffer.copy_from_slice(&new);
            Ok(())
        })
        .and_then(|write| write.finish(&mut |_| Ok(0)))
        .map_err(|_| "a direct write of the disk failed")
    })?;
    check(back == old, "the disk read otherwise than it is")?;
    check(
        *ram.bytes.lock() == new,
        "the disk has something else than was written",
    )?;

    let (device, _) = ram_device(writable_image(), 128);
    let fs = ext4fs::mount(device, String::from("ram"), false)
        .map_err(|_| "the image did not mount read-write")?;
    let file = fs
        .root()
        .create(b"data", new_node(vfs::NodeKind::Regular))
        .map_err(|_| "creating a file failed")?;
    file.write_at(vfs::WriteAt::Offset(0), &old)
        .map_err(|_| "writing failed")?;
    file.fsync(false).map_err(|_| "fsync failed")?;
    // Pages in the cache would take the write.
    ext4fs::reclaim(usize::MAX);
    back.clear();
    in_single_frames(|| {
        file.read_direct(0, LEN, &mut |piece| into(&mut back, piece))
            .map_err(|_| "a direct read of the file failed")?;
        file.write_direct(vfs::WriteAt::Offset(0), &new)
            .map_err(|_| "a direct write of the file failed")
    })?;
    check(back == old, "the file read otherwise than written")?;
    back.resize(LEN, 0);
    check(
        file.read_at(0, &mut back) == Ok(LEN) && back == new,
        "the file has something else than was written",
    )
}

/// Files written, renamed, linked, truncated and removed on a read-write
/// mount are on the disk as written once it unmounts, and pages the cache
/// let go of read back from the disk.
fn ext4_read_write() -> TestResult {
    const LEN: usize = 5 * PAGE_SIZE + 300;
    let (device, ram) = ram_device(writable_image(), 128);
    let fs = ext4fs::mount(device, String::from("ram"), false)
        .map_err(|_| "the image did not mount read-write")?;
    let root = fs.root();
    let before = fs.stats().ok_or("no statfs counts")?;
    let dir = root
        .create(b"dir", new_node(vfs::NodeKind::Directory))
        .map_err(|_| "mkdir failed")?;
    let file = dir
        .create(b"data", new_node(vfs::NodeKind::Regular))
        .map_err(|_| "creating a file failed")?;
    check(
        root.known().is_some() && dir.known().is_some() && file.known().is_none(),
        "only directories should take part in the table of names",
    )?;
    dir.setattr(&vfs::SetAttr {
        perm: Some(0o700),
        ..vfs::SetAttr::default()
    })
    .map_err(|_| "chmod of a directory failed")?;
    check(
        dir.known().is_some() && file.lookup(b"child").err() == Some(Errno::ENOTDIR),
        "an inode changed type after chmod",
    )?;
    let data = pattern(3, LEN);
    file.write_at(vfs::WriteAt::Offset(0), &data)
        .map_err(|_| "writing failed")?;
    file.fsync(false).map_err(|_| "fsync failed")?;
    let after = fs.stats().ok_or("no statfs counts")?;
    check(
        after.free_blocks + 6 <= before.free_blocks,
        "statfs did not count the blocks the file took",
    )?;
    dir.link(b"again", &file).map_err(|_| "link failed")?;
    dir.rename(b"data", &root, b"moved", vfs::RenameMode::NoReplace)
        .map_err(|_| "rename failed")?;
    let inline = root.lookup(b"inline").map_err(|_| "no inline file")?;
    inline
        .write_at(vfs::WriteAt::End, &pattern(4, 2 * PAGE_SIZE))
        .map_err(|_| "growing the inline file failed")?;
    inline
        .setattr(&vfs::SetAttr {
            size: Some(100),
            ..vfs::SetAttr::default()
        })
        .map_err(|_| "truncate failed")?;
    let many = root.lookup(b"many").map_err(|_| "no htree directory")?;
    for i in 0..200 {
        many.unlink(format!("name-{i}").as_bytes())
            .map_err(|_| "unlink failed")?;
    }
    root.rmdir(b"many").map_err(|_| "rmdir failed")?;
    fs.sync().map_err(|_| "sync failed")?;

    // Clean pages go back under pressure and read back from the disk.
    check(ext4fs::reclaim(usize::MAX) > 0, "reclaim let go of no page")?;
    ram.served.lock().clear();
    let mut back = vec![0u8; LEN];
    check(
        file.read_at(0, &mut back) == Ok(LEN) && back == data,
        "a reclaimed page read back otherwise than written",
    )?;
    check(
        ram.served.lock().iter().any(|&(op, ..)| op == Op::Read),
        "reclaim kept the file's pages",
    )?;
    drop((file, inline, many, dir, root));
    fs.unmounted();
    drop(fs);

    let image = core::mem::take(&mut *ram.bytes.lock());
    let fs = ext4::Filesystem::open(ImageSource(&image), ext4::Options { read_only: true })
        .map_err(|_| "the image did not open after unmounting")?;
    let read = |path: &[&[u8]]| -> Result<Vec<u8>, &'static str> {
        let mut inode = fs.root().map_err(|_| "no root")?;
        for name in path {
            let entry = fs
                .lookup(&inode, name)
                .map_err(|_| "a lookup failed")?
                .ok_or("a name is missing on disk")?;
            inode = fs.inode(entry.ino).map_err(|_| "no inode")?;
        }
        let mut buf = vec![0u8; inode.size as usize];
        fs.read(&inode, 0, &mut buf).map_err(|_| "a read failed")?;
        Ok(buf)
    };
    check(
        read(&[b"moved"])? == data,
        "the renamed file differs on disk",
    )?;
    check(
        read(&[b"dir", b"again"])? == data,
        "the link differs on disk",
    )?;
    let mut inline = b"kept in the inode".to_vec();
    inline.extend_from_slice(&pattern(4, 2 * PAGE_SIZE));
    inline.truncate(100);
    check(
        read(&[b"inline"])? == inline,
        "the truncated file differs on disk",
    )?;
    let root = fs.root().map_err(|_| "no root")?;
    check(
        fs.lookup(&root, b"many").ok().flatten().is_none(),
        "a removed directory is still on disk",
    )
}

/// While the disk is busy with a commit that a full transaction started,
/// changes go on, but only until the next transaction is full.
fn ext4_commit_under_way() -> TestResult {
    /// Without a journal a transaction takes 4096 blocks, and a directory
    /// changes a block and a quarter: two transactions hold fewer than this.
    const DIRS: usize = 7500;
    const EACH: usize = 100;
    /// More than one transaction holds.
    const PAST_ONE: usize = 4000;
    const LONGEST: Duration = Duration::from_secs(20);
    /// Keeps the writes it gets for itself while it is told to.
    struct Slow {
        ram: Arc<RamDisk>,
        slow: AtomicBool,
        kept: IrqSpinLock<Vec<Request>>,
    }
    impl Driver for Slow {
        fn submit(&self, requests: Vec<Request>) {
            let (kept, served) = requests
                .into_iter()
                .partition(|it| it.op != Op::Read && self.slow.load(Ordering::Acquire));
            self.kept.lock().extend::<Vec<_>>(kept);
            self.ram.submit(served);
        }
    }
    /// Lets the disk go on however the test ends.
    struct GoesOn(Arc<Slow>);
    impl Drop for GoesOn {
        fn drop(&mut self) {
            self.0.slow.store(false, Ordering::Release);
            let kept = core::mem::take(&mut *self.0.kept.lock());
            self.0.ram.submit(kept);
        }
    }
    let within = |what: &'static str, is_so: &dyn Fn() -> bool| {
        let end = time::now() + LONGEST;
        while !is_so() {
            check(time::now() < end, what)?;
            sched::sleep(Duration::from_millis(1));
        }
        Ok(())
    };

    let mut builder = Builder::new(Options {
        block_size: 1024,
        blocks: 16384,
        inodes_per_group: 4096,
        ..Options::default()
    });
    for i in 0..DIRS / EACH {
        builder.dir(ROOT, format!("{i}").as_bytes(), DirFormat::Linear);
    }
    let image = builder.finish();
    let size = image.len() as u64;
    let ram = Arc::new(RamDisk {
        bytes: IrqSpinLock::new(image),
        limits: spin::Once::new(),
        served: IrqSpinLock::new(Vec::new()),
    });
    let driver = Arc::new(Slow {
        ram: ram.clone(),
        slow: AtomicBool::new(false),
        kept: IrqSpinLock::new(Vec::new()),
    });
    let (device, _) = ram_device_with(Vec::new(), size, |disk| {
        disk.driver = crate::block::Backend::Hardware(driver.clone());
    });
    let fs = ext4fs::mount(device, String::from("ram"), false)
        .map_err(|_| "the image did not mount read-write")?;

    driver.slow.store(true, Ordering::Release);
    let busy = GoesOn(driver.clone());
    let made = Arc::new(AtomicUsize::new(0));
    let maker = Join::new();
    {
        let (root, made) = (fs.root(), made.clone());
        maker.spawn(move || {
            for i in 0..DIRS / EACH {
                let dir = root
                    .lookup(format!("{i}").as_bytes())
                    .map_err(|_| "a directory of the image is missing")?;
                for j in 0..EACH {
                    dir.create(
                        format!("{j}").as_bytes(),
                        new_node(vfs::NodeKind::Directory),
                    )
                    .map_err(|_| "mkdir failed")?;
                    made.fetch_add(1, Ordering::Release);
                    // As a program does that goes back to user space.
                    sched::yield_now();
                }
            }
            Ok(())
        })?;
    }
    let so_far = || made.load(Ordering::Acquire);
    let watched = (|| {
        within("a full transaction started no commit", &|| {
            !driver.kept.lock().is_empty()
        })?;
        // The commit takes the transaction out before its first write. By
        // then the next one may be nearly full, and `before` near the end.
        let before = so_far();
        within("changes waited for the disk", &|| {
            so_far() >= PAST_ONE.min(before + 5 * EACH)
        })?;
        let last = AtomicUsize::new(so_far());
        within("changes never stopped", &|| {
            sched::sleep(Duration::from_millis(100));
            last.swap(so_far(), Ordering::Relaxed) == so_far()
        })?;
        check(so_far() < DIRS, "a transaction grew past its limit")
    })();
    // Also after a failure: neither the thread nor a commit may run into the
    // tests after this one.
    drop(busy);
    let all_made = maker.wait(1);
    fs.unmounted();
    drop(fs);
    watched?;
    all_made?;

    let image = core::mem::take(&mut *ram.bytes.lock());
    let fs = ext4::Filesystem::open(ImageSource(&image), ext4::Options { read_only: true })
        .map_err(|_| "the image did not open after unmounting")?;
    let root = fs.root().map_err(|_| "no root")?;
    for i in 0..DIRS / EACH {
        let entry = fs.lookup(&root, format!("{i}").as_bytes());
        let entry = entry.ok().flatten().ok_or("a directory is missing")?;
        let dir = fs.inode(entry.ino).map_err(|_| "no inode")?;
        check(
            usize::from(dir.links) == 2 + EACH,
            "a directory made meanwhile is not on the disk",
        )?;
    }
    Ok(())
}

/// An `fsync` waits for the commit that its file is in, by whomever, and for
/// no other. It flushes the data that no commit has, and fails after a commit
/// that failed.
fn ext4_sync_beside_commits() -> TestResult {
    const LONGEST: Duration = Duration::from_secs(20);
    const SERVES: usize = 0;
    const HOLDS: usize = 1;
    const FAILS: usize = 2;
    /// Does with what is not a read as it is told.
    struct Told {
        ram: Arc<RamDisk>,
        mode: AtomicUsize,
        held: IrqSpinLock<Vec<Request>>,
    }
    impl Told {
        fn serve(&self) {
            self.mode.store(SERVES, Ordering::Release);
            let held = core::mem::take(&mut *self.held.lock());
            self.ram.submit(held);
        }
    }
    impl Driver for Told {
        fn submit(&self, requests: Vec<Request>) {
            for request in requests {
                match self.mode.load(Ordering::Acquire) {
                    HOLDS if request.op != Op::Read => self.held.lock().push(request),
                    FAILS if request.op != Op::Read => request.done.complete(false),
                    _ => self.ram.submit(vec![request]),
                }
            }
        }
    }
    /// Lets the disk go on however the test ends.
    struct GoesOn(Arc<Told>);
    impl Drop for GoesOn {
        fn drop(&mut self) {
            self.0.serve();
        }
    }
    let within = |what: &'static str, is_so: &dyn Fn() -> bool| {
        let end = time::now() + LONGEST;
        while !is_so() {
            check(time::now() < end, what)?;
            sched::sleep(Duration::from_millis(1));
        }
        Ok(())
    };

    // Without a journal there is no transaction to be done with.
    let mut builder = Builder::new(Options {
        block_size: 1024,
        blocks: 4096,
        ..Options::default()
    });
    builder.journal(1024);
    let image = builder.finish();
    let size = image.len() as u64;
    let ram = Arc::new(RamDisk {
        bytes: IrqSpinLock::new(image),
        limits: spin::Once::new(),
        served: IrqSpinLock::new(Vec::new()),
    });
    let driver = Arc::new(Told {
        ram: ram.clone(),
        mode: AtomicUsize::new(SERVES),
        held: IrqSpinLock::new(Vec::new()),
    });
    let (device, _) = ram_device_with(Vec::new(), size, |disk| {
        disk.driver = crate::block::Backend::Hardware(driver.clone());
    });
    let fs = ext4fs::mount(device, String::from("ram"), false)
        .map_err(|_| "the image did not mount read-write")?;
    let root = fs.root();
    let create = |name: &[u8]| {
        root.create(name, new_node(vfs::NodeKind::Regular))
            .map_err(|_| "creating a file failed")
    };
    let durable = create(b"durable")?;
    durable
        .write_at(vfs::WriteAt::Offset(0), &pattern(1, PAGE_SIZE))
        .map_err(|_| "writing failed")?;
    durable.fsync(false).map_err(|_| "fsync failed")?;

    // Two threads sync a file of the transaction that the disk is held at.
    let late = create(b"late")?;
    driver.mode.store(HOLDS, Ordering::Release);
    let goes_on = GoesOn(driver.clone());
    let (synced, syncers) = (Arc::new(AtomicUsize::new(0)), Join::new());
    let sync = |file: Arc<dyn vfs::Inode>, datasync: bool, count: &Arc<AtomicUsize>| {
        let count = count.clone();
        syncers.spawn(move || {
            let result = file.fsync(datasync).map_err(|_| "a sync failed");
            count.fetch_add(1, Ordering::AcqRel);
            result
        })
    };
    sync(late.clone(), false, &synced)?;
    within("an fsync started no commit", &|| {
        !driver.held.lock().is_empty()
    })?;
    sync(late, false, &synced)?;
    let others = Arc::new(AtomicUsize::new(0));
    sync(durable.clone(), true, &others)?;
    within(
        "an fdatasync waited for the commit of another file",
        &|| others.load(Ordering::Acquire) == 1,
    )?;
    sched::sleep(Duration::from_millis(100));
    check(
        synced.load(Ordering::Acquire) == 0,
        "an fsync did not wait for the commit that its file is in",
    )?;
    drop(goes_on);
    syncers.wait(3)?;

    // Written in place, so that there is nothing to commit for it.
    durable
        .write_at(vfs::WriteAt::Offset(0), &pattern(2, PAGE_SIZE))
        .map_err(|_| "writing failed")?;
    ram.served.lock().clear();
    durable.fsync(true).map_err(|_| "fdatasync failed")?;
    let served: Vec<Op> = ram.served.lock().iter().map(|&(op, ..)| op).collect();
    check(
        served.contains(&Op::Write) && served.last() == Some(&Op::Flush),
        "an fdatasync did not flush the data it wrote",
    )?;

    let lost = create(b"lost")?;
    driver.mode.store(FAILS, Ordering::Release);
    check(
        lost.fsync(false).is_err(),
        "an fsync did not tell that its commit failed",
    )?;
    driver.serve();
    check(
        lost.fsync(false).is_err(),
        "a transaction counts as durable after its commit failed",
    )
}

/// A file unlinked while open keeps its data until the last reference
/// goes, and its inode and blocks are free once it does.
fn ext4_unlinked_while_open() -> TestResult {
    let (device, _) = ram_device(writable_image(), 128);
    let fs = ext4fs::mount(device, String::from("ram"), false)
        .map_err(|_| "the image did not mount read-write")?;
    let root = fs.root();
    fs.sync().map_err(|_| "sync failed")?;
    let before = fs.stats().ok_or("no statfs counts")?;
    let file = root
        .create(b"doomed", new_node(vfs::NodeKind::Regular))
        .map_err(|_| "creating a file failed")?;
    let data = pattern(9, 8 * PAGE_SIZE);
    file.write_at(vfs::WriteAt::Offset(0), &data)
        .map_err(|_| "writing failed")?;
    root.unlink(b"doomed").map_err(|_| "unlink failed")?;
    fs.sync().map_err(|_| "sync failed")?;
    let mut back = vec![0u8; data.len()];
    check(
        file.read_at(0, &mut back) == Ok(data.len()) && back == data,
        "an unlinked open file lost its data",
    )?;
    check(
        fs.stats().ok_or("no statfs counts")?.free_blocks < before.free_blocks,
        "an unlinked open file's blocks went back early",
    )?;
    drop(file);
    fs.sync().map_err(|_| "sync failed")?;
    let after = fs.stats().ok_or("no statfs counts")?;
    check(
        after.free_blocks == before.free_blocks && after.free_files == before.free_files,
        "the last reference went and the file's space did not come back",
    )
}

/// Runs `work` with `hook` at the points where a search for room can lose to
/// others, for as long as it is the calling thread that comes to them.
fn with_pauses<T>(
    hook: impl Fn(ext4fs::pause::Point) + Send + Sync + 'static,
    work: impl FnOnce() -> T,
) -> T {
    let me = sched::current().id();
    ext4fs::pause::set(Some(Arc::new(move |point| {
        if sched::current().id() == me {
            hook(point);
        }
    })));
    let result = work();
    ext4fs::pause::set(None);
    result
}

/// A thread that does a thing when it is told to.
struct Other {
    wanted: AtomicUsize,
    done: AtomicUsize,
    over: AtomicBool,
    join: Arc<Join>,
}

impl Other {
    fn start(
        mut work: impl FnMut() -> TestResult + Send + 'static,
    ) -> Result<Arc<Self>, &'static str> {
        let other = Arc::new(Self {
            wanted: AtomicUsize::new(0),
            done: AtomicUsize::new(0),
            over: AtomicBool::new(false),
            join: Join::new(),
        });
        let told = other.clone();
        other.join.spawn(move || {
            loop {
                // What it was told to do before the end is still done.
                let over = told.over.load(Ordering::Acquire);
                if told.done.load(Ordering::Relaxed) < told.wanted.load(Ordering::Acquire) {
                    work()?;
                    told.done.fetch_add(1, Ordering::Release);
                } else if over {
                    return Ok(());
                } else {
                    sched::sleep(Duration::from_millis(1));
                }
            }
        })?;
        Ok(other)
    }

    /// Has it work once more, and gives it a moment for that. Returns whether
    /// it is through by then, which it is not if it waits for the caller.
    fn work(&self) -> bool {
        let goal = self.wanted.fetch_add(1, Ordering::Release) + 1;
        let end = time::now() + Duration::from_millis(200);
        while self.done.load(Ordering::Acquire) < goal && time::now() < end {
            sched::sleep(Duration::from_millis(1));
        }
        self.done.load(Ordering::Acquire) >= goal
    }

    fn end(&self) -> TestResult {
        self.over.store(true, Ordering::Release);
        self.join.wait(1)
    }
}

/// A new disk in memory, mounted to write.
fn small_disk() -> Result<Arc<ext4fs::Ext4Fs>, &'static str> {
    let (device, _) = ram_device(writable_image(), 128);
    ext4fs::mount(device, String::from("ram"), false)
        .map_err(|_| "the image did not mount read-write")
}

/// Makes a file of `len` bytes at `name` and removes it.
fn make_and_remove(root: &Arc<dyn vfs::Inode>, name: &[u8], len: u64) -> Result<(), Errno> {
    let file = root.create(name, new_node(vfs::NodeKind::Regular))?;
    let made = file.fallocate(FallocFlags(0), 0, len);
    drop(file);
    root.unlink(name)?;
    made
}

/// A file finds room on a disk that has it for this file and three others at
/// any time, though somebody else makes and removes three whenever the caller
/// is about to try: once it has its turn to commit, then after each commit.
fn ext4_room_beside_others() -> TestResult {
    use ext4fs::pause::Point;
    /// A quarter of the disk finds no room beside three of them, for what is
    /// kept for extents, until a commit gives the blocks of one back.
    const FILES: u64 = 4;

    for tries in [1, usize::MAX] {
        let (device, _) = ram_device(writable_image(), 128);
        let fs = ext4fs::mount(device, String::from("ram"), false)
            .map_err(|_| "the image did not mount read-write")?;
        let root = fs.root();
        fs.sync().map_err(|_| "sync failed")?;
        let free = fs.stats().ok_or("no statfs counts")?.free_blocks;
        let len = free / FILES * PAGE;
        let three = {
            let root = root.clone();
            move |name: &[u8]| (1..FILES).try_for_each(|_| make_and_remove(&root, name, len))
        };

        let mine = root
            .create(b"mine", new_node(vfs::NodeKind::Regular))
            .map_err(|_| "create failed")?;
        three(b"first").map_err(|_| "no room on an empty disk")?;
        let other = Other::start(move || three(b"other").map_err(|_| "the others found no room"))?;
        let turns = Arc::new(AtomicUsize::new(0));
        let hook = {
            let (fs, other, turns) = (fs.clone(), other.clone(), turns.clone());
            move |point| match point {
                // Somebody else commits first.
                Point::NoRoom => drop(fs.sync()),
                Point::Turn if turns.fetch_add(1, Ordering::Relaxed) < tries => {
                    other.work();
                }
                _ => {}
            }
        };
        let made = with_pauses(hook, || mine.fallocate(FallocFlags(0), 0, len));
        drop(mine);
        let removed = root.unlink(b"mine");
        other.end()?;
        check(
            turns.load(Ordering::Relaxed) != 0,
            "the file found room without a commit",
        )?;
        check(made.is_ok(), "no room beside files that others remove")?;
        check(removed.is_ok(), "unlink failed")?;
        fs.unmounted();
    }
    Ok(())
}

/// An inode that comes back goes to the one who waits for it, not to one who
/// asks for it later.
fn ext4_inode_beside_others() -> TestResult {
    use ext4fs::pause::Point;

    let image = Builder::new(Options {
        blocks: 768,
        inodes_per_group: 32,
        ..Options::default()
    });
    let (device, _) = ram_device(image.finish(), 128);
    let fs = ext4fs::mount(device, String::from("ram"), false)
        .map_err(|_| "the image did not mount read-write")?;
    let root = fs.root();
    let create = |name: &[u8]| {
        root.create(name, new_node(vfs::NodeKind::Regular))
            .map(drop)
    };
    let mut files = 0;
    while create(format!("file-{files}").as_bytes()).is_ok() {
        files += 1;
    }
    check(files > 1, "no inode on an empty disk")?;

    // The other gets the inode of the caller's file in the end.
    let other = {
        let root = root.clone();
        Other::start(move || loop {
            // Until that file is gone there may be none for the other.
            let is_last = root.lookup(b"file-1").is_err();
            let made = root.create(b"other", new_node(vfs::NodeKind::Regular));
            if made.is_ok() || is_last {
                return check(made.is_ok(), "the other found no inode");
            }
            sched::sleep(Duration::from_millis(1));
        })?
    };
    let hook = {
        let (root, other) = (root.clone(), other.clone());
        let turns = AtomicUsize::new(0);
        move |point| match point {
            Point::NoRoom => drop(root.unlink(b"file-0")),
            Point::Turn if turns.fetch_add(1, Ordering::Relaxed) == 0 => {
                other.work();
            }
            _ => {}
        }
    };
    let made = with_pauses(hook, || create(b"mine"));
    // The other may be anywhere on its way to the commit that it waits for.
    let removed = root.unlink(b"file-1");
    other.end()?;
    check(made.is_ok(), "somebody else took the inode")?;
    check(removed.is_ok(), "unlink failed")?;
    fs.unmounted();
    Ok(())
}

/// Changes of names come to an end though others fill the transaction whenever
/// one is about to look for room in it: with its turn to commit too, and after
/// its own commit.
fn ext4_names_beside_others() -> TestResult {
    use ext4fs::pause::Point;
    /// More inode blocks than a transaction may have in a journal of 256, of
    /// 16 inodes each.
    const BLOCKS: usize = 80;
    /// Two before it asks for its turn and two with it.
    const TRIES: usize = 4;

    let mut image = Builder::new(Options {
        inodes_per_group: 2048,
        ..Options::default()
    });
    image.journal(256);
    let many = image.dir(ROOT, b"many", DirFormat::Htree { levels: 1 });
    for i in 0..16 * BLOCKS {
        image.file(many, format!("name-{i}").as_bytes(), b"");
    }
    let (device, _) = ram_device(image.finish(), 128);
    let fs = ext4fs::mount(device, String::from("ram"), false)
        .map_err(|_| "the image did not mount read-write")?;
    let root = fs.root();
    let many = root.lookup(b"many").map_err(|_| "no directory")?;
    let files: Result<Vec<_>, _> = (0..BLOCKS)
        .map(|i| many.lookup(format!("name-{}", 16 * i).as_bytes()))
        .collect();
    let files = files.map_err(|_| "a file is missing")?;

    let tries = Arc::new(AtomicUsize::new(0));
    let hook = {
        let tries = tries.clone();
        move |point| {
            if point != Point::Transaction {
                return;
            }
            tries.fetch_add(1, Ordering::Relaxed);
            // What changes no names asks for no room, and leaves the commit
            // to others if it must not wait.
            let perm = vfs::SetAttr {
                perm: Some(0o600),
                ..vfs::SetAttr::default()
            };
            for file in &files {
                let _ = sched::attempt(|| file.setattr(&perm));
            }
        }
    };
    let most = Arc::new(AtomicUsize::new(0));
    let change = |result: Result<(), Errno>| {
        most.fetch_max(tries.swap(0, Ordering::Relaxed), Ordering::Relaxed);
        result
    };
    let changed = with_pauses(hook, || -> Result<(), Errno> {
        let made = root.create(b"file", new_node(vfs::NodeKind::Regular));
        change(made.as_ref().map(drop).map_err(|&err| err))?;
        change(root.link(b"link", &made?))?;
        let how = vfs::RenameMode::Replace;
        change(root.rename(b"file", &root, b"moved", how))?;
        change(root.unlink(b"moved"))?;
        change(root.unlink(b"link"))?;
        let made = root.create(b"dir", new_node(vfs::NodeKind::Directory));
        change(made.map(drop))?;
        change(root.rmdir(b"dir"))
    });
    check(changed.is_ok(), "a change failed for want of a transaction")?;
    let most = most.load(Ordering::Relaxed);
    check(most > 1, "no change had to wait for a transaction")?;
    check(most <= TRIES, "others held a change off")?;
    fs.unmounted();
    Ok(())
}

/// A change of names that is about to begin when a remount makes the
/// filesystem read-only fails, and changes nothing.
fn ext4_names_beside_a_remount() -> TestResult {
    use ext4fs::pause::Point;
    let (device, _) = ram_device(writable_image(), 128);
    let fs = ext4fs::mount(device, String::from("ram"), false)
        .map_err(|_| "the image did not mount read-write")?;
    let root = fs.root();
    let made = root.create(b"file", new_node(vfs::NodeKind::Regular));
    let file = made.map_err(|_| "creating a file failed")?;
    let made = root.create(b"dir", new_node(vfs::NodeKind::Directory));
    made.map_err(|_| "creating a directory failed")?;
    let how = vfs::RenameMode::Replace;
    let create = || {
        let made = root.create(b"new", new_node(vfs::NodeKind::Regular));
        made.map(drop)
    };
    let link = || root.link(b"new", &file);
    let rename = || root.rename(b"file", &root, b"new", how);
    let unlink = || root.unlink(b"file");
    let rmdir = || root.rmdir(b"dir");
    let changes: [&dyn Fn() -> Result<(), Errno>; 5] = [&create, &link, &rename, &unlink, &rmdir];
    for change in changes {
        let has_remounted = Arc::new(AtomicBool::new(false));
        let hook = {
            let (fs, has_remounted) = (fs.clone(), has_remounted.clone());
            move |point| {
                if point == Point::Transaction && !has_remounted.load(Ordering::Relaxed) {
                    has_remounted.store(fs.remount(true).is_ok(), Ordering::Relaxed);
                }
            }
        };
        let changed = with_pauses(hook, change);
        check(
            has_remounted.load(Ordering::Relaxed),
            "no remount came between",
        )?;
        check(
            changed == Err(Errno::EROFS),
            "a change went into a filesystem that is read-only",
        )?;
        fs.remount(false).map_err(|_| "no way back to read-write")?;
        check(root.lookup(b"new").is_err(), "a new name is there")?;
        check(root.lookup(b"file").is_ok(), "the file is gone")?;
        check(root.lookup(b"dir").is_ok(), "the directory is gone")?;
    }
    fs.unmounted();
    Ok(())
}

/// A name that is made while somebody looks for it on the disk is there for
/// everybody after that: the look does not leave behind that there is none.
fn ext4_lookup_beside_create() -> TestResult {
    use ext4fs::pause::Point;
    let fs = small_disk()?;
    let root = fs.root();
    let other = {
        let root = root.clone();
        Other::start(move || {
            let made = root.create(b"new", new_node(vfs::NodeKind::Regular));
            made.map(drop).map_err(|_| "create failed")
        })?
    };
    let hook = {
        let other = other.clone();
        move |point| {
            if point == Point::Looked {
                other.work();
            }
        }
    };
    let found = with_pauses(hook, || root.lookup(b"new"));
    other.end()?;
    check(
        found.is_ok() || found.err() == Some(Errno::ENOENT),
        "the lookup failed",
    )?;
    check(root.lookup(b"new").is_ok(), "a new name is not there")?;
    fs.unmounted();
    Ok(())
}

/// A file that goes between the read of its inode and the look for its node is
/// gone for who asked for it, by its handle or by its name. The next file with
/// its number is another one.
fn ext4_handle_beside_removal() -> TestResult {
    use ext4fs::pause::Point;
    for (by_name, is_reused) in [(false, false), (false, true), (true, false), (true, true)] {
        let fs = small_disk()?;
        let root = fs.root();
        let old = root.create(b"old", new_node(vfs::NodeKind::Regular));
        let old = old.map_err(|_| "create failed")?;
        let (ino, handle) = (old.metadata().ino, old.handle().ok_or("no handle")?);
        drop(old);
        fs.sync().map_err(|_| "sync failed")?;
        ext4fs::forget_unused(usize::MAX);

        let other = {
            let root = root.clone();
            Other::start(move || {
                root.unlink(b"old").map_err(|_| "unlink failed")?;
                if is_reused {
                    let made = root.create(b"new", new_node(vfs::NodeKind::Directory));
                    made.map_err(|_| "mkdir failed")?;
                }
                Ok(())
            })?
        };
        let hook = {
            let (other, is_first) = (other.clone(), AtomicBool::new(true));
            move |point| {
                if point == Point::Found && is_first.swap(false, Ordering::Relaxed) {
                    other.work();
                }
            }
        };
        let found = with_pauses(hook, || match by_name {
            true => root.lookup(b"old"),
            false => fs.by_handle(&handle),
        });
        other.end()?;
        let gone = if by_name {
            Errno::ENOENT
        } else {
            Errno::ESTALE
        };
        check(found.err() == Some(gone), "a file that is gone was found")?;
        if !is_reused {
            let made = root.create(b"new", new_node(vfs::NodeKind::Directory));
            made.map_err(|_| "mkdir failed")?;
        }
        let new = root.lookup(b"new").map_err(|_| "no new directory")?;
        let new = new.metadata();
        check(new.ino == ino, "the number was not used again")?;
        check(
            new.file_type == vfs::FileType::Directory,
            "a new directory is the file that had its number",
        )?;
        fs.unmounted();
    }
    Ok(())
}

/// A commit waits for a change of names that has begun.
fn ext4_commit_beside_names() -> TestResult {
    use ext4fs::pause::Point;
    let fs = small_disk()?;
    let root = fs.root();
    fs.sync().map_err(|_| "sync failed")?;
    let other = {
        let fs = fs.clone();
        Other::start(move || fs.sync().map_err(|_| "sync failed"))?
    };
    let has_come_between = Arc::new(AtomicBool::new(false));
    let shared = Arc::new(AtomicUsize::new(0));
    let hook = {
        let (other, between, shared) = (other.clone(), has_come_between.clone(), shared.clone());
        move |point| {
            if point == Point::Beside {
                shared.fetch_add(1, Ordering::Relaxed);
                between.fetch_or(other.work(), Ordering::Relaxed);
            }
        }
    };
    let changed = with_pauses(hook, || -> Result<(), Errno> {
        root.create(b"file", new_node(vfs::NodeKind::Regular))?;
        root.create(b"dir", new_node(vfs::NodeKind::Directory))?;
        root.rename(b"file", &root, b"moved", vfs::RenameMode::Replace)?;
        root.unlink(b"moved")?;
        root.rmdir(b"dir")
    });
    other.end()?;
    check(changed.is_ok(), "a change failed")?;
    check(
        shared.load(Ordering::Relaxed) == 5,
        "a change had the filesystem alone on an empty disk",
    )?;
    check(
        !has_come_between.load(Ordering::Relaxed),
        "a transaction ended in the middle of a change",
    )?;
    fs.unmounted();
    Ok(())
}

/// The length in pages of the longest file that `fs` has room for.
fn longest_file(fs: &ext4fs::Ext4Fs) -> Result<u64, &'static str> {
    let root = fs.root();
    fs.sync().map_err(|_| "sync failed")?;
    let mut pages = fs.stats().ok_or("no statfs counts")?.free_blocks;
    let file = root.create(b"probe", new_node(vfs::NodeKind::Regular));
    let file = file.map_err(|_| "create failed")?;
    while file.fallocate(FallocFlags(0), 0, pages * PAGE).is_err() {
        pages -= 1;
        check(pages != 0, "no room on an empty disk")?;
    }
    drop(file);
    root.unlink(b"probe").map_err(|_| "unlink failed")?;
    fs.sync().map_err(|_| "sync failed")?;
    Ok(pages)
}

/// Who claims what a commit frees gets it all, though a change of names that
/// may take a block of it is just about to begin.
fn ext4_claim_beside_names() -> TestResult {
    use ext4fs::pause::Point;
    let fs = small_disk()?;
    let root = fs.root();
    let mine = root.create(b"mine", new_node(vfs::NodeKind::Regular));
    let mine = mine.map_err(|_| "create failed")?;
    let pages = longest_file(&fs)?;
    // So that the file needs the commit, and names do not.
    make_and_remove(&root, b"first", pages / 2 * PAGE).map_err(|_| "no room for half")?;

    let me = sched::current().id();
    let claims = Arc::new(AtomicBool::new(false));
    let is_over = Arc::new(AtomicBool::new(false));
    let wait_for = |flag: &AtomicBool| {
        let end = time::now() + Duration::from_millis(500);
        while !flag.load(Ordering::Acquire) && time::now() < end {
            sched::sleep(Duration::from_millis(1));
        }
    };
    let other = Other::start(move || {
        let made = mine.fallocate(FallocFlags(0), 0, pages * PAGE);
        check(made.is_ok(), "somebody else took what was claimed")
    })?;
    ext4fs::pause::set(Some({
        let (claims, is_over, other) = (claims.clone(), is_over.clone(), other.clone());
        let is_first = AtomicBool::new(true);
        Arc::new(move |point| match (point, sched::current().id() == me) {
            (Point::Share, true) if is_first.swap(false, Ordering::Relaxed) => {
                other.wanted.fetch_add(1, Ordering::Release);
                wait_for(&claims);
            }
            // It has claimed what it needs.
            (Point::Turn, false) if !claims.swap(true, Ordering::AcqRel) => wait_for(&is_over),
            _ => {}
        })
    }));
    // It waits for its turn, and may find no room after the file.
    let made = root.create(b"dir", new_node(vfs::NodeKind::Directory));
    is_over.store(true, Ordering::Release);
    let ended = other.end();
    ext4fs::pause::set(None);
    ended?;
    check(claims.load(Ordering::Relaxed), "the file claimed nothing")?;
    check(
        made.is_ok() || made.err() == Some(Errno::ENOSPC),
        "mkdir failed",
    )?;
    fs.unmounted();
    Ok(())
}

/// Written data is not promised the blocks that a change of names, which has
/// begun, may still take.
fn ext4_promise_beside_names() -> TestResult {
    use ext4fs::pause::Point;
    let fs = small_disk()?;
    let root = fs.root();
    let made = root.create(b"written", new_node(vfs::NodeKind::Regular));
    let written = made.map_err(|_| "create failed")?;
    let pages = longest_file(&fs)?;
    // The last few of what fits are written, the rest is another file's.
    const LAST: u64 = 8;
    let rest = root.create(b"rest", new_node(vfs::NodeKind::Regular));
    let rest = rest.map_err(|_| "create failed")?;
    rest.fallocate(FallocFlags(0), 0, (pages - LAST) * PAGE)
        .map_err(|_| "no room for the rest")?;
    let other = {
        let written = written.clone();
        Other::start(move || {
            let page = [1; PAGE as usize];
            for index in 0..LAST {
                match written.write_at(vfs::WriteAt::Offset(index * PAGE), &page) {
                    Ok(_) | Err(Errno::ENOSPC) => {}
                    Err(_) => return Err("a write failed"),
                }
            }
            Ok(())
        })?
    };
    let shared = Arc::new(AtomicBool::new(false));
    let is_promised = Arc::new(AtomicBool::new(false));
    let hook = {
        let (other, shared, promised) = (other.clone(), shared.clone(), is_promised.clone());
        move |point| {
            if point == Point::Beside && !shared.swap(true, Ordering::Relaxed) {
                promised.store(other.work(), Ordering::Relaxed);
            }
        }
    };
    let made = with_pauses(hook, || {
        root.create(b"dir", new_node(vfs::NodeKind::Directory))
    });
    other.end()?;
    check(made.is_ok(), "mkdir failed")?;
    check(shared.load(Ordering::Relaxed), "mkdir was alone")?;
    check(
        !is_promised.load(Ordering::Relaxed),
        "data was promised the blocks of a change",
    )?;
    let synced = written.fsync(false);
    check(synced.is_ok(), "written data found no room")?;
    fs.unmounted();
    Ok(())
}

/// Threads that make directories at the same time get every block that is not
/// promised to written data, and no other.
fn ext4_names_in_the_last_room() -> TestResult {
    const THREADS: usize = 8;
    const PROMISED: u64 = 8;
    const ROUNDS: usize = 20;
    let fs = small_disk()?;
    let root = fs.root();
    let mut parents = Vec::new();
    for n in 0..THREADS {
        let made = root.create(
            format!("{n}").as_bytes(),
            new_node(vfs::NodeKind::Directory),
        );
        parents.push(made.map_err(|_| "mkdir failed")?);
    }
    let pages = longest_file(&fs)?;
    let rest = root.create(b"rest", new_node(vfs::NodeKind::Regular));
    let rest = rest.map_err(|_| "create failed")?;
    rest.fallocate(FallocFlags(0), 0, (pages - PROMISED - 24) * PAGE)
        .map_err(|_| "no room for the rest")?;

    // How many find room: found out by one thread, then so for all.
    let mut room = usize::MAX;
    for round in 0..=ROUNDS {
        fs.sync().map_err(|_| "sync failed")?;
        let written = root.create(b"written", new_node(vfs::NodeKind::Regular));
        let written = written.map_err(|_| "create failed")?;
        for index in 0..PROMISED {
            let page = [1; PAGE as usize];
            let wrote = written.write_at(vfs::WriteAt::Offset(index * PAGE), &page);
            wrote.map_err(|_| "a write failed")?;
        }
        let made = Arc::new(AtomicUsize::new(0));
        let threads = if round == 0 { 1 } else { THREADS };
        let makers = Join::new();
        for (n, parent) in parents.iter().take(threads).enumerate() {
            let (parent, made) = (parent.clone(), made.clone());
            makers.spawn(move || {
                for i in 0.. {
                    let name = format!("{n}-{i}");
                    match parent.create(name.as_bytes(), new_node(vfs::NodeKind::Directory)) {
                        Ok(_) => made.fetch_add(1, Ordering::Relaxed),
                        Err(Errno::ENOSPC) => return Ok(()),
                        Err(_) => return Err("mkdir failed"),
                    };
                }
                Ok(())
            })?;
        }
        makers.wait(threads)?;
        check(written.fsync(false).is_ok(), "written data found no room")?;
        let made = made.load(Ordering::Relaxed);
        if round == 0 {
            check(made >= THREADS, "there was too little room")?;
            room = made;
        }
        check(made == room, "the threads did not get all that was free")?;
        for (n, parent) in parents.iter().take(threads).enumerate() {
            let mut names = (0..).map(|i| format!("{n}-{i}"));
            while parent
                .rmdir(names.next().ok_or("no name")?.as_bytes())
                .is_ok()
            {}
        }
        drop(written);
        root.unlink(b"written").map_err(|_| "unlink failed")?;
    }
    fs.unmounted();
    Ok(())
}

/// A file that is larger than all that a commit can give back fails without
/// one.
fn ext4_too_large_for_a_commit() -> TestResult {
    let (device, _) = ram_device(writable_image(), 128);
    let fs = ext4fs::mount(device, String::from("ram"), false)
        .map_err(|_| "the image did not mount read-write")?;
    let root = fs.root();
    fs.sync().map_err(|_| "sync failed")?;
    let free = fs.stats().ok_or("no statfs counts")?.free_blocks;
    let len = free / 4 * PAGE;

    // One removed file is open, and the blocks of another wait for a commit.
    let open = root
        .create(b"open", new_node(vfs::NodeKind::Regular))
        .map_err(|_| "create failed")?;
    open.fallocate(FallocFlags(0), 0, len)
        .map_err(|_| "no room on an empty disk")?;
    root.unlink(b"open").map_err(|_| "unlink failed")?;
    make_and_remove(&root, b"gone", len).map_err(|_| "no room beside another file")?;

    let large = root
        .create(b"large", new_node(vfs::NodeKind::Regular))
        .map_err(|_| "create failed")?;
    let turns = Arc::new(AtomicUsize::new(0));
    let hook = {
        let turns = turns.clone();
        move |point| {
            if point == ext4fs::pause::Point::Turn {
                turns.fetch_add(1, Ordering::Relaxed);
            }
        }
    };
    let made = with_pauses(hook, || large.fallocate(FallocFlags(0), 0, free * PAGE));
    check(made == Err(Errno::ENOSPC), "a file larger than the room")?;
    check(
        turns.load(Ordering::Relaxed) == 1,
        "commits for room that they cannot make",
    )?;
    drop((open, large));
    fs.unmounted();
    Ok(())
}

/// Runs `work` while no memory is left for the contents of files.
pub(super) fn short_of_memory<T>(work: impl FnOnce() -> T) -> Result<T, &'static str> {
    short_but_for(0, work)
}

/// Runs `work` while `spare` pages are left for the contents of files.
fn short_but_for<T>(spare: usize, work: impl FnOnce() -> T) -> Result<T, &'static str> {
    let mut held = Vec::with_capacity(mm::stats().total_bytes as usize / PAGE_SIZE);
    while let Some(frame) = frame::alloc_frame(frame::Purpose::Contents) {
        held.push(frame);
    }
    let short = Page::uninit().is_err();
    for frame in held.drain(held.len().saturating_sub(spare)..) {
        frame::free_frames(frame, 0);
    }
    let result = work();
    for frame in held {
        frame::free_frames(frame, 0);
    }
    check(short, "memory was left for the contents of files")?;
    Ok(result)
}

/// A journal's worth of writes, and reads of what the cache does not hold,
/// find memory when there is none left for the contents of files.
fn device_short_of_memory() -> TestResult {
    const PAGES: usize = 200;
    let (device, ram) = ram_device(pattern(5, 2 * PAGES * PAGE_SIZE), 128);
    let data = pattern(6, PAGES * PAGE_SIZE);
    let writes: Vec<(u64, &[u8])> = data
        .chunks(PAGE_SIZE)
        .zip(0..)
        .map(|(page, index)| (2 * index * PAGE, page))
        .collect();
    let mut back = vec![0u8; PAGE_SIZE];
    let (written, read) = short_of_memory(|| {
        let written = device.cache.write_many(&device, &writes);
        (written, device.cache.read(&device, PAGE, &mut back))
    })?;
    written.map_err(|_| "writes failed for want of memory")?;
    read.map_err(|_| "a read failed for want of memory")?;
    let before = pattern(5, 2 * PAGES * PAGE_SIZE);
    check(back == before[PAGE_SIZE..][..PAGE_SIZE], "a read differs")?;
    let disk = ram.bytes.lock();
    let intact = |index: usize, page: &[u8]| match index % 2 {
        0 => page == &data[index / 2 * PAGE_SIZE..][..PAGE_SIZE],
        _ => page == &before[index * PAGE_SIZE..][..PAGE_SIZE],
    };
    let mut pages = disk.chunks(PAGE_SIZE).enumerate();
    check(
        pages.all(|(index, page)| intact(index, page)),
        "the disk has something else than was written",
    )
}

/// The device cache keeps nothing that a write made old: not a page that was
/// read ahead while the write was on its way, also when another part of that
/// page was written from it, and not what a failed write should have brought.
fn reads_beside_writes() -> TestResult {
    /// Holds the writes back, or fails them, while it is told to.
    struct Holding {
        ram: Arc<RamDisk>,
        holds: AtomicBool,
        fails: AtomicBool,
        held: IrqSpinLock<Vec<Request>>,
    }
    impl Driver for Holding {
        fn submit(&self, requests: Vec<Request>) {
            for request in requests {
                if request.op == Op::Write && self.fails.load(Ordering::Relaxed) {
                    request.done.complete(false);
                } else if request.op == Op::Write && self.holds.load(Ordering::Relaxed) {
                    self.held.lock().push(request);
                } else {
                    self.ram.submit(vec![request]);
                }
            }
        }
    }
    impl Holding {
        /// Waits for `count` writes that it holds.
        fn wait(&self, count: usize) {
            while self.held.lock().len() < count {
                sched::sleep(Duration::from_millis(1));
            }
        }
        /// Lets the oldest of them go on.
        fn let_go(&self) {
            let oldest = self.held.lock().remove(0);
            self.ram.submit(vec![oldest]);
        }
    }
    const HALF: usize = PAGE_SIZE / 2;
    let before = pattern(5, 8 * PAGE_SIZE);
    let after = pattern(6, PAGE_SIZE);
    let driver = Arc::new(Holding {
        ram: Arc::new(RamDisk {
            bytes: IrqSpinLock::new(before.clone()),
            served: IrqSpinLock::new(Vec::new()),
            limits: spin::Once::new(),
        }),
        holds: AtomicBool::new(true),
        fails: AtomicBool::new(false),
        held: IrqSpinLock::new(Vec::new()),
    });
    let (device, _) = ram_device_with(Vec::new(), 8 * PAGE, |disk| {
        disk.driver = crate::block::Backend::Hardware(driver.clone());
        driver.ram.limits.call_once(|| disk.limits);
    });
    // Writes `range` of the bytes of `after` to the page at `index`.
    let write = |index: u64, range: core::ops::Range<usize>| {
        let (device, data) = (device.clone(), after[range.clone()].to_vec());
        let writer = Join::new();
        writer.spawn(move || {
            let at = index * PAGE + range.start as u64;
            let written = device.cache.write_many(&device, &[(at, &data)]);
            check(written == Ok(()), "a write failed")
        })?;
        Ok::<_, &'static str>(writer)
    };
    let has = |index: u64, bytes: &[u8]| {
        let mut back = vec![0u8; PAGE_SIZE];
        device.cache.read(&device, index * PAGE, &mut back) == Ok(()) && back == bytes
    };
    let was = |index: usize| &before[index * PAGE_SIZE..][..PAGE_SIZE];

    let writer = write(1, 0..PAGE_SIZE)?;
    driver.wait(1);
    check(has(0, was(0)), "the page before a write differs")?;
    check(device.cache.len() > 1, "nothing was read ahead")?;
    driver.let_go();
    writer.wait(1)?;
    check(has(1, &after), "a page read ahead of a write stayed")?;

    device.cache.forget(0..u64::MAX);
    let first = write(3, 0..HALF)?;
    driver.wait(1);
    check(has(2, was(2)), "the page before two writes differs")?;
    let second = write(3, HALF..PAGE_SIZE)?;
    driver.wait(2);
    driver.let_go();
    first.wait(1)?;
    check(
        has(3, &[&after[..HALF], &was(3)[HALF..]].concat()),
        "half a page was not written",
    )?;
    driver.let_go();
    second.wait(1)?;
    check(has(3, &after), "a page read between two writes stayed")?;

    check(has(4, was(4)), "a page that nobody wrote differs")?;
    driver.fails.store(true, Ordering::Relaxed);
    let written = device.cache.write_many(&device, &[(4 * PAGE, &after)]);
    check(written == Err(Errno::EIO), "a write that failed did not")?;
    check(has(4, was(4)), "the cache has what the disk refused")
}

/// Files go, and their directory is read from the disk for it, when there
/// is no memory left for the contents of files.
fn ext4_short_of_memory() -> TestResult {
    let (device, ram) = ram_device(writable_image(), 128);
    let fs = ext4fs::mount(device.clone(), String::from("ram"), false)
        .map_err(|_| "the image did not mount read-write")?;
    let root = fs.root();
    fs.sync().map_err(|_| "sync failed")?;
    device.cache.drop_unused();
    ram.served.lock().clear();
    let removed = short_of_memory(|| {
        let many = root.lookup(b"many")?;
        (0..200).try_for_each(|i| many.unlink(format!("name-{i}").as_bytes()))?;
        root.rmdir(b"many")?;
        fs.sync()
    })?;
    removed.map_err(|err| match err {
        Errno::EIO => "a shortage of memory became an I/O error",
        _ => "removing files failed for want of memory",
    })?;
    let served = |wanted| ram.served.lock().iter().any(|&(op, ..)| op == wanted);
    check(served(Op::Read), "the metadata was in memory")?;
    check(served(Op::Write), "the journal was not written")?;
    check(
        root.lookup(b"many").is_err(),
        "a removed directory is there",
    )
}

/// A thread of the kernel, such as this one, does not fail when it finds no
/// memory at first.
fn kernel_waits_for_memory() -> TestResult {
    let mut tries = 0;
    let got = memory::patiently(|| {
        tries += 1;
        if tries < 4 {
            Err(Errno::ENOMEM)
        } else {
            Ok(tries)
        }
    });
    check(
        got == Ok(4),
        "a thread of the kernel did not wait for memory",
    )
}

/// A loop disk writes to its file, over old blocks and in a hole, and reads
/// it, when no memory is left for the contents of files, and when some is
/// left for the first pages of a request alone.
fn loop_short_of_memory() -> TestResult {
    const PAGES: usize = 24;
    const LEN: usize = PAGES * PAGE_SIZE;
    let (device, ram) = ram_device(writable_image(), 128);
    let fs = ext4fs::mount(device, String::from("ram"), false)
        .map_err(|_| "the image did not mount read-write")?;
    let file = fs
        .root()
        .create(b"disk", new_node(vfs::NodeKind::Regular))
        .map_err(|_| "creating a file failed")?;
    let size = vfs::SetAttr {
        size: Some(4 * LEN as u64),
        ..vfs::SetAttr::default()
    };
    file.setattr(&size).map_err(|_| "truncate failed")?;
    file.write_at(vfs::WriteAt::Offset(0), &pattern(7, 2 * LEN))
        .map_err(|_| "writing failed")?;
    fs.sync().map_err(|_| "sync failed")?;
    let new_pages = || (0..PAGES).map(|_| Page::new().map(Arc::new));
    let memory: Vec<Arc<Page>> = new_pages()
        .collect::<Result<_, _>>()
        .map_err(|_| "no pages")?;
    let blank = vec![0u8; PAGE_SIZE];
    for spare in [0, 5] {
        ext4fs::reclaim(usize::MAX);
        ram.served.lock().clear();
        // The second half is in the hole.
        for at in [LEN / 2, 5 * LEN / 2] {
            let wanted = pattern((spare + at) as u32, LEN);
            for (page, bytes) in memory.iter().zip(wanted.chunks(PAGE_SIZE)) {
                store(page, 0, bytes);
            }
            let sector = at as u64 / SECTOR_SIZE;
            let done = short_but_for(spare, || {
                carry_out(file.clone(), Op::Write, sector, &memory)?;
                memory.iter().for_each(|page| store(page, 0, &blank));
                // What the disk has, not what is still in memory.
                file.fsync(false)?;
                ext4fs::reclaim(usize::MAX);
                carry_out(file.clone(), Op::Read, sector, &memory)
            })?;
            done.map_err(|_| "a loop disk failed for want of memory")?;
            let mut back = vec![0u8; LEN];
            for (page, bytes) in memory.iter().zip(back.chunks_mut(PAGE_SIZE)) {
                page.read(0, bytes);
            }
            check(back == wanted, "a loop disk read otherwise than written")?;
        }
    }
    Ok(())
}

/// The byte offset on disk of logical block `block` of the file or
/// directory `name` in the root.
fn data_offset(image: &[u8], name: &[u8], block: u64) -> Result<usize, &'static str> {
    let fs = ext4::Filesystem::open(ImageSource(image), ext4::Options { read_only: true })
        .map_err(|_| "the image did not open")?;
    let root = fs.root().map_err(|_| "no root")?;
    let entry = fs
        .lookup(&root, name)
        .ok()
        .flatten()
        .ok_or("no such name")?;
    let inode = fs.inode(entry.ino).map_err(|_| "no inode")?;
    let mapping = fs.map(&inode, block).map_err(|_| "no mapping")?;
    let physical = mapping.physical.ok_or("the block is a hole")?;
    Ok(physical as usize * fs.block_size() as usize)
}

struct ImageSource<'a>(&'a [u8]);

impl<'a> ext4::BlockSource for ImageSource<'a> {
    type Bytes = &'a [u8];
    type Locks = crate::fs::ext4::Waiting;

    fn read(&self, offset: u64, len: usize) -> Result<&'a [u8], ext4::Error> {
        let offset = offset as usize;
        self.0.get(offset..offset + len).ok_or(ext4::Error::Io)
    }
}

/// Damaged metadata, a directory block, an extent tree's root in an inode
/// and the superblock, fails the call that meets it with `EUCLEAN` or
/// `EINVAL`, and the rest of the filesystem still reads.
fn ext4_corrupt_metadata() -> TestResult {
    let clean = image();

    // A directory block below the htree root with a byte flipped fails its
    // checksum.
    let mut damaged = clean.clone();
    let below_root = data_offset(&clean, b"many", 1)?;
    damaged[below_root + 40] ^= 0xff;
    let fs = mount(damaged).map_err(|_| "a damaged directory block failed the mount")?;
    let dir = fs
        .root()
        .lookup(b"many")
        .map_err(|_| "the damaged directory is gone")?;
    let mut failed = 0;
    for i in 0..HTREE_ENTRIES {
        match dir.lookup(format!("name-{i}").as_bytes()) {
            Ok(_) => {}
            Err(Errno::EUCLEAN) => failed += 1,
            Err(_) => return Err("a damaged directory block failed otherwise than EUCLEAN"),
        }
    }
    check(failed > 0, "a damaged directory block passed its checksum")?;
    check(
        fs.root().lookup(b"inline").is_ok(),
        "damage in one directory broke another",
    )?;

    // Bytes across the superblock flipped one at a time: the mount fails
    // or works, and never panics.
    let mut image = clean.clone();
    for at in (1024..2048).step_by(61) {
        image[at] ^= 0x5a;
        let (device, ram) = ram_device(image, 128);
        if let Ok(fs) = ext4fs::mount(device, String::from("ram"), true) {
            let _ = fs.root().lookup(b"many");
        }
        image = core::mem::take(&mut *ram.bytes.lock());
        image[at] ^= 0x5a;
    }

    // Garbage in a file's data blocks is data, not metadata: it reads.
    let mut damaged = clean.clone();
    let data = data_offset(&clean, b"sparse", 0)?;
    damaged[data..data + 64].fill(0xee);
    let fs = mount(damaged).map_err(|_| "damaged file data failed the mount")?;
    let file = fs.root().lookup(b"sparse").map_err(|_| "no sparse file")?;
    let mut buf = [0u8; 64];
    file.read_at(0, &mut buf)
        .map_err(|_| "damaged file data did not read")?;
    check(
        buf == [0xee; 64],
        "file data read back otherwise than written",
    )
}

fn disk_links() -> TestResult {
    use crate::block::Partition;
    use crate::fs::disk::{encode, Links};
    use vfs::{tmpfs::Tmpfs, Host};

    struct Clock;
    impl Host for Clock {
        fn now(&self) -> abi::Timespec {
            abi::Timespec::default()
        }
    }
    let fs = Tmpfs::new(Dev::new(0, 42), Arc::new(Clock), 0o755);
    let target = |kind: &str, name: &str| {
        fs.root()
            .lookup(b"disk")
            .ok()?
            .lookup(kind.as_bytes())
            .ok()?
            .lookup(name.as_bytes())
            .ok()?
            .readlink()
            .ok()
    };
    check(
        encode(b"#a+-.0:=@_ /\\\t\xff\xc3\xa9") == r"#a+-.0:=@_\x20\x2f\x5c\x09\xffé",
        "wrong blkid escaping",
    )?;
    let mut ext = vec![0; PAGE_SIZE];
    ext[1080..1082].copy_from_slice(&[0x53, 0xef]);
    ext[1128..1144].fill(0xab);
    ext[1144..1150].copy_from_slice(b"a / b ");
    let (mut first, _) = ram_device(ext.clone(), 8);
    let entry = Partition {
        number: 1,
        label: "Test ESP ".into(),
        uuid: Partition::gpt_uuid(*b"abcdefghijklmnop"),
    };
    Arc::get_mut(&mut first).unwrap().partition = Some(entry);
    let links = Links::create_in(&fs, &first);
    let label = r"a\x20\x2f\x20b";
    let uuid = "abababab-abab-abab-abab-abababababab";
    let part = "64636261-6665-6867-696a-6b6c6d6e6f70";
    let names = [
        ("by-uuid", uuid),
        ("by-label", label),
        ("by-partuuid", part),
        ("by-partlabel", r"Test\x20ESP"),
    ];
    for (kind, name) in names {
        check(
            target(kind, name).as_deref() == Some(b"../../ram"),
            "missing GPT or ext link",
        )?;
    }
    let (mut other, _) = ram_device(ext, 8);
    let disk = Arc::get_mut(&mut other).unwrap();
    disk.name = "other".into();
    disk.partition = Some(Partition {
        number: 2,
        label: String::new(),
        uuid: Partition::dos_uuid(0xabcdef01, 2),
    });
    let duplicate = Links::create_in(&fs, &other);
    check(
        target("by-label", label).as_deref() == Some(b"../../ram")
            && target("by-partuuid", "abcdef01-02").as_deref() == Some(b"../../other"),
        "duplicate label or DOS partition ID",
    )?;
    duplicate.remove_in(&fs, &other);
    check(
        target("by-label", label).is_some() && target("by-partuuid", "abcdef01-02").is_none(),
        "removed another disk's name",
    )?;
    let labels = fs
        .root()
        .lookup(b"disk")
        .unwrap()
        .lookup(b"by-label")
        .unwrap();
    labels.unlink(label.as_bytes()).unwrap();
    let replacement = Links::create_in(&fs, &other);
    links.remove_in(&fs, &first);
    check(
        target("by-label", label).as_deref() == Some(b"../../other"),
        "removed a reassigned label",
    )?;
    replacement.remove_in(&fs, &other);
    for (kind, name) in names {
        check(target(kind, name).is_none(), "link survived unplug")?;
    }

    let mut swap = swap::Header::write(2, &[], [0xab; 16], b"swap");
    swap.resize(2 * PAGE_SIZE, 0);
    let (area, _) = ram_device(swap, 8);
    let links = Links::create_in(&fs, &area);
    check(
        target("by-label", "swap").is_some() && target("by-uuid", uuid).is_some(),
        "missing swap links",
    )?;
    links.remove_in(&fs, &area);

    let mut fat = vec![0; PAGE_SIZE];
    fat[11..13].copy_from_slice(&512u16.to_le_bytes());
    fat[13] = 1;
    fat[14] = 1;
    fat[16] = 1;
    fat[17] = 16;
    fat[19] = 8;
    fat[21] = 0xf8;
    fat[22] = 1;
    fat[38] = 0x29;
    fat[39..43].copy_from_slice(&0xabcd1234u32.to_le_bytes());
    fat[510..512].copy_from_slice(&[0x55, 0xaa]);
    fat[1024..1036].copy_from_slice(b"MY ESP     \x08");
    let (esp, _) = ram_device(fat, 8);
    let _links = Links::create_in(&fs, &esp);
    check(
        target("by-label", r"MY\x20ESP").is_some() && target("by-uuid", "ABCD-1234").is_some(),
        "missing VFAT links",
    )
}
