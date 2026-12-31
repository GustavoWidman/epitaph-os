//! Storage: a split virtqueue over kernel frames against a device played
//! in software, request merging in the block layer, and ext4 mounted from
//! a disk in memory, crafted to hold an htree directory, extent and inline
//! files and symlinks, then damaged to check that bad metadata is an error
//! and never a panic.

mod damage;
mod fat;
mod known;
pub(super) mod rest;
mod resume;

use alloc::{boxed::Box, format, string::String, sync::Arc, vec, vec::Vec};
use core::{
    hint::spin_loop,
    ptr::NonNull,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::Duration,
};

use abi::{Errno, FallocFlags};
use ext4::craft::{Builder, DirFormat, Options, Piece, ROOT};
use handover::parts::{PciFunction, PciRegion};
use vfs::{
    ahead::Nearby, tmpfs::Tmpfs, Caller, Cred, Dev, FdTable, FileOps, FileSystem, FileType,
    FsContext, Host, Inode, OpenFile, Page, Path, PollEvents, Vfs, Watcher, PAGE_SIZE,
};
use virtio::{Descriptor, Layout, Segment as Buffer, SplitQueue, DESC_F_NEXT, DESC_F_WRITE};

use super::{
    check, mm::in_single_frames, process::as_root, rounds_of_race, sched::Join, MostMemory, Test,
    TestResult,
};
use crate::{
    block::{
        self,
        cache::{page_address, store, Cache},
        loop_device::carry_out,
        pages::{self, Look, Lookup, Pages},
        zram::{self, Zram},
        Batch, BlockDevice, BlockFile, Disk, Driver, Features, Limits, Op, Request, Segment,
        SECTOR_SIZE,
    },
    cgroup::memory::{self, Choice, Reclaimer},
    dev, device,
    dma::Shared,
    fs::{self, caches, clock::MAX_NAMES, ext4 as ext4fs, served},
    log,
    mm::{self, frame, PhysAddr},
    pci::Function,
    percpu::{self, CpuSet},
    process::survey,
    sched,
    sync::IrqSpinLock,
    time::{self, skip},
    virtio_pci::{self, Transport},
};

pub(super) const TESTS: &[Test] = &[
    ("known_checksums", known_checksums),
    ("virtqueue_round_trip", virtqueue_round_trip),
    ("unplugged_virtio", unplugged_virtio),
    ("pci_regions_as_left", pci_regions_as_left),
    ("disk_links", disk_links),
    ("a_swap_area_goes_on", a_swap_area_goes_on),
    ("zstd_needs_a_kernel_with_it", zstd_needs_a_kernel_with_it),
    ("nodes_made_by_a_driver", nodes_made_by_a_driver),
    ("batch_merges", batch_merges),
    ("batch_by_the_page", batch_by_the_page),
    ("counters_of_every_cpu", counters_of_every_cpu),
    ("counters_of_the_next_disk", counters_of_the_next_disk),
    ("pages_outlive_reads", pages_outlive_reads),
    ("immediate_read_error", immediate_read_error),
    ("looked_up_as_it_fails", looked_up_as_it_fails),
    ("found_together", found_together),
    ("swept_from_the_hand", swept_from_the_hand),
    ("device_short_of_memory", device_short_of_memory),
    ("reads_beside_writes", reads_beside_writes),
    ("forgets_a_range", forgets_a_range),
    ("writes_that_stay", writes_that_stay),
    ("direct_in_single_frames", direct_in_single_frames),
    ("ext4_htree_lookups", ext4_htree_lookups),
    ("ext4_extents_and_holes", ext4_extents_and_holes),
    ("ext4_mapped_pages", ext4_mapped_pages),
    ("ext4_stores_in_order", ext4_stores_in_order),
    ("ext4_stores_beside_writeback", ext4_stores_beside_writeback),
    (
        "ext4_first_store_beside_truncate",
        ext4_first_store_beside_truncate,
    ),
    ("ext4_first_change_late", ext4_first_change_late),
    ("ext4_first_write_is_direct", ext4_first_write_is_direct),
    ("ext4_data_beside_writeback", ext4_data_beside_writeback),
    ("ext4_failing_disk", ext4_failing_disk),
    ("ext4_read_only", ext4_read_only),
    ("ext4_read_write", ext4_read_write),
    ("ext4_commit_under_way", ext4_commit_under_way),
    ("ext4_sync_beside_commits", ext4_sync_beside_commits),
    ("ext4_sync_finds_each_write", ext4_sync_finds_each_write),
    ("ext4_syncs_in_one_step", ext4_syncs_in_one_step),
    ("ext4_unlinked_while_open", ext4_unlinked_while_open),
    ("ext4_inodes_that_could_go", ext4_inodes_that_could_go),
    ("names_give_inodes_back", names_give_inodes_back),
    ("names_of_directories_go", names_of_directories_go),
    ("names_go_one_by_one", names_go_one_by_one),
    ("inodes_go_after_nothing_did", inodes_go_after_nothing_did),
    ("a_first_look_is_short", a_first_look_is_short),
    ("inodes_go_before_programs", inodes_go_before_programs),
    ("ext4_unmount_beside_a_look", ext4_unmount_beside_a_look),
    ("ext4_room_beside_others", ext4_room_beside_others),
    ("ext4_inode_beside_others", ext4_inode_beside_others),
    ("ext4_label_beside_a_remount", ext4_label_beside_a_remount),
    ("ext4_too_large_for_a_commit", ext4_too_large_for_a_commit),
    ("ext4_short_of_memory", ext4_short_of_memory),
    ("ext4_blocks_for_others", ext4_blocks_for_others),
    ("kernel_waits_for_memory", kernel_waits_for_memory),
    ("loop_short_of_memory", loop_short_of_memory),
    ("loop_lets_go_before_it_tells", loop_lets_go_before_it_tells),
    ("ext4_corrupt_metadata", ext4_corrupt_metadata),
    ("ext4_damage_ends_changes", damage::ends_changes),
    ("ext4_damage_goes_on", damage::goes_on),
    ("ext4_damage_read_only", damage::reads_only),
    ("ext4_journal_fails", damage::journal_fails),
    ("ext4_damage_panics", damage::panics),
    (
        "rests_on_a_loop_disk_and_below",
        rest::a_loop_disk_and_what_is_below,
    ),
    (
        "rests_beside_the_freeze_of_a_program",
        rest::beside_the_freeze_of_a_program,
    ),
    (
        "rests_under_writes_that_do_not_end",
        rest::under_writes_that_do_not_end,
    ),
    ("rests_with_little_to_write", rest::little_is_left_to_write),
    (
        "rests_with_a_deleted_file_that_is_open",
        rest::with_a_deleted_file_that_is_open,
    ),
    (
        "rests_with_data_that_was_lost",
        rest::with_data_that_was_lost,
    ),
    (
        "rests_with_a_direct_write_that_nobody_waits_for",
        rest::with_a_direct_write_that_nobody_waits_for,
    ),
    ("rests_with_a_disk_that_fails", rest::with_a_disk_that_fails),
    (
        "rests_with_a_disk_that_is_silent",
        rest::with_a_disk_that_is_silent,
    ),
    (
        "rests_after_a_disk_that_is_silent",
        rest::after_a_disk_that_is_silent,
    ),
    (
        "rests_beside_a_disk_that_is_silent",
        rest::beside_a_disk_that_is_silent,
    ),
    ("rests_with_little_memory", rest::with_little_memory),
    ("resumes_with_open_files", resume::with_open_files),
    ("resumes_as_it_was_mounted", resume::as_it_was_mounted),
    ("resumes_ten_times_in_a_row", resume::ten_times_in_a_row),
    ("resumes_no_other_disk", resume::no_other_disk),
    (
        "resumes_fat_with_files_in_memory",
        fat::with_files_in_memory,
    ),
    ("resumes_fat_ten_times_in_a_row", fat::ten_times_in_a_row),
    ("rests_with_fat", fat::what_stands_in_the_way),
    ("finds_disks_by_what_is_on_them", known::by_what_is_on_it),
    ("finds_disks_by_their_swap_area", known::by_its_swap_area),
    (
        "finds_disks_by_their_first_bytes",
        known::by_their_first_bytes,
    ),
    ("finds_disks_among_copies", known::among_copies),
    ("finds_disks_with_their_numbers", known::with_its_numbers),
    ("names_no_two_disks_alike", known::beside_others),
    ("disks_keep_their_settings", known::by_their_places),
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
    let _skips = skip::idle_time();
    let config = &*Box::leak(Box::new(Shared::new(PAGE_SIZE)?));
    let function = Function::simulated(config);
    let transport = Transport::unplugged(function).ok_or("no PCI")?;
    check(transport.function.is_bus_master(), "no bus master at first")?;
    let result = transport.negotiate(virtio_pci::F_VERSION_1);
    check(result.is_err(), "a device that is gone was reset")?;
    check(!transport.function.is_bus_master(), "it reaches memory")
}

/// The next kernel takes how long regions are from the record, but asks again if
/// another function is there or it answers elsewhere.
fn pci_regions_as_left() -> TestResult {
    const ANSWERS_AT: usize = 0x10;
    let config = &*Box::leak(Box::new(Shared::new(PAGE_SIZE)?));
    let function = Function::simulated(config);
    let registers = [0xfebd_5000_u32, 0xc001, 0xc00c, 0x70, 0, 0];
    for (at, register) in registers.into_iter().enumerate() {
        config.store(ANSWERS_AT + at * 4, register);
    }
    let region = |register, start, len, kind| PciRegion {
        register,
        start,
        len,
        kind,
    };
    let mut left = [PciFunction {
        address: 0xff,
        model: 0xffff,
        regions: vec![
            region(0, 0xfebd_5000, 0x1000, 0),
            region(1, 0xc000, 0x40, 1),
            region(2, 0x70_0000_c000, 0x4000, 0b1100),
        ],
    }];
    let lens = function.lens_as_left(&left);
    check(
        lens == Some([0x1000, 0x40, 0x4000, 0, 0, 0]),
        "not as they were left",
    )?;
    check(function.lens_as_left(&[]).is_none(), "one nobody left")?;
    config.store(ANSWERS_AT + 12, 0x71_u32);
    check(function.lens_as_left(&left).is_none(), "one that moved")?;
    config.store(ANSWERS_AT + 12, 0x70_u32);
    left[0].model = 0x1_ffff;
    check(function.lens_as_left(&left).is_none(), "another function")
}

/// The kernel's build of CRC-32C, which differs from that of a program, on
/// sums that were computed elsewhere, wherever in a word the bytes begin.
fn known_checksums() -> TestResult {
    const KNOWN: [(usize, u32); 5] = [
        (4, 0x665E_E32B),
        (64, 0x3C4F_BD5B),
        (500, 0xFD24_7B3C),
        (1024, 0x6BA2_C36D),
        (4096, 0x9DC6_C5B3),
    ];
    let mut bytes = vec![0u8; 4096 + 16];
    for start in 0..16 {
        for (i, byte) in bytes[start..].iter_mut().enumerate() {
            *byte = ((i as u32).wrapping_mul(2_654_435_761) >> 13) as u8;
        }
        for (len, sum) in KNOWN {
            check(
                !checksum::crc32c(!0, &bytes[start..start + len]) == sum,
                "a CRC-32C is wrong",
            )?;
        }
    }
    Ok(())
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
pub(crate) struct RamDisk {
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
pub(crate) fn ram_device_with(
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
        index: None,
        origin: None,
        users: Default::default(),
        ahead: Default::default(),
        wwid: None,
        namespace: None,
    };
    change(&mut disk);
    ram.limits.call_once(|| disk.limits);
    let device = Arc::new(BlockDevice {
        disk: Arc::new(disk),
        name: String::from("ram"),
        dev: Dev::new(254, 240),
        minor: None,
        start: 0,
        sectors: sectors.into(),
        partition: None,
        removed: Default::default(),
        swap: Default::default(),
        protection: Default::default(),
        cache: Cache::new(),
        lost: Default::default(),
        stats: None,
    });
    (device, ram)
}

/// One whose root is empty, for a [`Spare`].
pub(super) fn vfs_in_memory() -> Vfs {
    let root = Tmpfs::new(Dev::new(0, 42), Arc::new(Clock), 0o755);
    Vfs::new(root, Arc::new(dev::Devices))
}

/// A disk in memory whose swap area has [`Spare::SLOTS`] slots, of which one is
/// the header's.
pub(super) struct Spare {
    pub ram: Arc<RamDisk>,
    entry: Arc<device::Device>,
}

impl Spare {
    pub const SLOTS: u32 = 33;
    const PATH: &'static [u8] = b"/spare";

    /// One that has its node at [`Spare::PATH`] in `vfs`.
    pub fn new(vfs: &Vfs) -> Result<Self, &'static str> {
        let mut image = swap::Header::write(Self::SLOTS, &[], [0xab; 16], b"swap");
        image.resize(Self::SLOTS as usize * PAGE_SIZE, 0);
        let (device, ram) = Self::disk("spare", 77, image)?;
        fs::add_block_in(vfs.root().inode(), &device);
        let entry = block::publish(None, device);
        Ok(Self { ram, entry })
    }

    /// The disk `name` in memory, with 259 as the major number and this `minor`.
    pub fn disk(name: &str, minor: u32, image: Vec<u8>) -> Result<Disks, &'static str> {
        let (mut device, ram) = ram_device(image, 8);
        let own = Arc::get_mut(&mut device).ok_or("somebody else has the device")?;
        (own.name, own.dev) = (name.into(), Dev::new(259, minor));
        let disk = Arc::get_mut(&mut own.disk).ok_or("somebody else has the disk")?;
        disk.name = name.into();
        Ok((device, ram))
    }

    fn path(vfs: &Vfs) -> Result<Path, Errno> {
        let (context, files) = (FsContext::new(vfs.root()), FdTable::new(0));
        let caller = Caller {
            fs: &context,
            files: &files,
            cred: &Arc::new(Cred::root()),
        };
        vfs.lookup_plain(&caller, Self::PATH)
    }

    /// Switches it on for `vfs`, which has its node, with this `priority`.
    pub fn on(&self, vfs: &Vfs, priority: u32) -> TestResult {
        let flags = swap::SWAP_FLAG_PREFER | priority;
        let on = Self::path(vfs).and_then(|path| mm::swap::swapon(path, flags));
        on.map_err(|_| "swapon failed")
    }

    pub fn off(&self, vfs: &Vfs) -> TestResult {
        let off = Self::path(vfs).and_then(mm::swap::swapoff);
        off.map_err(|_| "swapoff failed")
    }
}

impl Drop for Spare {
    fn drop(&mut self) {
        block::withdraw(&self.entry);
    }
}

pub(super) type Disks = (Arc<BlockDevice>, Arc<RamDisk>);

/// An area that is on is in nobody's way while its disk has the header that
/// `swapon` found there, and no other disk has the same.
fn a_swap_area_goes_on() -> TestResult {
    let vfs = vfs_in_memory();
    let spare = Spare::new(&vfs)?;
    let rests = || crate::fs::rest::begin().map(drop);
    let looks = || {
        let told = survey::report().map_err(|_| "nobody can look")?;
        check(!told.contains("swap area"), "an area is in the way")?;
        check(rests() == Ok(()), "an area does not come to rest")?;
        // In the label.
        let change = || spare.ram.bytes.lock()[1052] ^= 1;
        change();
        let changed = rests();
        change();
        check(changed == Err(Errno::EBUSY), "nobody saw another header")?;
        let copy = spare.ram.bytes.lock().clone();
        let (device, _) = Spare::disk("other", 78, copy)?;
        let entry = block::publish(None, device);
        let beside = rests();
        block::withdraw(&entry);
        check(beside == Err(Errno::EBUSY), "nobody saw a copy")?;
        check(rests() == Ok(()), "an area does not come to rest again")
    };
    spare.on(&vfs, 1)?;
    let looked = looks();
    spare.off(&vfs)?;
    looked
}

/// A kernel that knows no zstd does not get a disk in memory that has it, with a
/// size or without one, and gets all others.
fn zstd_needs_a_kernel_with_it() -> TestResult {
    let number = zram::add_new().map_err(|_| "no disk in memory")?;
    let device = block::device(Dev::new(zram::MAJOR, number));
    let looked = match device.as_ref().and_then(|device| device.disk.in_memory()) {
        Some(disk) => is_in_the_way_with_zstd(disk),
        None => Err("no such disk"),
    };
    drop(device);
    zram::remove(number).map_err(|_| "the disk stays")?;
    looked
}

fn is_in_the_way_with_zstd(disk: &Zram) -> TestResult {
    let is = |wanted: bool, why: &'static str| {
        // The note of a kernel that names no version.
        let lines = zram::record::in_the_way(&[]).map_err(|_| "nobody can look")?;
        check(lines.contains("zstd") == wanted, why)
    };
    let choose = |name| disk.set_algorithm(name).map_err(|_| "it takes no name");
    is(false, "a new disk is in the way")?;
    choose("zstd")?;
    is(true, "a disk that is to have zstd is not in the way")?;
    disk.set_size(1 << 20).map_err(|_| "it takes no size")?;
    is(true, "a disk with zstd is not in the way")?;
    disk.reset().map_err(|_| "it keeps its size")?;
    is(false, "a disk is in the way after a reset")?;
    choose("lz4")?;
    disk.set_size(1 << 20)
        .map_err(|_| "it takes no size again")?;
    is(false, "a disk with lz4 is in the way")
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

/// A page whose read fails while somebody looks it up is gone, and what its
/// memory held is never taken for what the disk has.
fn looked_up_as_it_fails() -> TestResult {
    let rounds = rounds_of_race(100_000) as u64;
    /// Keeps every request.
    #[derive(Default)]
    struct Held(IrqSpinLock<Vec<Request>>);
    impl Driver for Held {
        fn submit(&self, requests: Vec<Request>) {
            self.0.lock().extend(requests);
        }
    }
    let held = Arc::new(Held::default());
    let (device, _) = ram_device_with(Vec::new(), PAGE, |disk| {
        disk.driver = crate::block::Backend::Hardware(held.clone());
    });
    let pages = Arc::new(Pages::new());
    // How many reads the other thread has seen on their way, and how many it
    // has seen the end of.
    let seen = Arc::new([const { AtomicUsize::new(0) }; 2]);
    let is_over = Arc::new(AtomicBool::new(false));
    let join = Join::new();
    let (looked_up, looks, over) = (pages.clone(), seen.clone(), is_over.clone());
    join.spawn(move || {
        for index in 0..rounds {
            for turn in 1.. {
                if turn % 64 == 0 {
                    sched::yield_now();
                }
                match looked_up.get(index) {
                    Lookup::Ready(_) => return Err("a failed read was taken for a page"),
                    Lookup::Loading(..) => looks[0].store(index as usize + 1, Ordering::Release),
                    Lookup::Absent if looks[0].load(Ordering::Relaxed) > index as usize => break,
                    Lookup::Absent if over.load(Ordering::Acquire) => return Ok(()),
                    Lookup::Absent => {}
                }
            }
            looks[1].store(index as usize + 1, Ordering::Release);
        }
        Ok(())
    })?;
    let read = (|| {
        let page = Arc::new(Page::new().map_err(|_| "no memory for a page")?);
        for index in 0..rounds {
            let mut batch = Batch::new(&device);
            let begun = pages.begin(index, &page, &batch.completion());
            check(begun.is_ok(), "a slot was taken")?;
            batch
                .page(Op::Read, 0, &page, 0, PAGE_SIZE)
                .map_err(|_| "a read was refused")?;
            batch.submit();
            let waits_for = |count: &AtomicUsize| {
                let deadline = time::now() + Duration::from_secs(5);
                while count.load(Ordering::Acquire) <= index as usize {
                    if time::now() > deadline {
                        return false;
                    }
                    sched::yield_now();
                }
                true
            };
            let is_seen = waits_for(&seen[0]);
            for request in core::mem::take(&mut *held.0.lock()) {
                request.done.complete(false);
            }
            if !is_seen || !waits_for(&seen[1]) {
                // The other thread says why.
                break;
            }
        }
        Ok(())
    })();
    is_over.store(true, Ordering::Release);
    read.and(join.wait(1))
}

/// A look at several slots hands out the ready pages in order and says which
/// slots are empty, and goes past neither those nor a page being read.
fn found_together() -> TestResult {
    const EMPTY: core::ops::Range<u64> = 21..41;
    const READING: u64 = 45;
    const END: u64 = 70;
    let pages = Pages::new();
    let (device, _) = ram_device_with(Vec::new(), PAGE, |_| {});
    let batch = Batch::new(&device);
    let done = batch.completion();
    for index in (0..END).filter(|index| !EMPTY.contains(index)) {
        let page = Arc::new(Page::new().map_err(|_| "no memory for a page")?);
        let is_taken = match index {
            READING => pages.begin(index, &page, &done).is_ok(),
            _ => pages.insert(index, page),
        };
        check(is_taken, "a slot was taken")?;
    }
    for start in 0..END {
        let mut found = Look::default();
        for index in start..END {
            let page = found.ready(&pages, index, END);
            let is_right = match (page, pages.get(index)) {
                (Some(page), Lookup::Ready(wanted)) => Arc::ptr_eq(&page, &wanted),
                (None, Lookup::Absent) => found.is_empty(index),
                (None, Lookup::Loading(..)) => !found.is_empty(index),
                _ => false,
            };
            check(is_right, "a look found something else than the slot holds")?;
        }
    }
    batch.submit();
    let mut found = Look::default();
    let of_read = (READING - 2..END).filter_map(|index| found.ready(&pages, index, END));
    check(
        of_read.count() as u64 == END - READING + 2,
        "a page was not found once it was read",
    )
}

/// A sweep drops as many pages as it is asked for and no more, looks at no
/// more than it may, and goes on where the last one ended. A page that was
/// used since the hand came by stays for one turn.
fn swept_from_the_hand() -> TestResult {
    const PAGES: u64 = 100;
    const KEPT: u64 = 3;
    const USED: u64 = 11;
    let pages = Pages::new();
    for index in 0..PAGES {
        let page = Page::new().map_err(|_| "no memory for a page")?;
        check(pages.insert(index, Arc::new(page)), "a slot was taken")?;
    }
    // How many went, whether the hand came to the end, and how many it saw.
    let sweep = |want: usize, most: usize| {
        let mut visits = most;
        let (gone, is_over) =
            pages.sweep_on(&Choice::all(), want, &mut visits, &|index| index == KEPT);
        (gone, is_over, most - visits)
    };
    check(
        sweep(10, 1000) == (0, true, 100),
        "a page went that was just used",
    )?;
    check(
        sweep(10, 1000) == (10, false, 11),
        "a sweep did not drop the first ten but one",
    )?;
    check(
        matches!(pages.get(USED), Lookup::Ready(_)),
        "a page went that nobody asked for",
    )?;
    check(
        sweep(10, 1000) == (10, false, 11),
        "a sweep did not go on from the hand",
    )?;
    check(
        sweep(50, 5) == (5, false, 5),
        "a sweep looked at another number of pages than it may",
    )?;
    check(
        sweep(1000, 1000) == (73, true, 73),
        "a sweep did not drop the rest",
    )?;
    check(
        sweep(1000, 1000) == (1, true, 2),
        "the next turn did not begin with the first page",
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

/// Keeps the requests until somebody completes them.
#[derive(Default)]
struct Held(IrqSpinLock<Vec<Request>>);

impl Driver for Held {
    fn submit(&self, requests: Vec<Request>) {
        self.0.lock().extend(requests);
    }
}

impl Held {
    fn device() -> (Arc<BlockDevice>, Arc<Held>) {
        let held = Arc::new(Held::default());
        let (device, _) = ram_device_with(Vec::new(), 1 << 20, |disk| {
            disk.driver = crate::block::Backend::Hardware(held.clone());
        });
        (device, held)
    }

    fn complete_all(&self) {
        let requests = core::mem::take(&mut *self.0.lock());
        for request in requests {
            request.done.complete(true);
        }
    }
}

/// A disk that takes the place of one that is gone starts from nothing, also
/// while the other still has a request to complete.
fn counters_of_the_next_disk() -> TestResult {
    let page = frame::alloc_zeroed_frames(0).ok_or("no frame for the read")?;
    let segment = Segment {
        phys: page.as_u64(),
        len: PAGE_SIZE as u32,
    };
    let result = (|| {
        let (device, held) = Held::device();
        let mut batch = Batch::new(&device);
        batch.read(0, segment).map_err(|_| "a read was refused")?;
        let done = batch.submit();
        drop(device);
        // More than one, as others may have left the memory of theirs.
        let next: Vec<_> = (0..64).map(|_| Held::device().0).collect();
        held.complete_all();
        done.wait().map_err(|_| "the read failed")?;
        let after: Vec<_> = (0..64).map(|_| Held::device().0).collect();
        for device in next.iter().chain(&after) {
            let line = device.stats().line();
            check(
                line.split_whitespace().all(|count| count == "0"),
                "a new disk has requests of another",
            )?;
        }
        Ok(())
    })();
    frame::free_frames(page, 0);
    result
}

/// While every CPU sends requests and completes those of others, what a disk
/// says of itself only grows and no request ends before it began. Afterwards
/// nothing is missing.
fn counters_of_every_cpu() -> TestResult {
    const ROUNDS: u64 = 5000;
    let (device, held) = Held::device();
    let page = frame::alloc_zeroed_frames(0).ok_or("no frame for the reads")?;
    let segment = Segment {
        phys: page.as_u64(),
        len: PAGE_SIZE as u32,
    };
    let cpus = percpu::online();
    let left = Arc::new(AtomicUsize::new(cpus.len()));
    let join = Join::new();
    let begun = time::now();
    for cpu in cpus.iter() {
        let (device, held, left) = (device.clone(), held.clone(), left.clone());
        join.spawn_on(CpuSet(1 << cpu), move || {
            for round in 0..ROUNDS {
                let op = if round % 4 == 0 { Op::Write } else { Op::Read };
                let mut batch = Batch::new(&device);
                let added = batch.push(op, 0, 8, Some(segment));
                batch.submit();
                held.complete_all();
                added.map_err(|_| "a request was refused")?;
                sched::reschedule_if_needed();
            }
            left.fetch_sub(1, Ordering::Release);
            Ok(())
        })?;
    }
    let fields = || -> Vec<u64> {
        let line = device.stats().line();
        line.split_whitespace().flat_map(str::parse).collect()
    };
    // Those that only grow: all but the requests under way.
    let growing = |fields: &[u64]| [&fields[..8], &fields[9..]].concat();
    let mut before = fields();
    let mut result = Ok(());
    while left.load(Ordering::Acquire) != 0 && result.is_ok() {
        let now = fields();
        let grew = growing(&before)
            .iter()
            .zip(growing(&now))
            .all(|(a, b)| *a <= b);
        result = check(grew, "a count of a disk went back");
        let most = 2 * ROUNDS * cpus.len() as u64;
        result = result.and(check(
            device.stats().inflight().iter().all(|&count| count <= most),
            "more requests ended than were sent",
        ));
        before = now;
        sched::yield_now();
    }
    let joined = join.wait(cpus.len());
    let took = time::now().saturating_duration_since(begun).as_millis() as u64;
    frame::free_frames(page, 0);
    result.and(joined)?;
    let sent = ROUNDS * cpus.len() as u64;
    let after = fields();
    let (reads, writes) = (sent * 3 / 4, sent / 4);
    check(
        [after[0], after[2], after[4], after[6]] == [reads, 8 * reads, writes, 8 * writes],
        "requests or sectors are missing from a disk's counts",
    )?;
    check(after[8] == 0, "a completed request is still in flight")?;
    check(
        after[9] <= took + 1,
        "a disk was busy for longer than it was used",
    )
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
    ext4fs::mount(device, b"ram".to_vec(), true)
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
    let fs = ext4fs::mount(device, b"ram".to_vec(), true)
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
            ext4fs::mount(device, b"ram".to_vec(), false),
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

fn ext4_stores_in_order() -> TestResult {
    super::file_map::stores_in_order(writable()?)
}

/// A filesystem with room for some files, which is mounted.
pub(super) fn writable() -> Result<Arc<dyn FileSystem>, &'static str> {
    let (device, _) = ram_device(writable_image(), 128);
    let fs = ext4fs::mount(device, b"ram".to_vec(), false)
        .map_err(|_| "the image did not mount read-write")?;
    Ok(fs)
}

/// Pages on their way to the disk are not readied ahead for stores. They are
/// once the disk has them.
fn ext4_stores_beside_writeback() -> TestResult {
    const PAGES: u64 = 16;
    let image = writable_image();
    let size = image.len() as u64;
    let driver = Holding::before(image);
    let fs = ext4fs::mount(driver.device(size), b"ram".to_vec(), false)
        .map_err(|_| "the image did not mount read-write")?;
    let file = fs
        .root()
        .create(b"file", new_node(vfs::NodeKind::Regular))
        .map_err(|_| "creating a file failed")?;
    let write = |byte| {
        let data = vec![byte; PAGES as usize * PAGE_SIZE];
        file.write_at(vfs::WriteAt::Offset(0), &data)
            .map_err(|_| "writing failed")
    };
    write(1)?;
    fs.sync().map_err(|_| "sync failed")?;
    file.map_writable().map_err(|_| "mapping failed")?;

    write(2)?;
    driver.holds.store(true, Ordering::Relaxed);
    let (join, other) = (Join::new(), file.clone());
    join.spawn(move || other.fsync(true).map_err(|_| "fdatasync failed"))?;
    driver.wait(1);
    file.ready_ahead(0..PAGES);
    let early = (0..PAGES).any(|index| file.page_writable(index));
    driver.holds.store(false, Ordering::Relaxed);
    while !driver.held.lock().is_empty() {
        driver.let_go();
    }
    join.wait(1)?;
    file.ready_ahead(0..PAGES);
    let after = (0..PAGES).all(|index| file.page_writable(index));
    file.unmap_writable();
    check(!early, "pages on their way to the disk took stores ahead")?;
    check(after, "pages that the disk has did not get ready")
}

/// A sync of the filesystem has the disk take what was written before it, to
/// a file whose writeback has ended, to one that is still to be written back,
/// and to one that another caller syncs at the time.
fn ext4_sync_finds_each_write() -> TestResult {
    let (device, ram) = ram_device(writable_image(), 128);
    let fs = ext4fs::mount(device, b"ram".to_vec(), false)
        .map_err(|_| "the image did not mount read-write")?;
    let file = fs
        .root()
        .create(b"file", new_node(vfs::NodeKind::Regular))
        .map_err(|_| "creating a file failed")?;
    let write = |byte: u8| {
        file.write_at(vfs::WriteAt::Offset(0), &[byte; PAGE_SIZE])
            .map(drop)
            .map_err(|_| "writing failed")
    };
    let sync = || fs.sync().map_err(|_| "sync failed");
    write(255)?;
    sync()?;
    let at = data_offset(&ram.bytes.lock(), b"file", 0)?;
    let has = |byte: u8, what| check(ram.bytes.lock()[at] == byte, what);
    has(255, "the disk does not have the first write")?;

    file.fsync(false).map_err(|_| "fsync failed")?;
    write(1)?;
    write(2)?;
    sync()?;
    has(2, "a sync left out a file that was written back before")?;

    let is_over = Arc::new(AtomicBool::new(false));
    let (join, other, ends) = (Join::new(), file.clone(), is_over.clone());
    join.spawn(move || {
        while !ends.load(Ordering::Relaxed) {
            other.fsync(true).map_err(|_| "fdatasync failed")?;
            sched::reschedule_if_needed();
        }
        Ok(())
    })?;
    let written = (0..rounds_of_race(20_000)).try_for_each(|round| {
        let byte = round as u8;
        write(byte)?;
        sync()?;
        has(byte, "a sync left out a file that another caller syncs")
    });
    is_over.store(true, Ordering::Relaxed);
    join.wait(1)?;
    written
}

/// A disk with a file `file` that nobody wrote to since the filesystem was
/// mounted.
struct OldFile {
    device: Arc<BlockDevice>,
    driver: Arc<Holding>,
    fs: Arc<dyn FileSystem>,
}

/// One of `pages` pages.
fn with_an_old_file(pages: u64) -> Result<OldFile, &'static str> {
    let image = writable_image();
    let size = image.len() as u64;
    let driver = Holding::before(image);
    let device = driver.device(size);
    let fs = again(&device)?;
    let data = vec![1; pages as usize * PAGE_SIZE];
    fs.root()
        .create(b"file", new_node(vfs::NodeKind::Regular))
        .and_then(|file| file.write_at(vfs::WriteAt::Offset(0), &data))
        .map_err(|_| "writing a file failed")?;
    fs.sync().map_err(|_| "sync failed")?;
    fs.unmounted();
    let fs = again(&device)?;
    fs.sync().map_err(|_| "sync failed")?;
    Ok(OldFile { device, driver, fs })
}

/// Mounts the disk `device`, which may have been mounted before.
fn again(device: &Arc<BlockDevice>) -> Result<Arc<dyn FileSystem>, &'static str> {
    let fs = ext4fs::mount(device.clone(), b"ram".to_vec(), false);
    fs.map_err(|_| "the image did not mount read-write")
        .map(|fs| fs as Arc<dyn FileSystem>)
}

/// The first store to a file comes through a mapping, and a writeback after
/// it, while a truncate to nothing is about to free the blocks: neither has a
/// page on its way to them.
fn ext4_first_store_beside_truncate() -> TestResult {
    const PAGES: u64 = 8;
    let OldFile { driver, fs, .. } = with_an_old_file(PAGES)?;
    let file = fs.root().lookup(b"file").map_err(|_| "no file")?;
    file.map_writable().map_err(|_| "mapping failed")?;
    file.load_page(0, Nearby::Unknown)
        .map_err(|_| "the page did not load")?;
    let stores = {
        let file = file.clone();
        Other::start(move || {
            // The page may be past the end by then.
            let _ = file.page_mkwrite(0);
            Ok(())
        })?
    };
    let syncs = {
        let file = file.clone();
        Other::start(move || file.fsync(true).map_err(|_| "fdatasync failed"))?
    };
    // How many writes were on their way, once it came there.
    let found = Arc::new(IrqSpinLock::new(None));
    let hook = {
        let (stores, syncs) = (stores.clone(), syncs.clone());
        let (driver, found) = (driver.clone(), found.clone());
        move |point| {
            if point != ext4fs::pause::Point::Cut {
                return;
            }
            driver.holds.store(true, Ordering::Relaxed);
            stores.work();
            syncs.work();
            *found.lock() = Some(driver.held.lock().len());
            driver.holds.store(false, Ordering::Relaxed);
            while !driver.held.lock().is_empty() {
                driver.let_go();
            }
        }
    };
    let cut = with_pauses(hook, || {
        file.setattr(&vfs::SetAttr {
            size: Some(0),
            ..vfs::SetAttr::default()
        })
    });
    stores.end()?;
    syncs.end()?;
    file.unmap_writable();
    cut.map_err(|_| "the truncate failed")?;
    let found = found.lock().ok_or("the truncate came by nowhere")?;
    check(found == 0, "a page went to blocks that a truncate frees")?;
    let after = file.metadata();
    check(
        after.size == 0 && after.blocks == 0,
        "a file cut to nothing has something",
    )?;
    fs.sync().map_err(|_| "sync failed")?;
    fs.unmounted();
    Ok(())
}

/// The first write to a file and the first store through a mapping wait for
/// memory that comes late, and fail with nothing changed when it does not come.
fn ext4_first_change_late() -> TestResult {
    const PAGES: u64 = 2;
    use ext4fs::pause::REFUSALS;
    let change = |file: &dyn Inode, is_mapped| match is_mapped {
        false => file
            .write_at(vfs::WriteAt::Offset(0), &[2; PAGE_SIZE])
            .map(drop),
        true => {
            file.map_writable()?;
            let loaded = file.load_page(0, Nearby::Unknown);
            let stored = loaded.and_then(|()| file.page_mkwrite(0));
            file.unmap_writable();
            stored
        }
    };
    for is_mapped in [false, true] {
        let fs = with_an_old_file(PAGES)?.fs;
        let file = fs.root().lookup(b"file").map_err(|_| "no file")?;
        let dirty = || {
            let cached = file.cached(0..PAGES).map_err(|_| "no count of pages")?;
            Ok::<_, &'static str>(cached.dirty)
        };
        REFUSALS.store(usize::MAX, Ordering::Relaxed);
        let without = change(&*file, is_mapped);
        REFUSALS.store(3, Ordering::Relaxed);
        let before = dirty();
        let late = change(&*file, is_mapped);
        let left = REFUSALS.swap(0, Ordering::Relaxed);
        check(without == Err(Errno::ENOMEM), "a change without memory")?;
        check(before? == 0, "a change that failed left a dirty page")?;
        check(late.is_ok(), "a change did not wait for memory")?;
        check(left == 0, "the file had what it needs before")?;
        check(dirty()? == 1, "a change left no dirty page")?;
        fs.sync().map_err(|_| "sync failed")?;
        check(dirty()? == 0, "a page is dirty after a sync")?;
        fs.unmounted();
    }
    Ok(())
}

/// A direct write that nobody waits for gives the disk its time too, when it
/// is the first write to the file.
fn ext4_first_write_is_direct() -> TestResult {
    let OldFile { device, fs, .. } = with_an_old_file(2)?;
    let file = fs.root().lookup(b"file").map_err(|_| "no file")?;
    let before = file.metadata().mtime;
    sched::sleep(Duration::from_millis(20));
    let started = file.start_direct_write(0, PAGE_SIZE, &mut |buffer| {
        buffer.fill(3);
        Ok(())
    });
    let started = started.map_err(|_| "a direct write failed")?;
    let started = started.ok_or("no direct write to blocks that are there")?;
    started
        .finish(&mut |_| Ok(0))
        .map_err(|_| "a direct write failed")?;
    let after = file.metadata().mtime;
    check(before != after, "a direct write left the time as it was")?;
    fs.sync().map_err(|_| "sync failed")?;
    drop(file);
    fs.unmounted();
    let fs = again(&device)?;
    let file = fs.root().lookup(b"file").map_err(|_| "no file")?;
    check(file.metadata().mtime == after, "the disk has another time")?;
    let mut byte = [0];
    file.read_at(0, &mut byte).map_err(|_| "reading failed")?;
    check(byte == [3], "the disk has other data")?;
    drop(file);
    fs.unmounted();
    Ok(())
}

/// Whether the first `len` bytes of `file` have no hole.
fn finds_all(file: &dyn Inode, len: u64) -> TestResult {
    let mut at = 0;
    while at < len {
        let found = file.next_data(at).map_err(|_| "looking for data failed")?;
        at = match found {
            Some(data) if data.start == at => data.end,
            _ => return Err("data was a hole for a while"),
        };
    }
    Ok(())
}

/// Whoever looks for the data of a file finds all of it while it is on its way
/// to the disk and gets its blocks, as a copy leaves out what is a hole.
fn ext4_data_beside_writeback() -> TestResult {
    const LOOKERS: usize = 3;
    const LEN: u64 = 4 * PAGE;
    let fs = writable()?;
    let root = fs.root();
    let file = Arc::new(IrqSpinLock::new(None::<Arc<dyn Inode>>));
    let is_over = Arc::new(AtomicBool::new(false));
    let join = Join::new();
    for _ in 0..LOOKERS {
        let (file, is_over) = (file.clone(), is_over.clone());
        join.spawn(move || {
            let mut result = Ok(());
            while !is_over.load(Ordering::Relaxed) {
                let own = file.lock().clone();
                if let (Some(own), Ok(())) = (own, result) {
                    result = finds_all(&*own, LEN);
                }
                sched::reschedule_if_needed();
            }
            result
        })?;
    }
    let data = pattern(7, LEN as usize);
    let written = (0..rounds_of_race(200)).try_for_each(|_| {
        let own = root
            .create(b"new", new_node(vfs::NodeKind::Regular))
            .map_err(|_| "creating a file failed")?;
        own.write_at(vfs::WriteAt::Offset(0), &data)
            .map_err(|_| "writing failed")?;
        *file.lock() = Some(own.clone());
        own.fsync(true).map_err(|_| "fdatasync failed")?;
        root.unlink(b"new").map_err(|_| "removing a file failed")
    });
    is_over.store(true, Ordering::Relaxed);
    join.wait(LOOKERS)?;
    written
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
    let fs = ext4fs::mount(device, b"ram".to_vec(), false)
        .map_err(|_| "the image did not mount read-write")?;
    let file = fs
        .root()
        .create(b"data", new_node(vfs::NodeKind::Regular))
        .map_err(|_| "creating a file failed")?;
    file.write_at(vfs::WriteAt::Offset(0), &old)
        .map_err(|_| "writing failed")?;
    file.fsync(false).map_err(|_| "fsync failed")?;
    // Pages in the cache would take the write.
    ext4fs::reclaim(&Choice::all(), usize::MAX);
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
    let fs = ext4fs::mount(device, b"ram".to_vec(), false)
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
    check(
        ext4fs::reclaim(&Choice::all(), usize::MAX) > 0,
        "reclaim let go of no page",
    )?;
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
    let fs = ext4fs::mount(device, b"ram".to_vec(), false)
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
    let fs = ext4fs::mount(device, b"ram".to_vec(), false)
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

/// An unmount waits for a look through all filesystems that has come to its own,
/// as the look would otherwise be the last to hold it.
fn ext4_unmount_beside_a_look() -> TestResult {
    const LASTS: Duration = Duration::from_millis(50);
    let me = percpu::this().id;
    let Some(other) = percpu::online().iter().find(|&cpu| cpu != me) else {
        return Ok(());
    };
    let (device, _) = ram_device(writable_image(), 128);
    let fs = ext4fs::mount(device, b"ram".to_vec(), false)
        .map_err(|_| "the image did not mount read-write")?;
    fs.sync().map_err(|_| "sync failed")?;
    let steps = Arc::new(AtomicUsize::new(0));
    let (join, step) = (Join::new(), steps.clone());
    join.spawn_on(CpuSet(1 << other), move || {
        ext4fs::at_the_last(|| {
            step.store(1, Ordering::Release);
            let end = time::now() + LASTS;
            while time::now() < end {
                spin_loop();
            }
            step.store(2, Ordering::Release);
        });
        Ok(())
    })?;
    while steps.load(Ordering::Acquire) == 0 {
        spin_loop();
    }
    fs.unmounted();
    let is_over = steps.load(Ordering::Acquire) == 2;
    join.wait(1)?;
    check(
        is_over,
        "an unmount did not wait for who holds the filesystem",
    )
}

/// Writes in one step of the clock give a file one time, so only the `fsync`
/// after the first has an inode to commit. If a program looked at the file in
/// between, the next write has another time, and that is durable too.
fn ext4_syncs_in_one_step() -> TestResult {
    const TRIES: usize = 2000;
    let mut builder = Builder::new(Options {
        block_size: 1024,
        blocks: 4096,
        ..Options::default()
    });
    builder.journal(1024);
    let (device, ram) = ram_device(builder.finish(), 128);
    let fs = ext4fs::mount(device, b"ram".to_vec(), false)
        .map_err(|_| "the image did not mount read-write")?;
    let file = fs
        .root()
        .create(b"file", new_node(vfs::NodeKind::Regular))
        .map_err(|_| "creating a file failed")?;
    // What the disk was asked for by a write in place and its sync.
    let asked = |byte: u8, datasync: bool| {
        file.write_at(vfs::WriteAt::Offset(0), &[byte; PAGE_SIZE])
            .map_err(|_| "writing failed")?;
        ram.served.lock().clear();
        file.fsync(datasync).map_err(|_| "a sync failed")?;
        let served = ram.served.lock().iter().map(|&(op, ..)| op).collect();
        Ok::<Vec<Op>, &'static str>(served)
    };
    asked(1, false)?;
    let data_alone = asked(2, true)?;
    check(
        data_alone.last() == Some(&Op::Flush),
        "an fdatasync did not flush the data it wrote",
    )?;
    // That may have left a new time for the next commit.
    file.fsync(false).map_err(|_| "a sync failed")?;
    let mut in_one = 0;
    for _ in 0..TRIES {
        let first = file.metadata().mtime;
        let without_look = asked(3, false)?;
        // Else a new step came. The kernel's own look is none of a program.
        if file.metadata().mtime == first {
            in_one += 1;
            check(
                without_look == data_alone,
                "an fsync committed an inode that is as it was",
            )?;
        }
        let shown = file.metadata_to_show();
        let after_look = asked(4, false)?;
        let changed = file.metadata();
        check(
            changed.mtime > shown.mtime && changed.ctime > shown.ctime,
            "a write after a look at the file does not show",
        )?;
        check(
            after_look.len() > data_alone.len(),
            "an fsync did not commit a new time",
        )?;
        if in_one == 10 {
            return Ok(());
        }
    }
    Err("no two writes came in one step of the clock")
}

/// A file unlinked while open keeps its data until the last reference
/// goes, and its inode and blocks are free once it does.
fn ext4_unlinked_while_open() -> TestResult {
    let (device, _) = ram_device(writable_image(), 128);
    let fs = ext4fs::mount(device, b"ram".to_vec(), false)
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

/// An inode in memory does not count as one that could go while the disk does
/// not have what was written to its file, and does once it has.
fn ext4_inodes_that_could_go() -> TestResult {
    const FILES: usize = 8;
    let (device, _) = ram_device(writable_image(), 128);
    let fs = ext4fs::mount(device, b"ram".to_vec(), false)
        .map_err(|_| "the image did not mount read-write")?;
    let root = fs.root();
    fs.sync().map_err(|_| "sync failed")?;
    let could_go = || caches::inodes().unused_beside(0);
    // The flusher may come by between the writes and the look.
    for _ in 0..3 {
        let before = could_go();
        for number in 0..FILES as u8 {
            let file = root
                .create(&[b'a' + number], new_node(vfs::NodeKind::Regular))
                .map_err(|_| "creating a file failed")?;
            file.write_at(vfs::WriteAt::Offset(0), b"new")
                .map_err(|_| "writing failed")?;
        }
        let dirty = could_go();
        fs.sync().map_err(|_| "sync failed")?;
        check(
            could_go() == before + FILES,
            "inodes that nothing needs do not count",
        )?;
        if dirty == before {
            return Ok(());
        }
        for number in 0..FILES as u8 {
            root.unlink(&[b'a' + number]).map_err(|_| "unlink failed")?;
        }
        fs.sync().map_err(|_| "sync failed")?;
    }
    Err("an inode counts as one that could go though its file is dirty")
}

/// The table of names holds the inodes of files that somebody looked up. Looks
/// for memory take those of names that nobody asks for any more, and leave the
/// one that a walk comes to between two of them.
fn names_give_inodes_back() -> TestResult {
    // As many as the image has.
    const FILES: usize = 200;
    const TURNS: usize = 4;
    let (device, _) = ram_device(writable_image(), 128);
    let fs = ext4fs::mount(device, b"ram".to_vec(), false)
        .map_err(|_| "the image did not mount read-write")?;
    let name = |number| format!("/many/name-{number}").into_bytes();
    // Only a start that comes to its programs has made it by itself.
    vfs::init_names(1 << 20);
    let vfs = Vfs::new(fs, Arc::new(dev::Devices));
    let look_up = |number| {
        let found = |caller: &Caller| {
            vfs.lookup(caller, abi::AT_FDCWD, &name(number), abi::AtFlags::empty())
        };
        as_root(&vfs, found)
            .map(drop)
            .map_err(|_| "a file is not there")
    };
    (0..FILES).try_for_each(look_up)?;
    let before = caches::inodes().all;
    for _ in 0..TURNS {
        look_up(0)?;
        caches::look_at_everything();
    }
    let gone = before.saturating_sub(caches::inodes().all);
    log!(Info, "{gone} of {FILES} inodes went");
    check(gone + 1 >= FILES, "names nobody asks for hold inodes")?;
    check(gone < FILES, "the inode of a name in use went")
}

/// Inodes that nobody uses go for a machine that is short of memory, also if
/// nothing else is left and the last look found nothing at all.
fn inodes_go_after_nothing_did() -> TestResult {
    const FILES: usize = 200;
    let (device, _) = ram_device(writable_image(), 128);
    let fs = ext4fs::mount(device, b"ram".to_vec(), false)
        .map_err(|_| "the image did not mount read-write")?;
    let drop_all = || while caches::drop_all_unused(&Choice::all(), 1024) > 0 {};
    drop_all();
    let before = caches::inodes().all;
    let many = fs
        .root()
        .lookup(b"many")
        .map_err(|_| "no directory is there")?;
    for number in 0..FILES {
        many.lookup(format!("name-{number}").as_bytes())
            .map_err(|_| "a file is not there")?;
    }
    drop(many);
    // A look that finds pages or names is not one that found nothing.
    while ext4fs::reclaim(&Choice::all(), usize::MAX) > 0 {}
    check(
        caches::inodes().all >= before + FILES,
        "the inodes went with the pages",
    )?;
    drop_all();
    check(
        caches::inodes().all <= before,
        "inodes that nobody uses stay",
    )
}

/// A look that wants a page ends once inodes nobody uses gave one, and does
/// not go over all the pages that have to stay, though the last look, with
/// less in memory, found nothing.
fn a_first_look_is_short() -> TestResult {
    const FILES: usize = 200;
    const PAGES: u64 = 4096;
    let (device, _) = ram_device(writable_image(), 128);
    let fs = ext4fs::mount(device, b"ram".to_vec(), false)
        .map_err(|_| "the image did not mount read-write")?;
    while caches::drop_all_unused(&Choice::all(), 1024) > 0 {}
    let many = fs
        .root()
        .lookup(b"many")
        .map_err(|_| "no directory is there")?;
    for number in 0..FILES {
        many.lookup(format!("name-{number}").as_bytes())
            .map_err(|_| "a file is not there")?;
    }
    drop(many);
    while ext4fs::reclaim(&Choice::all(), usize::MAX) > 0 {}
    let file = served::Data::new();
    for index in 0..PAGES {
        let page = Page::new().map_err(|_| "no memory for a page")?;
        file.pages.insert(index, Arc::new(page));
    }
    file.have_stuck(0..PAGES);
    let before = pages::LOOKS.load(Ordering::Relaxed);
    let dropped = caches::drop_all_unused(&Choice::all(), 1);
    let looks = pages::LOOKS.load(Ordering::Relaxed) - before;
    file.forget();
    log!(Info, "{looks} looks for {dropped} pages");
    check(dropped > 0, "nothing went")?;
    check(
        looks <= PAGES / 4,
        "a look for one page went over many that stay",
    )
}

/// A directory keeps the names it was asked for, and has no pages. An
/// allocation that finds no memory takes the names nonetheless.
fn names_of_directories_go() -> TestResult {
    const FILES: usize = 200;
    let (device, _) = ram_device(writable_image(), 128);
    let fs = ext4fs::mount(device, b"ram".to_vec(), false)
        .map_err(|_| "the image did not mount read-write")?;
    let many = fs
        .root()
        .lookup(b"many")
        .map_err(|_| "no directory is there")?;
    // The second time after all that the directory had went.
    for _ in 0..2 {
        for number in 0..FILES {
            many.lookup(format!("name-{number}").as_bytes())
                .map_err(|_| "a file is not there")?;
        }
        check(ext4fs::names_kept() >= FILES, "nobody keeps the names")?;
        while caches::reclaim(usize::MAX) > 0 {}
        check(ext4fs::names_kept() == 0, "names of a directory stay")?;
    }
    Ok(())
}

/// A directory that keeps as many names as it may lets one go for the next,
/// and not all of them while somebody waits.
pub(super) fn one_name_goes(root: &dyn Inode, kept: fn() -> usize) -> TestResult {
    let ask = |number: usize| match root.lookup(format!("none-{number}").as_bytes()) {
        Err(Errno::ENOENT) => Ok(()),
        _ => Err("a name that is not there was found"),
    };
    (0..MAX_NAMES).try_for_each(ask)?;
    let full = kept();
    check(full >= MAX_NAMES, "a directory forgot names early")?;
    for more in 1..=3 {
        ask(MAX_NAMES + more)?;
        check(
            kept() == full,
            "a full directory does not keep as many names",
        )?;
    }
    Ok(())
}

fn names_go_one_by_one() -> TestResult {
    one_name_goes(&*writable()?.root(), ext4fs::names_kept)
}

/// Memory of programs goes to swap when [`caches::drop_unused`] finds too
/// little. So it does find the inodes that nobody needs, though all were used
/// a moment ago and the last look at everything was not long before.
fn inodes_go_before_programs() -> TestResult {
    const FILES: usize = 200;
    let (device, _) = ram_device(writable_image(), 128);
    let fs = ext4fs::mount(device, b"ram".to_vec(), false)
        .map_err(|_| "the image did not mount read-write")?;
    let many = fs
        .root()
        .lookup(b"many")
        .map_err(|_| "no directory is there")?;
    let choice = Choice::new(None, Reclaimer::Direct);
    // Whatever else there is goes, and a look at everything that finds nothing
    // is the last one for a while.
    while caches::drop_unused(&choice, usize::MAX) > 0 {}
    for turn in 0..8 {
        for number in 0..FILES {
            many.lookup(format!("name-{number}").as_bytes())
                .map_err(|_| "a file is not there")?;
        }
        if caches::drop_unused(&choice, 1) == 0 {
            log!(Info, "nothing went in turn {turn}");
            return Err("a look finds none of the inodes that nobody needs");
        }
    }
    Ok(())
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

    /// Has it work once more, and gives it a moment for that. It is not
    /// through by then if it waits for the caller.
    fn work(&self) {
        let goal = self.wanted.fetch_add(1, Ordering::Release) + 1;
        let end = time::now() + Duration::from_millis(200);
        while self.done.load(Ordering::Acquire) < goal && time::now() < end {
            sched::sleep(Duration::from_millis(1));
        }
    }

    fn end(&self) -> TestResult {
        self.over.store(true, Ordering::Release);
        self.join.wait(1)
    }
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
        let fs = ext4fs::mount(device, b"ram".to_vec(), false)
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
                Point::Turn if turns.fetch_add(1, Ordering::Relaxed) < tries => other.work(),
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
    let fs = ext4fs::mount(device, b"ram".to_vec(), false)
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
            Point::Turn if turns.fetch_add(1, Ordering::Relaxed) == 0 => other.work(),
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

/// A label that comes while the filesystem becomes read-only is refused, and
/// the disk stays as it is.
fn ext4_label_beside_a_remount() -> TestResult {
    let (device, _) = ram_device(writable_image(), 128);
    let mount = || {
        ext4fs::mount(device.clone(), b"ram".to_vec(), false)
            .map_err(|_| "the image did not mount read-write")
    };
    let fs = mount()?;
    let old = fs.label();
    let hook = {
        let fs = fs.clone();
        move |point| {
            if point == ext4fs::pause::Point::Superblocks {
                let _ = fs.remount(true);
            }
        }
    };
    let made = with_pauses(hook, || fs.set_label(*b"sixteen letters!"));
    check(made == Err(Errno::EROFS), "a label for a read-only disk")?;
    check(fs.label() == old, "the label is another one")?;
    fs.unmounted();
    let fs = mount()?;
    check(fs.label() == old, "the disk has the label")?;
    fs.unmounted();
    Ok(())
}

/// A file that is larger than all that a commit can give back fails without
/// one.
fn ext4_too_large_for_a_commit() -> TestResult {
    let (device, _) = ram_device(writable_image(), 128);
    let fs = ext4fs::mount(device, b"ram".to_vec(), false)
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
pub(crate) fn short_of_memory<T>(work: impl FnOnce() -> T) -> Result<T, &'static str> {
    short_but_for(0, work)
}

/// Runs `work` while `spare` pages are left for the contents of files.
fn short_but_for<T>(spare: usize, work: impl FnOnce() -> T) -> Result<T, &'static str> {
    let mut held = Vec::with_capacity(mm::stats().total_bytes as usize / PAGE_SIZE);
    let most = MostMemory::take();
    // Another thread may free some meanwhile.
    let short = (0..100).any(|_| {
        while let Some(frame) = frame::alloc_frame(frame::Purpose::Contents) {
            held.push(frame);
        }
        Page::uninit().is_err()
    });
    for frame in held.drain(held.len().saturating_sub(spare)..) {
        frame::free_frames(frame, 0);
    }
    let result = work();
    for frame in held {
        frame::free_frames(frame, 0);
    }
    drop(most);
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

/// Holds the writes back, or fails them, while it is told to.
pub(super) struct Holding {
    ram: Arc<RamDisk>,
    pub(super) holds: AtomicBool,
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
    /// One that holds nothing yet, before a disk with `bytes`.
    pub(super) fn before(bytes: Vec<u8>) -> Arc<Self> {
        Arc::new(Self {
            ram: Arc::new(RamDisk {
                bytes: IrqSpinLock::new(bytes),
                served: IrqSpinLock::new(Vec::new()),
                limits: spin::Once::new(),
            }),
            holds: AtomicBool::new(false),
            fails: AtomicBool::new(false),
            held: IrqSpinLock::new(Vec::new()),
        })
    }

    /// The device that it serves, of `size` bytes.
    pub(super) fn device(self: &Arc<Self>, size: u64) -> Arc<BlockDevice> {
        let (device, _) = ram_device_with(Vec::new(), size, |disk| {
            disk.driver = crate::block::Backend::Hardware(self.clone());
            self.ram.limits.call_once(|| disk.limits);
        });
        device
    }

    /// Waits for `count` writes that it holds.
    pub(super) fn wait(&self, count: usize) {
        while self.held.lock().len() < count {
            sched::sleep(Duration::from_millis(1));
        }
    }

    /// Holds no more writes, and lets all of them go on.
    pub(super) fn end(&self) {
        self.holds.store(false, Ordering::Relaxed);
        let held = core::mem::take(&mut *self.held.lock());
        self.ram.submit(held);
    }

    /// Lets the oldest of them go on.
    fn let_go(&self) {
        let oldest = self.held.lock().remove(0);
        self.ram.submit(vec![oldest]);
    }
}

/// The device cache keeps nothing that a write made old: not a page that was
/// read ahead while the write was on its way, also when another part of that
/// page was written from it, and not what a failed write should have brought.
fn reads_beside_writes() -> TestResult {
    const HALF: usize = PAGE_SIZE / 2;
    let before = pattern(5, 8 * PAGE_SIZE);
    let after = pattern(6, PAGE_SIZE);
    let driver = Holding::before(before.clone());
    driver.holds.store(true, Ordering::Relaxed);
    let device = driver.device(8 * PAGE);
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

/// The device cache forgets the pages of a range and no other, wherever the
/// range begins and ends, and however long it is.
fn forgets_a_range() -> TestResult {
    const PAGES: u64 = 1200;
    let (device, _) = ram_device(pattern(5, PAGES as usize * PAGE_SIZE), 128);
    let ranges = [
        3..4,
        15..17,
        20..20,
        5..100,
        7..519,
        40..1100,
        0..PAGES,
        1199..u64::MAX,
        0..u64::MAX,
    ];
    let mut page = vec![0u8; PAGE_SIZE];
    for range in ranges {
        for index in 0..PAGES {
            let read = device.cache.read(&device, index * PAGE, &mut page);
            read.map_err(|_| "a read failed")?;
        }
        check(device.cache.len() as u64 == PAGES, "a page is missing")?;
        device.cache.forget(range.clone());
        let is_right = |index| device.cache.has(index) != range.contains(&index);
        check(
            (0..PAGES).all(is_right),
            "the cache forgot something else than the range",
        )?;
    }
    Ok(())
}

/// Whole pages of writes that are to stay are in the device cache once the
/// disk has them, and are the first to go when memory is short. No others
/// stay: not a part of a page, and nothing of a journal.
fn writes_that_stay() -> TestResult {
    /// Pages of one shard of the cache, which rows of 16 pages share.
    const APART: u64 = 16 * 32;
    let (device, ram) = ram_device(pattern(5, 8 * APART as usize * PAGE_SIZE), 128);
    let cache = &device.cache;
    let data = pattern(6, PAGE_SIZE);
    let mut back = vec![0u8; PAGE_SIZE];
    for index in [0, APART] {
        for _ in 0..2 {
            let read = cache.read(&device, index * PAGE, &mut back);
            read.map_err(|_| "a read failed")?;
        }
    }
    let at = |index: u64| index * APART * PAGE;
    let kept = [
        (at(2), &data[..]),
        (at(3), &data[..]),
        (at(4), &data[..512]),
    ];
    let written = cache.write_kept(&device, &kept);
    written.map_err(|_| "a write failed")?;
    let written = cache.write_many(&device, &[(at(5), &data)]);
    written.map_err(|_| "a write of a journal failed")?;
    let has = |pages: [bool; 6]| (0..).zip(pages).all(|(at, is)| cache.has(at * APART) == is);
    check(
        has([true, true, true, true, false, false]),
        "other pages than the whole ones stayed",
    )?;
    ram.served.lock().clear();
    let read = cache.read(&device, at(3), &mut back);
    check(read.is_ok() && back == data, "a page that stayed differs")?;
    check(ram.served.lock().is_empty(), "it was read from the disk")?;

    // What was only written goes before what somebody read.
    cache.forget(0..u64::MAX);
    for index in [0, APART] {
        let read = cache.read(&device, index * PAGE, &mut back);
        read.map_err(|_| "a read failed")?;
        check(cache.has(index), "a page that was read is not there")?;
    }
    let written = cache.write_kept(&device, &kept[..2]);
    written.map_err(|_| "a second write failed")?;
    check(
        cache.reclaim(&Choice::all(), 2) == 2,
        "two pages did not go",
    )?;
    // Looked at by their number, as a look counts as a use.
    check(
        has([true, true, false, false, false, false]),
        "pages that somebody read went first",
    )
}

/// Blocks of directories are in the device cache once a checkpoint wrote
/// them, so nobody reads them from the disk. When the directories are gone
/// and a file has the blocks, the cache has nothing old of them.
fn ext4_blocks_for_others() -> TestResult {
    const DIRS: usize = 40;
    let (device, ram) = ram_device(writable_image(), 128);
    let fs = ext4fs::mount(device.clone(), b"ram".to_vec(), false)
        .map_err(|_| "the image did not mount read-write")?;
    let root = fs.root();
    // A remount writes every block to its place.
    let checkpoint = || {
        fs.remount(true).map_err(|_| "remount read-only failed")?;
        fs.remount(false).map_err(|_| "remount read-write failed")
    };
    let name = |i: usize| format!("dir-{i}").into_bytes();
    for i in 0..DIRS {
        root.create(&name(i), new_node(vfs::NodeKind::Directory))
            .map_err(|_| "a directory was not made")?;
    }
    checkpoint()?;
    // A block of a directory starts with an entry of 12 bytes for `.`.
    let of_dirs: Vec<u64> = (0..)
        .zip(ram.bytes.lock().chunks(PAGE_SIZE))
        .filter(|(_, page)| page[4..9] == [12, 0, 1, 2, b'.'])
        .map(|(index, _)| index)
        .collect();
    let in_cache = of_dirs.iter().filter(|&&at| device.cache.has(at)).count();
    check(in_cache >= DIRS, "the new directories left the cache")?;
    ram.served.lock().clear();
    for i in 0..DIRS {
        root.rmdir(&name(i)).map_err(|_| "a directory did not go")?;
    }
    let was_read = ram.served.lock().iter().any(|&(op, ..)| op == Op::Read);
    check(!was_read, "a directory was read again")?;
    fs.sync().map_err(|_| "sync failed")?;

    // A file that takes what is free gets their blocks.
    let free = fs.stats().ok_or("no statfs counts")?.free_blocks as usize;
    let mut data = pattern(7, free * PAGE_SIZE);
    let file = root
        .create(b"file", new_node(vfs::NodeKind::Regular))
        .map_err(|_| "a file was not made")?;
    let mut size = 0;
    for page in data.chunks(PAGE_SIZE) {
        match file.write_at(vfs::WriteAt::Offset(size as u64), page) {
            Ok((PAGE_SIZE, _)) => size += PAGE_SIZE,
            Err(Errno::ENOSPC) => break,
            _ => return Err("the file was not written"),
        }
    }
    data.truncate(size);
    fs.sync().map_err(|_| "a second sync failed")?;
    checkpoint()?;
    let disk = ram.bytes.lock().clone();
    let page = |at: u64| &disk[at as usize * PAGE_SIZE..][..PAGE_SIZE];
    let is_data = |at: &&u64| data.chunks(PAGE_SIZE).any(|part| part == page(**at));
    check(
        of_dirs.iter().filter(is_data).count() >= DIRS / 2,
        "the file did not get the blocks",
    )?;
    let mut back = vec![0u8; PAGE_SIZE];
    for &at in &of_dirs {
        let read = device.cache.read(&device, at * PAGE, &mut back);
        read.map_err(|_| "a read of the device failed")?;
        check(back == page(at), "the device cache has an old block")?;
    }
    let mut back = vec![0u8; data.len()];
    let read = file.read_at(0, &mut back);
    check(read == Ok(data.len()) && back == data, "the file differs")
}

/// Files go, and their directory is read from the disk for it, when there
/// is no memory left for the contents of files.
fn ext4_short_of_memory() -> TestResult {
    let (device, ram) = ram_device(writable_image(), 128);
    let fs = ext4fs::mount(device.clone(), b"ram".to_vec(), false)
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
    let _skips = skip::idle_time();
    const PAGES: usize = 24;
    const LEN: usize = PAGES * PAGE_SIZE;
    let (device, ram) = ram_device(writable_image(), 128);
    let fs = ext4fs::mount(device, b"ram".to_vec(), false)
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
        ext4fs::reclaim(&Choice::all(), usize::MAX);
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
                ext4fs::reclaim(&Choice::all(), usize::MAX);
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

/// A loop disk has let go of the memory of a write when it says that the write
/// is over. A process that lacks memory looks for the page then, and would give
/// up on one that somebody holds.
fn loop_lets_go_before_it_tells() -> TestResult {
    /// The page, and how many held it at the end of its write.
    struct End(Arc<Page>, AtomicUsize);
    impl Watcher for End {
        fn wake(self: Arc<Self>, _: PollEvents) {
            self.1.store(Arc::strong_count(&self.0), Ordering::Relaxed);
        }
    }
    let lower = Tmpfs::new(Dev::new(0, 42), Arc::new(Clock), 0o755);
    let fill = |file: &OpenFile| {
        let written = file.pwrite(&[1; PAGE_SIZE][..], 0);
        written.map(drop).map_err(|_| "writing failed")
    };
    let page = Arc::new(Page::new().map_err(|_| "no page")?);
    let end = Arc::new(End(page.clone(), AtomicUsize::new(0)));
    rest::on_a_loop(lower, fill, |device| {
        let mut batch = Batch::new(&device);
        let added = batch.page(Op::Write, 0, &page, 0, PAGE_SIZE);
        added.map_err(|_| "a write was refused")?;
        let done = batch.completion();
        check(done.watch(end.clone()), "a write was over before it began")?;
        let written = batch.submit().wait();
        done.settle();
        written.map_err(|_| "a write failed")
    })?;
    check(
        end.1.load(Ordering::Relaxed) == 2,
        "a loop disk held a page after its write",
    )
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

    fn read(&self, offset: u64, len: usize) -> Result<&'a [u8], ext4::Error> {
        let offset = offset as usize;
        self.0.get(offset..offset + len).ok_or(ext4::Error::Io)
    }
}

/// Damaged metadata, a directory block, an extent tree's root in an inode
/// and the superblock, fails the call that meets it with `EBADMSG`, `EUCLEAN`
/// or `EINVAL`, and the rest of the filesystem still reads.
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
            Err(Errno::EBADMSG) => failed += 1,
            Err(_) => return Err("a damaged directory block failed otherwise than EBADMSG"),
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
        if let Ok(fs) = ext4fs::mount(device, b"ram".to_vec(), true) {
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

pub(super) struct Clock;

impl Host for Clock {
    fn now(&self) -> abi::Timespec {
        abi::Timespec::default()
    }
}

/// A driver makes the nodes of what it finds while those of all devices are
/// made from a list, which has the same ones.
fn nodes_made_by_a_driver() -> TestResult {
    let devfs = || Tmpfs::new(Dev::new(0, 42), Arc::new(Clock), 0o755).root();
    let disk = |name: &str, minor| {
        let (mut disk, _) = ram_device(vec![0; PAGE_SIZE], 8);
        let device = Arc::get_mut(&mut disk).expect("nobody else has it");
        (device.name, device.dev) = (name.into(), Dev::new(259, minor));
        disk
    };
    let disks = [disk("late", 1), disk("next", 2)];
    let devices = device::all();
    let number = |root: &Arc<dyn Inode>, name: &str| {
        let node = root.lookup(name.as_bytes()).ok()?.metadata();
        (node.file_type == FileType::BlockDevice).then_some(node.rdev)
    };

    let root = devfs();
    devices
        .iter()
        .for_each(|device| fs::add_char_in(&root, device));
    fs::add_block_in(&root, &disks[0]);
    fs::add_listed(&root, devices.iter(), &disks);
    for disk in &disks {
        let is_own = number(&root, &disk.name) == Some(disk.dev);
        check(is_own, "a disk without its node")?;
    }

    // The node of another disk stays, and keeps no other one away.
    let root = devfs();
    let other = disk("late", 3);
    fs::add_block_in(&root, &other);
    fs::add_listed(&root, devices.iter(), &disks);
    check(
        number(&root, "late") == Some(other.dev),
        "the node of another disk is gone",
    )?;
    check(
        number(&root, "next") == Some(disks[1].dev),
        "one node kept the next one away",
    )
}

fn disk_links() -> TestResult {
    use crate::block::Partition;
    use crate::fs::disk::{encode, Links};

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
    // Another kernel finds them there, and no more than those.
    drop(links);
    Links::found_in(&fs, &other).remove_in(&fs, &other);
    check(target("by-label", "swap").is_some(), "took another's link")?;
    Links::found_in(&fs, &area).remove_in(&fs, &area);
    check(
        target("by-label", "swap").is_none() && target("by-uuid", uuid).is_none(),
        "a link that was there outlived its disk",
    )?;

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
