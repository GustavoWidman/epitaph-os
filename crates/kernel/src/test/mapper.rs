//! The device mapper over disks in memory that note what reaches them, hold
//! requests back and go away.

mod loops;
mod record;

use alloc::{collections::BTreeSet, format, string::String, sync::Arc, vec, vec::Vec};
use core::{
    sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
    time::Duration,
};

use abi::Errno;
use aes::{soft::Keys, Engine, Run, Xts};
use mapper::Entry;
use vfs::{tmpfs::Tmpfs, Dev, Page, PAGE_SIZE};

use super::{
    check,
    sched::Join,
    storage::{assert_within, short_of_memory, Clock},
    walk::{stack_left, stack_used},
    Test, TestResult,
};
use crate::{
    arch,
    block::{
        self, mapper::Mapped, stack::MOST, Backend, Batch, BlockDevice, Disk, Driver, Features,
        Limits, Op, Request, Segment, SECTOR_SIZE,
    },
    device::What,
    fs::disk::Links,
    kprintln,
    mm::{frame, PhysAddr},
    sched,
    sync::IrqSpinLock,
    time,
};

pub const TESTS: &[Test] = &[
    ("crypt_is_aes_xts", crypt_is_aes_xts),
    ("crypt_counts_large_units", crypt_counts_large_units),
    ("crypt_large_requests", crypt_large_requests),
    ("payers_go_down", payers_go_down),
    (
        "small_disks_get_small_requests",
        small_disks_get_small_requests,
    ),
    ("flushes_reach_every_disk", flushes_reach_every_disk),
    ("flakey_disks_fail_and_forget", flakey_disks_fail_and_forget),
    ("log_writes_logs_in_order", log_writes_logs_in_order),
    ("log_writes_goes_on_alone", log_writes_goes_on_alone),
    ("log_writes_bounds_its_pages", log_writes_bounds_its_pages),
    ("durable_writes_pass_through", durable_writes_pass_through),
    ("discards_ask_for_leave", discards_ask_for_leave),
    ("targets_split_requests", targets_split_requests),
    ("a_lost_disk_fails_requests", a_lost_disk_fails_requests),
    ("crypt_short_of_memory", crypt_short_of_memory),
    ("crypt_bounds_its_pages", crypt_bounds_its_pages),
    ("suspended_disks_wait", suspended_disks_wait),
    ("closed_disks_forget_pages", closed_disks_forget_pages),
    ("a_wiped_key_is_gone", a_wiped_key_is_gone),
    ("a_key_goes_from_a_busy_disk", a_key_goes_from_a_busy_disk),
    ("writes_end_with_their_key", writes_end_with_their_key),
    ("keys_leave_the_stack", keys_leave_the_stack),
    ("circles_and_bad_tables", circles_and_bad_tables),
    ("stacks_up_to_the_most", stacks_up_to_the_most),
    ("disks_named_twice", disks_named_twice),
    (
        "disks_go_with_their_last_close",
        disks_go_with_their_last_close,
    ),
    ("disks_are_made_again", record::disks_are_made_again),
    ("some_disks_cannot_go_on", record::some_disks_cannot_go_on),
    ("disks_come_to_rest", record::disks_come_to_rest),
    (
        "names_do_not_wait_for_a_resume",
        names_do_not_wait_for_a_resume,
    ),
    (
        "records_have_numbers_of_disks",
        record::records_have_numbers_of_disks,
    ),
    (
        "slow_disks_are_read_at_once",
        record::slow_disks_are_read_at_once,
    ),
    (
        "disks_are_told_by_their_starts",
        record::disks_are_told_by_their_starts,
    ),
    (
        "loop_disks_are_made_again",
        loops::loop_disks_are_made_again,
    ),
    ("loop_disks_come_to_rest", loops::loop_disks_come_to_rest),
    (
        "some_loop_disks_cannot_go_on",
        loops::some_loop_disks_cannot_go_on,
    ),
];

const SECTOR: usize = SECTOR_SIZE as usize;
/// What [`MOST`] disks on top of each other may add to the stack that a
/// request to a disk takes.
const ROOM: usize = 3584;
/// The key of the tests, in the hexadecimal of a table and as bytes.
const KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
                   202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";

fn key() -> [u8; 64] {
    core::array::from_fn(|i| i as u8)
}

/// A disk in memory.
struct Ram {
    bytes: IrqSpinLock<Vec<u8>>,
    limits: Limits,
    /// Each request but reads, and whether a write was to be durable.
    served: IrqSpinLock<Vec<(Op, u64, u64, bool)>>,
    /// How many reads there were.
    reads: AtomicUsize,
    lost: AtomicBool,
    /// Whether requests wait in `held`.
    holds: AtomicBool,
    held: IrqSpinLock<Vec<Request>>,
    /// The most bytes that waited at once.
    most: AtomicUsize,
}

impl Ram {
    fn serve(&self, request: Request) {
        if self.lost.load(Ordering::Relaxed) {
            return request.done.complete(false);
        }
        if request.op != Op::Read {
            let served = (request.op, request.sector, request.sectors, request.fua);
            self.served.lock().push(served);
        } else {
            self.reads.fetch_add(1, Ordering::Relaxed);
        }
        let mut bytes = self.bytes.lock();
        let mut at = request.sector as usize * SECTOR;
        for segment in &request.segments {
            let memory = PhysAddr::new(segment.phys).to_virt().as_ptr::<u8>();
            let len = segment.len as usize;
            let disk = bytes[at..at + len].as_mut_ptr();
            // SAFETY: the segment is memory that the request's owner keeps
            // for the request, and the range lies inside the disk.
            unsafe {
                match request.op {
                    Op::Read => core::ptr::copy_nonoverlapping(disk, memory, len),
                    _ => core::ptr::copy_nonoverlapping(memory, disk, len),
                }
            }
            at += len;
        }
        drop(bytes);
        request.done.complete(true);
    }

    /// Serves what waits.
    fn release(&self) {
        let held = core::mem::take(&mut *self.held.lock());
        held.into_iter().for_each(|request| self.serve(request));
    }

    fn take_served(&self) -> Vec<(Op, u64, u64, bool)> {
        core::mem::take(&mut *self.served.lock())
    }
}

impl Driver for Ram {
    fn submit(&self, requests: Vec<Request>) {
        for request in &requests {
            assert_within(request, &self.limits);
        }
        if self.holds.load(Ordering::Relaxed) {
            let mut held = self.held.lock();
            held.extend(requests);
            let sectors: u64 = held.iter().map(|request| request.sectors).sum();
            self.most
                .fetch_max(sectors as usize * SECTOR, Ordering::Relaxed);
            return;
        }
        requests.into_iter().for_each(|request| self.serve(request));
    }
}

/// A [`Ram`] that tables can name, until it is dropped.
struct Below {
    ram: Arc<Ram>,
    name: String,
    entry: Arc<crate::device::Device>,
}

impl Drop for Below {
    fn drop(&mut self) {
        block::withdraw(&self.entry);
    }
}

fn below(sectors: usize, features: Features) -> Below {
    below_with(sectors, features, SECTOR as u32, LIMITS)
}

/// One with blocks of `block` bytes that takes what `limits` say.
fn below_with(sectors: usize, features: Features, block: u32, limits: Limits) -> Below {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let ram = Arc::new(Ram {
        bytes: IrqSpinLock::new(vec![0; sectors * SECTOR]),
        limits,
        served: IrqSpinLock::new(Vec::new()),
        reads: AtomicUsize::new(0),
        lost: AtomicBool::new(false),
        holds: AtomicBool::new(false),
        held: IrqSpinLock::new(Vec::new()),
        most: AtomicUsize::new(0),
    });
    // The numbers of nobody: 240 to 254 are for such use.
    let dev = Dev::new(240, NEXT.fetch_add(1, Ordering::Relaxed));
    let disk = Disk {
        name: format!("ram{}", dev.minor),
        sectors: sectors as u64,
        sector_size: block,
        physical_sector_size: block,
        features,
        limits,
        driver: Backend::Hardware(ram.clone()),
        stats: Default::default(),
        sequence: 0,
        index: None,
        origin: None,
        users: Default::default(),
        ahead: Default::default(),
        wwid: None,
        namespace: None,
    };
    let entry = block::publish(None, block::whole_disk(disk, dev));
    Below {
        ram,
        name: format!("240:{}", dev.minor),
        entry,
    }
}

const LIMITS: Limits = Limits {
    max_segments: 128,
    max_segment_bytes: u32::MAX,
    max_sectors: 1024,
    whole_pages: false,
    max_discard_sectors: 64,
    discard_granularity: 512,
    max_write_zeroes_sectors: 0,
};
const CACHED: Features = Features {
    read_only: false,
    flush: true,
    fua: false,
    discard: true,
    write_zeroes: false,
    rotational: false,
};
const DURABLE: Features = Features {
    fua: true,
    ..CACHED
};

/// A mapped disk that goes with its value.
struct Upper {
    disk: Arc<Mapped>,
    device: Arc<BlockDevice>,
}

impl Drop for Upper {
    fn drop(&mut self) {
        self.disk.test_remove();
    }
}

fn upper(lines: &[(u64, u64, &str, &str)]) -> Result<Upper, &'static str> {
    let made = Mapped::test_new(lines);
    let (disk, device) = made.map_err(|_| "the table was refused")?;
    Ok(Upper { disk, device })
}

fn crypt(below: &Below, sectors: usize, options: &str) -> Result<Upper, &'static str> {
    let line = format!("aes-xts-plain64 {KEY} 0 {} 0{options}", below.name);
    upper(&[(0, sectors as u64, "crypt", &line)])
}

fn pattern(seed: usize, len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 + i / 251 + seed) as u8).collect()
}

/// `bytes` in pages, and back.
fn paged(bytes: &[u8]) -> Result<Vec<Arc<Page>>, &'static str> {
    let page = |bytes: &[u8]| {
        let page = Page::new().ok()?;
        block::cache::store(&page, 0, bytes);
        Some(Arc::new(page))
    };
    let pages: Option<Vec<_>> = bytes.chunks(PAGE_SIZE).map(page).collect();
    pages.ok_or("no pages for the test")
}

fn unpaged(pages: &[Arc<Page>], len: usize) -> Vec<u8> {
    let mut bytes = vec![0; pages.len() * PAGE_SIZE];
    for (page, bytes) in pages.iter().zip(bytes.chunks_mut(PAGE_SIZE)) {
        page.read(0, bytes);
    }
    bytes.truncate(len);
    bytes
}

/// A batch of `op` over `pages` from `sector` on, `step` bytes at a time.
fn batch<'a>(
    device: &'a BlockDevice,
    op: Op,
    sector: u64,
    pages: &[Arc<Page>],
    len: usize,
    step: usize,
) -> Result<Batch<'a>, &'static str> {
    let mut batch = Batch::new(device);
    fill(&mut batch, op, sector, pages, len, step)?;
    Ok(batch)
}

fn fill(
    batch: &mut Batch<'_>,
    op: Op,
    sector: u64,
    pages: &[Arc<Page>],
    len: usize,
    step: usize,
) -> TestResult {
    for at in (0..len).step_by(step) {
        let segment = Segment {
            phys: block::cache::page_address(&pages[at / PAGE_SIZE], at % PAGE_SIZE),
            len: step.min(len - at) as u32,
        };
        let sector = sector + (at / SECTOR) as u64;
        let pushed = match op {
            Op::Read => batch.read(sector, segment),
            _ => batch.write(sector, segment),
        };
        pushed.map_err(|_| "a request was refused")?;
    }
    Ok(())
}

fn write(device: &BlockDevice, sector: u64, bytes: &[u8], step: usize) -> TestResult {
    let pages = paged(bytes)?;
    let done = batch(device, Op::Write, sector, &pages, bytes.len(), step)?.submit();
    done.wait().map_err(|_| "a write failed")
}

fn read(device: &BlockDevice, sector: u64, len: usize) -> Result<Vec<u8>, &'static str> {
    let pages = paged(&vec![0; len])?;
    let done = batch(device, Op::Read, sector, &pages, len, PAGE_SIZE)?.submit();
    done.wait().map_err(|_| "a read failed")?;
    Ok(unpaged(&pages, len))
}

/// What the units of `bytes` are on the disk.
fn sealed(bytes: &[u8], first: u64, step: u64, unit: usize) -> Vec<u8> {
    let xts = Xts::new(&key(), Engine::Software).expect("a key of 64 bytes");
    let run = Run {
        number: first,
        step,
        unit,
        units: bytes.len() / unit,
    };
    let mut out = vec![0; bytes.len()];
    // SAFETY: both are as long as the run.
    unsafe { xts.encrypt(run, bytes.as_ptr(), out.as_mut_ptr()) };
    out
}

/// Sectors go down encrypted by their numbers, whatever pieces they come in,
/// and come back.
fn crypt_is_aes_xts() -> TestResult {
    let below = below(256, CACHED);
    let line = format!("aes-xts-plain64 {KEY} 100 {} 32", below.name);
    let upper = upper(&[(0, 128, "crypt", &line)])?;
    let data = pattern(1, 40 * SECTOR);
    for step in [SECTOR, 2 * SECTOR, PAGE_SIZE] {
        write(&upper.device, 5, &data, step)?;
        let at = (32 + 5) * SECTOR;
        let stored = below.ram.bytes.lock()[at..at + data.len()].to_vec();
        check(
            stored == sealed(&data, 105, 1, SECTOR),
            "the disk has something else than AES-XTS",
        )?;
        check(
            read(&upper.device, 5, data.len())? == data,
            "a read differs",
        )?;
        below.ram.bytes.lock().fill(0);
    }
    Ok(())
}

/// Units of a page have the number of their first sector or, if that is
/// asked for, count one by one.
fn crypt_counts_large_units() -> TestResult {
    let below = below(256, CACHED);
    let data = pattern(2, 5 * PAGE_SIZE);
    for (options, first, step) in [
        (" 1 sector_size:4096", 16, 8),
        (" 2 sector_size:4096 iv_large_sectors", 2, 1),
    ] {
        let upper = crypt(&below, 256, options)?;
        check(
            upper.device.disk.logical() == 4096,
            "the disk takes less than a unit",
        )?;
        write(&upper.device, 16, &data, PAGE_SIZE)?;
        let at = 16 * SECTOR;
        let stored = below.ram.bytes.lock()[at..at + data.len()].to_vec();
        check(
            stored == sealed(&data, first, step, 4096),
            "the disk has other units",
        )?;
        check(
            read(&upper.device, 16, data.len())? == data,
            "a read differs",
        )?;
    }
    Ok(())
}

/// Requests that threads help with, several at once.
fn crypt_large_requests() -> TestResult {
    const LEN: usize = 6 << 20;
    let below = below(LEN / SECTOR, CACHED);
    let upper = crypt(&below, LEN / SECTOR, "")?;
    let data = pattern(3, LEN);
    write(&upper.device, 0, &data, PAGE_SIZE)?;
    let stored = below.ram.bytes.lock().clone();
    check(stored == sealed(&data, 0, 1, SECTOR), "the disk differs")?;
    check(read(&upper.device, 0, LEN)? == data, "a read differs")
}

/// What counts for a group at a mapped disk counts for it at the one below as
/// well, also what threads encrypt.
fn payers_go_down() -> TestResult {
    const LEN: usize = 1 << 20;
    const PAYER: ::cgroup::Id = 7;
    let below = below(LEN / SECTOR, CACHED);
    let What::Block(lower) = &below.entry.what else {
        return Err("no disk");
    };
    let pages = paged(&pattern(5, LEN))?;
    let bytes = LEN as u64;
    // Two pieces on the same disk are as one.
    let half = (LEN / SECTOR / 2) as u64;
    let [first, second] = [0, half].map(|start| format!("{} {start}", below.name));
    for upper in [
        upper(&[(0, half, "linear", &first), (half, half, "linear", &second)])?,
        crypt(&below, LEN / SECTOR, "")?,
    ] {
        let sums_are = |sums: [u64; 3], what| {
            let sent = |device: &BlockDevice| device.disk.stats.sent_by(&[PAYER]).bytes;
            check(sent(&upper.device) == sums && sent(lower) == sums, what)
        };
        for op in [Op::Write, Op::Read] {
            for payer in [PAYER, 0] {
                let batch = batch(&upper.device, op, 0, &pages, LEN, PAGE_SIZE)?;
                let done = batch.paid_by(payer).submit().wait();
                done.map_err(|_| "a request failed")?;
            }
        }
        sums_are([bytes, bytes, 0], "the sums of the requests")?;
        upper.device.count_share(PAYER, SECTOR_SIZE);
        sums_are([bytes, bytes + SECTOR_SIZE, 0], "a share")?;
        // The next one begins without a line.
        lower.disk.stats.fold(PAYER, ::cgroup::ROOT);
    }
    Ok(())
}

/// A mapped disk takes more at once than most disks below it, which get
/// what they take, wherever the memory starts in its page.
fn small_disks_get_small_requests() -> TestResult {
    const ORDER: usize = 8;
    const LEN: usize = PAGE_SIZE << ORDER;
    let nvme = Limits {
        whole_pages: true,
        ..LIMITS
    };
    let usb = Limits {
        max_segments: 256,
        max_segment_bytes: 64 << 10,
        max_sectors: 240,
        ..nvme
    };
    let few_segments = Limits {
        max_segments: 2,
        max_segment_bytes: 3 * SECTOR as u32,
        ..LIMITS
    };
    let kinds = [(nvme, 512), (nvme, 4096), (usb, 512), (few_segments, 512)];
    let memory = frame::alloc_zeroed_frames(ORDER).ok_or("no memory for the test")?;
    let virt = memory.to_virt().as_ptr::<u8>();
    // SAFETY: the frames are the test's alone, and no request has them while
    // this is in use.
    let bytes = || unsafe { core::slice::from_raw_parts_mut(virt, LEN) };
    let through = |device: &BlockDevice, op: Op, from: usize, len: usize| {
        let mut batch = Batch::new(device);
        let segment = Segment {
            phys: memory.as_u64() + from as u64,
            len: len as u32,
        };
        let pushed = match op {
            Op::Read => batch.read(8, segment),
            _ => batch.write(8, segment),
        };
        pushed.map_err(|_| "a request was refused")?;
        let done = batch.submit().wait();
        done.map_err(|_| "a request failed")
    };
    let result = kinds.into_iter().try_for_each(|(limits, block)| {
        let ram = below_with(8 + LEN / SECTOR, CACHED, block, limits);
        let whole = block::device(below_dev(&ram)).ok_or("no disk")?;
        let sectors = whole.sectors();
        let linear = || upper(&[(0, sectors, "linear", &all_of(&whole))]);
        for kind in ["none", "linear", "crypt", "crypt on linear"] {
            // The last goes first, as it has the other.
            let disks: Vec<Upper> = match kind {
                "none" => Vec::new(),
                "linear" => vec![linear()?],
                "crypt" => vec![crypt(&ram, sectors as usize, "")?],
                _ => {
                    let lower = linear()?;
                    let line = format!("aes-xts-plain64 {KEY} 0 {}", all_of(&lower.device));
                    vec![upper(&[(0, sectors, "crypt", &line)])?, lower]
                }
            };
            let top = disks.first().map_or(&whole, |upper| &upper.device);
            for (from, len) in [(0, LEN), (SECTOR, LEN - PAGE_SIZE)] {
                let data = pattern(from + kind.len(), len);
                bytes()[from..from + len].copy_from_slice(&data);
                through(top, Op::Write, from, len)?;
                let at = 8 * SECTOR;
                let stored = ram.ram.bytes.lock()[at..at + len].to_vec();
                let wanted = match kind.starts_with("crypt") {
                    true => sealed(&data, 8, 1, SECTOR),
                    false => data.clone(),
                };
                check(stored == wanted, "the disk has something else")?;
                bytes().fill(0);
                through(top, Op::Read, from, len)?;
                check(bytes()[from..from + len] == data, "a read differs")?;
            }
        }
        Ok(())
    });
    frame::free_frames(memory, ORDER);
    result
}

/// A flush goes once to each disk below that has a cache.
fn flushes_reach_every_disk() -> TestResult {
    let disks = [
        below(64, CACHED),
        below(64, DURABLE),
        below(64, Features::default()),
    ];
    let line = |i: usize, start: u64| format!("{} {start}", disks[i].name);
    let upper = upper(&[
        (0, 8, "linear", &line(0, 0)),
        (8, 8, "linear", &line(1, 0)),
        (16, 8, "linear", &line(2, 0)),
        (24, 8, "linear", &line(0, 8)),
    ])?;
    upper.device.flush().map_err(|_| "a flush failed")?;
    let flushes = disks.each_ref().map(|below| below.ram.take_served());
    let one = vec![(Op::Flush, 0, 0, false)];
    check(
        flushes == [one.clone(), one, Vec::new()],
        "flushes went elsewhere",
    )?;
    check(
        !upper.device.disk.features().fua,
        "a disk without FUA promises it",
    )
}

/// What does not go wrong reaches the disk below, and a flush fails or gets
/// lost with the writes before it, unless another target needs it.
fn flakey_disks_fail_and_forget() -> TestResult {
    let below = below(64, CACHED);
    let old = pattern(5, PAGE_SIZE);
    write(
        &upper(&[(0, 64, "linear", &format!("{} 0", below.name))])?.device,
        8,
        &old,
        SECTOR,
    )?;
    below.ram.take_served();
    let new = pattern(6, PAGE_SIZE);
    let (write_op, flush_op) = ((Op::Write, 8, 8, false), (Op::Flush, 0, 0, false));
    let all = [write_op, flush_op];
    // The seconds and faults, whether a read, a write and a flush go well,
    // and what the disk below gets of the last two.
    for (faults, goes, reaches) in [
        ("0 180 1 drop_writes", [true, true, true], &all[..0]),
        ("0 180 1 error_writes", [true, false, false], &all[..0]),
        ("0 180 1 error_reads", [false, true, true], &all[..]),
        ("0 180", [false, false, false], &all[..0]),
        ("180 0", [true, true, true], &all[..]),
    ] {
        let line = format!("{} 0 {faults}", below.name);
        let upper = upper(&[(0, 64, "flakey", &line)])?;
        let was = below.ram.bytes.lock()[8 * SECTOR..][..PAGE_SIZE].to_vec();
        let found = read(&upper.device, 8, PAGE_SIZE);
        check(found.is_ok() == goes[0], "a read ended otherwise")?;
        check(found.is_err() || found == Ok(was), "a read differs")?;
        let written = write(&upper.device, 8, &new, PAGE_SIZE);
        check(written.is_ok() == goes[1], "a write ended otherwise")?;
        let flushed = upper.device.flush();
        check(flushed.is_ok() == goes[2], "a flush ended otherwise")?;
        check(
            below.ram.take_served() == reaches,
            "something else reached the disk",
        )?;
    }
    let line = |rest: &str| format!("{} {rest}", below.name);
    let upper = upper(&[
        (0, 8, "flakey", &line("0 0 180 1 drop_writes")),
        (8, 8, "linear", &line("8")),
    ])?;
    upper.device.flush().map_err(|_| "a flush failed")?;
    check(
        below.ram.take_served() == [flush_op],
        "a target went without its flush",
    )
}

/// The entries of the log in `bytes` that its start counts: the flags, the
/// first sector and how many, and the data or the mark.
fn logged(bytes: &[u8]) -> Vec<(u64, u64, u64, Vec<u8>)> {
    let field = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"));
    let mut at = SECTOR;
    let entry = |_| {
        let [sector, sectors, flags, mark] = [0, 8, 16, 24].map(|i| field(at + i));
        let from = match mark {
            0 => at + SECTOR,
            _ => at + Entry::LEN,
        };
        let data = match flags & Entry::DISCARD {
            0 => sectors as usize * SECTOR,
            _ => 0,
        };
        at += SECTOR + data;
        let kept = bytes[from..from + data + mark as usize].to_vec();
        (flags, sector, sectors, kept)
    };
    (0..field(16)).map(entry).collect()
}

/// A log has a write from the flush on that made it durable, a durable one
/// from its end on, a discard as a write, and a mark where it was set.
fn log_writes_logs_in_order() -> TestResult {
    let kinds = [CACHED, DURABLE, Features::default()];
    for (features, flushes) in kinds.into_iter().zip([3, 1, 0]) {
        let (below, log) = (below(256, features), below(256, CACHED));
        let line = format!("{} {}", below.name, log.name);
        let upper = upper(&[(0, 200, "log-writes", &line)])?;
        let device = &upper.device;
        let has = device.disk.features();
        check(
            has.flush && has.fua && has.discard,
            "the disk does not take all that a log can have",
        )?;
        let [first, second, third] = [1, 2, 3].map(|seed| pattern(seed, 3 * SECTOR));
        let durable = |sector: u64, data: &[u8]| -> TestResult {
            let pages = paged(data)?;
            let mut batch = Batch::new(device).write_through();
            fill(&mut batch, Op::Write, sector, &pages, data.len(), PAGE_SIZE)?;
            let done = batch.submit().wait();
            done.map_err(|_| "a durable write failed")
        };
        write(device, 8, &first, SECTOR)?;
        durable(16, &second)?;
        let discarded = device.erase(Op::Discard, [(64, 32)]);
        discarded.map_err(|_| "a discard failed")?;
        device.flush().map_err(|_| "a flush failed")?;
        write(device, 9, &third, PAGE_SIZE)?;
        let marked = upper.disk.test_message("mark here");
        marked.map_err(|_| "a mark was refused")?;
        durable(16, &third)?;
        check(
            read(device, 8, 4 * SECTOR)? == [&first[..SECTOR], &third].concat(),
            "a read differs",
        )?;
        check(
            upper.disk.test_message("key wipe") == Err(Errno::EINVAL),
            "another target's message was taken",
        )?;
        drop(upper);
        let served = below.ram.take_served();
        let count = |op| served.iter().filter(|served| served.0 == op).count();
        check(
            count(Op::Write) == 4
                && count(Op::Flush) == flushes
                && count(Op::Discard) == usize::from(features.discard),
            "the disk below got something else",
        )?;
        let past = served.iter().filter(|served| served.3).count();
        check(
            past == if features.fua { 2 } else { 0 },
            "a durable write did not go past the cache",
        )?;
        let wanted = [
            (Entry::FUA, 16, 3, second),
            (0, 8, 3, first),
            (Entry::DISCARD, 64, 32, Vec::new()),
            (Entry::FLUSH, 0, 0, Vec::new()),
            (Entry::MARK, 0, 0, b"here".to_vec()),
            (Entry::FUA, 16, 3, third.clone()),
            (0, 9, 3, third),
            (Entry::MARK, 0, 0, b"dm-log-writes-end".to_vec()),
        ];
        let bytes = log.ram.bytes.lock().clone();
        check(logged(&bytes) == wanted, "the log has something else")?;
    }
    Ok(())
}

/// Without a log that takes more, the disk serves what it is sent, and its
/// status says so.
fn log_writes_goes_on_alone() -> TestResult {
    let below = below(256, CACHED);
    let data = pattern(4, 20 * SECTOR);
    for lost in [true, false] {
        let log = below_with(32, CACHED, SECTOR as u32, LIMITS);
        let line = format!("{} {}", below.name, log.name);
        let upper = upper(&[(0, 256, "log-writes", &line)])?;
        write(&upper.device, 0, &data, PAGE_SIZE)?;
        log.ram.lost.store(lost, Ordering::Relaxed);
        for sector in [40, 80] {
            upper.device.flush().map_err(|_| "a flush failed")?;
            write(&upper.device, sector, &data, PAGE_SIZE)?;
        }
        let marked = upper.disk.test_message("mark late");
        marked.map_err(|_| "a mark was refused")?;
        let deadline = time::now() + Duration::from_secs(10);
        while !upper.disk.test_status().contains("logging_disabled") {
            check(time::now() < deadline, "the log goes on")?;
            sched::yield_now();
        }
        write(&upper.device, 120, &data, PAGE_SIZE)?;
        upper.device.flush().map_err(|_| "a flush failed")?;
        check(
            read(&upper.device, 120, data.len())? == data,
            "a read differs",
        )?;
    }
    Ok(())
}

/// Writes that no flush follows do not wait for one when they have taken the
/// target's share of the memory, and all of them are in the log.
fn log_writes_bounds_its_pages() -> TestResult {
    const LEN: usize = 1 << 20;
    const ROUNDS: usize = 40;
    let below = below(LEN / SECTOR, CACHED);
    let log = below_with((ROUNDS + 3) * LEN / SECTOR, CACHED, SECTOR as u32, LIMITS);
    let line = format!("{} {}", below.name, log.name);
    let upper = upper(&[(0, (LEN / SECTOR) as u64, "log-writes", &line)])?;
    let pages = paged(&pattern(5, LEN))?;
    for _ in 0..ROUNDS {
        let done = batch(&upper.device, Op::Write, 0, &pages, LEN, PAGE_SIZE)?.submit();
        done.wait().map_err(|_| "a write failed")?;
    }
    drop(upper);
    let bytes = log.ram.bytes.lock();
    let field = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"));
    let (mut at, mut sectors) = (SECTOR, 0);
    for _ in 0..field(16) {
        sectors += field(at + 8) as usize;
        at += SECTOR + field(at + 8) as usize * SECTOR;
    }
    check(
        sectors == ROUNDS * LEN / SECTOR,
        "the log lacks what was written",
    )
}

/// A write that is to be durable is so on the disk below.
fn durable_writes_pass_through() -> TestResult {
    let below = below(64, DURABLE);
    let upper = crypt(&below, 64, "")?;
    check(upper.device.disk.features().fua, "FUA got lost")?;
    let pages = paged(&pattern(4, PAGE_SIZE))?;
    for through in [true, false] {
        let mut batch = Batch::new(&upper.device);
        if through {
            batch = batch.write_through();
        }
        fill(&mut batch, Op::Write, 8, &pages, PAGE_SIZE, PAGE_SIZE)?;
        batch.submit().wait().map_err(|_| "a write failed")?;
        check(
            below.ram.take_served() == [(Op::Write, 8, 8, through)],
            "a write is not as durable as asked for",
        )?;
    }
    Ok(())
}

/// What a discard leaves tells where data was, so `crypt` passes them on only
/// if its line says so.
fn discards_ask_for_leave() -> TestResult {
    let below = below(1024, CACHED);
    let runs = [(8, 100)];
    {
        let upper = crypt(&below, 1024, "")?;
        check(
            upper.device.erase(Op::Discard, runs) == Err(Errno::EOPNOTSUPP),
            "a discard was taken",
        )?;
    }
    let upper = crypt(&below, 1024, " 1 allow_discards")?;
    let discarded = upper.device.erase(Op::Discard, runs);
    discarded.map_err(|_| "a discard failed")?;
    let mut served = below.ram.take_served();
    served.sort_by_key(|&(_, sector, ..)| sector);
    check(
        served == [(Op::Discard, 8, 64, false), (Op::Discard, 72, 36, false)],
        "another range was discarded",
    )?;
    drop(upper);
    let unit = |options| {
        let upper = crypt(&below, 1024, options)?;
        Ok::<_, &'static str>(upper.device.disk.discard_granularity())
    };
    check(
        unit("")? == 0 && unit(" 2 allow_discards sector_size:4096")? == 4096,
        "the smallest discard is another",
    )
}

/// One request over several targets.
fn targets_split_requests() -> TestResult {
    let below = below(64, CACHED);
    let upper = upper(&[
        (0, 3, "linear", &format!("{} 20", below.name)),
        (3, 2, "zero", ""),
        (5, 11, "linear", &format!("{} 40", below.name)),
        (16, 8, "error", ""),
    ])?;
    let mut data = pattern(5, 16 * SECTOR);
    write(&upper.device, 0, &data, PAGE_SIZE)?;
    {
        let disk = below.ram.bytes.lock();
        check(
            disk[20 * SECTOR..23 * SECTOR] == data[..3 * SECTOR]
                && disk[40 * SECTOR..51 * SECTOR] == data[5 * SECTOR..],
            "sectors went elsewhere",
        )?;
    }
    data[3 * SECTOR..5 * SECTOR].fill(0);
    check(
        read(&upper.device, 0, data.len())? == data,
        "a read differs",
    )?;
    check(
        read(&upper.device, 8, 16 * SECTOR).is_err(),
        "a read of an error target went well",
    )
}

/// A disk that goes away fails what is sent to it, and the mapping goes as
/// any other.
fn a_lost_disk_fails_requests() -> TestResult {
    let below = below(4096, CACHED);
    let upper = crypt(&below, 4096, "")?;
    let data = pattern(6, 1 << 20);
    write(&upper.device, 0, &data, PAGE_SIZE)?;
    below.ram.lost.store(true, Ordering::Relaxed);
    for len in [PAGE_SIZE, data.len()] {
        check(
            read(&upper.device, 0, len).is_err(),
            "a read went well without a disk",
        )?;
        check(
            write(&upper.device, 0, &data[..len], PAGE_SIZE).is_err(),
            "a write went well without a disk",
        )?;
    }
    check(
        upper.device.flush().is_err(),
        "a flush went well without a disk",
    )?;
    below.ram.lost.store(false, Ordering::Relaxed);
    check(
        read(&upper.device, 0, data.len())? == data,
        "the disk came back and a read differs",
    )
}

/// Lets `ram` serve what it holds again and again until `work` is done.
fn served_meanwhile<T>(ram: &Arc<Ram>, work: impl FnOnce() -> T) -> Result<T, &'static str> {
    let over = Arc::new(AtomicU32::new(0));
    ram.holds.store(true, Ordering::Relaxed);
    let (disk, end) = (ram.clone(), over.clone());
    let thread = sched::spawn("ram-disk", move || {
        while end.load(Ordering::Acquire) == 0 {
            disk.release();
            sched::yield_now();
        }
        disk.holds.store(false, Ordering::Relaxed);
        disk.release();
        end.store(2, Ordering::Release);
    });
    thread.map_err(|_| "no thread for the disk")?;
    let result = work();
    over.store(1, Ordering::Release);
    while over.load(Ordering::Acquire) != 2 {
        sched::yield_now();
    }
    Ok(result)
}

/// Writes go on when there is no memory for the contents of files, though
/// the disk takes its time with each, and reads do.
fn crypt_short_of_memory() -> TestResult {
    const LEN: usize = 4 << 20;
    let below = below(LEN / SECTOR, CACHED);
    let upper = crypt(&below, LEN / SECTOR, "")?;
    let data = pattern(7, LEN);
    let (out, back) = (paged(&data)?, paged(&vec![0; LEN])?);
    let result = short_of_memory(|| {
        served_meanwhile(&below.ram, || -> TestResult {
            let written = batch(&upper.device, Op::Write, 0, &out, LEN, PAGE_SIZE)?.submit();
            written.wait().map_err(|_| "a write failed")?;
            let read = batch(&upper.device, Op::Read, 0, &back, LEN, PAGE_SIZE)?.submit();
            read.wait().map_err(|_| "a read failed")
        })
    })?;
    result??;
    check(unpaged(&back, LEN) == data, "a read differs")
}

/// However much is written, no more than its share of the memory is on the
/// way to a slow disk.
fn crypt_bounds_its_pages() -> TestResult {
    const LEN: usize = 48 << 20;
    const MOST: usize = 32 << 20;
    let below = below(LEN / SECTOR, CACHED);
    let upper = crypt(&below, LEN / SECTOR, "")?;
    let page = paged(&pattern(8, PAGE_SIZE))?;
    let written = served_meanwhile(&below.ram, || -> TestResult {
        let mut batch = Batch::new(&upper.device);
        for sector in (0..LEN / SECTOR).step_by(PAGE_SIZE / SECTOR) {
            fill(
                &mut batch,
                Op::Write,
                sector as u64,
                &page,
                PAGE_SIZE,
                PAGE_SIZE,
            )?;
        }
        batch.submit().wait().map_err(|_| "a write failed")
    })?;
    written?;
    check(
        below.ram.most.load(Ordering::Relaxed) <= MOST,
        "more pages were out than a target may have",
    )
}

/// A suspend waits for what is in flight, and a request that comes then
/// waits for the resume.
fn suspended_disks_wait() -> TestResult {
    let below = below(64, CACHED);
    let upper = crypt(&below, 64, "")?;
    let pages = paged(&pattern(9, PAGE_SIZE))?;
    let write = || batch(&upper.device, Op::Write, 0, &pages, PAGE_SIZE, PAGE_SIZE);
    let first = write()?.submit();
    first.wait().map_err(|_| "a write failed")?;
    upper.disk.test_suspend();
    below.ram.take_served();
    let second = write()?.submit();
    for _ in 0..100 {
        sched::yield_now();
    }
    check(
        !second.is_done() && below.ram.take_served().is_empty(),
        "a suspended disk took a write",
    )?;
    let resumed = upper.disk.test_resume();
    resumed.map_err(|_| "the disk was not resumed")?;
    second.wait().map_err(|_| "the write that waited failed")?;
    check(
        below.ram.take_served().len() == 1,
        "the write that waited got lost",
    )
}

/// The last close leaves nothing in the cache, not even a page whose read
/// ends later, and one before the last leaves everything.
fn closed_disks_forget_pages() -> TestResult {
    let below = below(64, CACHED);
    let upper = upper(&[(0, 64, "linear", &format!("{} 0", below.name))])?;
    let device = &upper.device;
    let open = || block::BlockFile::open(device.clone(), false).map_err(|_| "no open");
    let (first, last) = (open()?, open()?);
    let page = device.cache.page(device, 0);
    page.map_err(|_| "a read failed")?;
    let held = device.cache.len();
    drop(first);
    check(
        held != 0 && device.cache.len() == held,
        "an open disk lost its pages",
    )?;
    drop(last);
    check(device.cache.is_empty(), "a closed disk kept its pages")?;

    let last = open()?;
    upper.disk.test_suspend();
    let read = sched::attempt(|| device.cache.page(device, 0));
    let waits = matches!(read, Err(Errno::EAGAIN)) && !device.cache.is_empty();
    drop(last);
    let forgotten = device.cache.is_empty();
    let resumed = upper.disk.test_resume();
    resumed.map_err(|_| "the disk was not resumed")?;
    // Waits for all that is on its way.
    upper.disk.test_suspend();
    let resumed = upper.disk.test_resume();
    resumed.map_err(|_| "the disk was not resumed")?;
    check(waits, "the read did not wait for the disk")?;
    check(
        forgotten && device.cache.is_empty(),
        "a page came in after the last close",
    )
}

/// A key goes only from a suspended disk, which does not go on before it has
/// one again, and the table shows zeroes for it.
fn a_wiped_key_is_gone() -> TestResult {
    let below = below(64, CACHED);
    let upper = crypt(&below, 64, "")?;
    let data = pattern(10, PAGE_SIZE);
    write(&upper.device, 0, &data, PAGE_SIZE)?;
    let shown = |key: &str| upper.disk.test_line().contains(key);
    check(shown(KEY), "the table does not show the key")?;
    check(
        upper.disk.test_message("key wipe") == Err(Errno::EINVAL),
        "a key went while requests may use it",
    )?;
    upper.disk.test_suspend();
    let wiped = upper.disk.test_message("key wipe");
    wiped.map_err(|_| "the key was not wiped")?;
    check(
        !shown(&KEY[..16]) && shown(&"0".repeat(128)),
        "a wiped key is shown",
    )?;
    check(
        upper.disk.test_resume() == Err(Errno::EAGAIN),
        "a disk went on without its key",
    )?;
    check(
        upper.disk.test_message(&format!("key set {}", &KEY[..64])) == Err(Errno::EINVAL),
        "a shorter key was taken",
    )?;
    let set = upper.disk.test_message(&format!("key set {KEY}"));
    set.map_err(|_| "the key was not taken")?;
    let resumed = upper.disk.test_resume();
    resumed.map_err(|_| "the disk was not resumed")?;
    check(read(&upper.device, 0, PAGE_SIZE)? == data, "a read differs")
}

/// The key of a disk may go while requests are under way. Those that need it
/// after that end with an error, and one that waits for a resume does at once.
fn a_key_goes_from_a_busy_disk() -> TestResult {
    let below = below(64, CACHED);
    let upper = crypt(&below, 64, "")?;
    let data = pattern(11, PAGE_SIZE);
    write(&upper.device, 0, &data, PAGE_SIZE)?;
    let (out, back) = (paged(&data)?, paged(&vec![0; PAGE_SIZE])?);
    let send = |op, sector, pages| batch(&upper.device, op, sector, pages, PAGE_SIZE, PAGE_SIZE);
    below.ram.holds.store(true, Ordering::Relaxed);
    let written = send(Op::Write, 8, &out)?.submit();
    let read = send(Op::Read, 0, &back)?.submit();
    let forgotten = upper.disk.test_forget();
    below.ram.holds.store(false, Ordering::Relaxed);
    below.ram.release();
    forgotten?;
    let results = [written.wait(), read.wait()].map(|ended| ended.is_ok());
    check(
        results == [true, false],
        "what the disk had did not go well, or a read did without a key",
    )?;
    check(unpaged(&back, PAGE_SIZE) != data, "a read shows the data")?;
    check(!upper.disk.test_line().contains(&KEY[..16]), "a key stays")?;
    let sealed = sealed(&data, 8, 1, SECTOR);
    check(
        below.ram.bytes.lock()[PAGE_SIZE..][..PAGE_SIZE] == sealed[..],
        "a write under way is not encrypted",
    )?;

    let upper = crypt(&below, 64, "")?;
    upper.disk.test_suspend();
    below.ram.take_served();
    let waits = batch(&upper.device, Op::Write, 0, &out, PAGE_SIZE, PAGE_SIZE)?.submit();
    upper.disk.test_forget()?;
    check(waits.wait().is_err(), "a write went well without a key")?;
    check(below.ram.take_served().is_empty(), "a write went through")
}

/// Wherever a write is when the key goes, each sector below is what that key
/// makes of it, or was not written.
fn writes_end_with_their_key() -> TestResult {
    const LEN: usize = 1 << 20;
    const ROUNDS: u32 = 24;
    const UNWRITTEN: [u8; SECTOR] = [0x5a; SECTOR];
    let data = pattern(12, LEN);
    let (out, sealed) = (paged(&data)?, sealed(&data, 0, 1, SECTOR));
    for round in 0..ROUNDS {
        let below = below(LEN / SECTOR, CACHED);
        let upper = crypt(&below, LEN / SECTOR, "")?;
        let write = || {
            let batch = batch(&upper.device, Op::Write, 0, &out, LEN, PAGE_SIZE)?;
            Ok::<_, &str>(batch.submit().wait().is_ok())
        };
        let from = time::now();
        check(write()?, "a write failed")?;
        let takes = time::now().saturating_duration_since(from);
        below.ram.bytes.lock().fill(UNWRITTEN[0]);

        let step = Arc::new(AtomicU32::new(0));
        let reach = |step: &AtomicU32, number| {
            while step.load(Ordering::Acquire) < number {
                sched::yield_now();
            }
        };
        let (join, disk, its) = (Join::new(), upper.disk.clone(), step.clone());
        join.spawn(move || {
            its.store(1, Ordering::Release);
            reach(&its, 2);
            let from = time::now();
            while time::now().saturating_duration_since(from) < takes * round / ROUNDS {
                core::hint::spin_loop();
            }
            let forgotten = disk.test_forget();
            its.store(3, Ordering::Release);
            forgotten
        })?;
        reach(&step, 1);
        step.store(2, Ordering::Release);
        while step.load(Ordering::Acquire) < 3 {
            write()?;
            sched::yield_now();
        }
        join.wait(1)?;
        check(!write()?, "a write went well without a key")?;
        let bytes = below.ram.bytes.lock();
        let mut sectors = bytes.chunks(SECTOR).zip(sealed.chunks(SECTOR));
        check(
            sectors.all(|(there, sealed)| there == sealed || there == UNWRITTEN),
            "something else than what the key makes is on the disk",
        )?;
    }
    Ok(())
}

/// A block in every lane of the bitsliced code: bit `n` of word `b` is bit
/// `b` of byte `n`.
fn planes(block: &[u8; aes::BLOCK]) -> [u64; 8] {
    core::array::from_fn(|b| {
        let bit = |n: usize| u64::from(block[n % aes::BLOCK] >> b & 1) << n;
        (0..64).map(bit).sum()
    })
}

/// No part of a round key is on the stack once the keys of a disk are made,
/// after they were used, and when they are gone.
fn keys_leave_the_stack() -> TestResult {
    let join = Join::new();
    join.spawn(|| {
        let mut key = vec![0; 64];
        crate::random::fill(&mut key);
        let mut bytes = vec![0; PAGE_SIZE];
        let at = bytes.as_mut_ptr();
        let run = Run {
            number: 0,
            step: 1,
            unit: SECTOR,
            units: PAGE_SIZE / SECTOR,
        };
        let mut seen = Vec::new();
        for engine in [Engine::Hardware, Engine::Software] {
            let (left, xts) = stack_left(|| Xts::new(&key, engine));
            let xts = xts.ok_or("no keys of 64 bytes")?;
            seen.push((engine, "made", left));
            if engine == Engine::Software || arch::has_aes() {
                let (left, ()) = stack_left(|| {
                    // SAFETY: the run is all of `bytes`.
                    unsafe {
                        xts.encrypt(run, at, at);
                        xts.decrypt(run, at, at);
                    }
                });
                seen.push((engine, "used", left));
            }
            let (left, ()) = stack_left(|| drop(xts));
            seen.push((engine, "gone", left));
        }

        // Only here, as this leaves the round keys on the stack.
        let mut words = BTreeSet::new();
        // Each word of a plane repeats 16 bits, which others may do too.
        let mut pairs = BTreeSet::new();
        for half in key.chunks(32) {
            let keys = Keys::new(half).ok_or("no key of 32 bytes")?;
            for round in 0..=keys.rounds() {
                for block in [keys.round(round), keys.unmixed(round)] {
                    words.extend(block.as_chunks().0.iter().map(|it| u64::from_ne_bytes(*it)));
                    pairs.extend(planes(&block).array_windows::<2>().copied());
                }
            }
        }
        let mut clean = true;
        for (engine, step, left) in &seen {
            let whole = left.iter().filter(|word| words.contains(word)).count();
            let sliced = left.array_windows::<2>();
            let sliced = sliced.filter(|pair| pairs.contains(*pair)).count();
            if whole + sliced != 0 {
                kprintln!("{engine:?} {step}: {whole} words, {sliced} pairs of planes");
                clean = false;
            }
        }
        check(clean, "round keys are on the stack")
    })?;
    join.wait(1)
}

/// Tables that cannot work are refused, and leave their devices free.
fn circles_and_bad_tables() -> TestResult {
    let below = below(64, CACHED);
    let refused = |lines: &[(u64, u64, &str, &str)]| match Mapped::test_new(lines) {
        Ok((disk, _)) => {
            disk.test_remove();
            false
        }
        Err(_) => true,
    };
    let name = &below.name;
    let ends_late = format!("{name} 1");
    let short = format!("aes-xts-plain64 {} 0 {name} 0", &KEY[..48]);
    let odd = format!("aes-xts-plain64 {KEY} 0 {name} 0 1 sector_size:4096");
    for lines in [
        &[(0, 64, "linear", ends_late.as_str())][..],
        &[(0, 8, "linear", "240:9999 0")],
        &[(0, 8, "nothing", "")],
        &[(8, 8, "zero", "")],
        &[(0, 8, "zero", ""), (9, 8, "zero", "")],
        &[(0, 8, "crypt", &short)],
        &[(0, 9, "crypt", &odd)],
        &[],
    ] {
        check(refused(lines), "a bad table was taken")?;
    }
    let line = format!("{name} 0");
    let outer = upper(&[(0, 64, "linear", &line)])?;
    let own = format!("{}:{} 0", outer.device.dev.major, outer.device.dev.minor);
    check(
        outer.disk.test_load(&[(0, 64, "linear", &own)]).is_err(),
        "a disk was made of itself",
    )?;
    let taken = block::BlockFile::open(block::device(below_dev(&below)).ok_or("no disk")?, true);
    check(
        matches!(taken, Err(Errno::EBUSY)),
        "someone else got a disk that a table has",
    )?;
    drop(outer);
    let free = block::BlockFile::open(block::device(below_dev(&below)).ok_or("no disk")?, true);
    check(free.is_ok(), "a table that went kept its disk")
}

/// The parameters of a `linear` line for all of `device`.
fn all_of(device: &BlockDevice) -> String {
    format!("{}:{} 0", device.dev.major, device.dev.minor)
}

/// The stack that a write of `bytes` to `device` and a read of them take
/// where they are sent and where the disk below ends them, out of a few runs
/// that no interrupt lengthened.
fn stack_of_requests(
    ram: &Arc<Ram>,
    device: &BlockDevice,
    bytes: &[u8],
) -> Result<[usize; 4], &'static str> {
    let pages = paged(bytes)?;
    let mut least = [usize::MAX; 4];
    for _ in 0..5 {
        for (at, op) in [Op::Write, Op::Read].into_iter().enumerate() {
            let batch = batch(device, op, 0, &pages, bytes.len(), PAGE_SIZE)?;
            ram.holds.store(true, Ordering::Relaxed);
            let (sent, done) = stack_used(|| batch.submit());
            ram.holds.store(false, Ordering::Relaxed);
            let (ended, ()) = stack_used(|| ram.release());
            done.wait().map_err(|_| "a request failed")?;
            least[2 * at] = least[2 * at].min(sent);
            least[2 * at + 1] = least[2 * at + 1].min(ended);
        }
    }
    Ok(least)
}

/// As many disks as may be on top of each other serve requests within the
/// stack that is left for them, and there is no way to one more.
fn stacks_up_to_the_most() -> TestResult {
    let join = Join::new();
    join.spawn(|| {
        const SECTORS: u64 = 256;
        let data = pattern(3, SECTORS as usize * SECTOR);
        for kind in ["linear", "crypt"] {
            let ram = below(SECTORS as usize, CACHED);
            let whole = block::device(below_dev(&ram)).ok_or("no disk")?;
            let raw = stack_of_requests(&ram.ram, &whole, &data)?;
            // The last goes first, as it has the others.
            let mut disks: Vec<Upper> = Vec::new();
            let mut top = whole.clone();
            while disks.len() < MOST {
                let on = all_of(&top);
                let line = match kind == "crypt" || disks.len() + 1 == MOST {
                    true => ("crypt", format!("aes-xts-plain64 {KEY} 0 {on}")),
                    false => ("linear", on),
                };
                disks.insert(0, upper(&[(0, SECTORS, line.0, &line.1)])?);
                top = disks[0].device.clone();
                let used = stack_of_requests(&ram.ram, &top, &data)?;
                let more: [usize; 4] = core::array::from_fn(|i| used[i].saturating_sub(raw[i]));
                kprintln!(
                    "Epitaph mapper stack kind={kind} disks={} write={} its_end={} read={} its_end={}",
                    disks.len(),
                    more[0],
                    more[1],
                    more[2],
                    more[3],
                );
                check(
                    more.iter().all(|&more| more <= ROOM),
                    "requests took more stack than there is for them",
                )?;
            }
            write(&top, 0, &data, PAGE_SIZE)?;
            check(top.flush().is_ok(), "a flush failed")?;
            check(
                read(&top, 0, data.len())? == data,
                "the data did not come back through all disks",
            )?;

            let more = all_of(&top);
            check(
                matches!(
                    Mapped::test_new(&[(0, 8, "linear", &more)]),
                    Err(Errno::EMLINK)
                ),
                "a disk went on top of too many",
            )?;
            // Nor does the top get something below it.
            let other = below(SECTORS as usize, CACHED);
            let other = upper(&[(0, SECTORS, "linear", &format!("{} 0", other.name))])?;
            let bottom = disks.last().ok_or("no disks")?;
            let deeper = all_of(&other.device);
            check(
                bottom.disk.test_load(&[(0, SECTORS, "linear", &deeper)]) == Err(Errno::EMLINK),
                "a disk went below too many",
            )?;
        }
        Ok(())
    })?;
    join.wait(1)
}

/// Disks that each have the one below twice are looked at once each, and
/// serve their halves from there.
fn disks_named_twice() -> TestResult {
    const HALF: u64 = 64;
    let ram = below(HALF as usize, CACHED);
    let mut disks: Vec<Upper> = Vec::new();
    let mut top = block::device(below_dev(&ram)).ok_or("no disk")?;
    while disks.len() < MOST {
        let on = all_of(&top);
        let lines = [(0, HALF, "linear", &*on), (HALF, HALF, "linear", &*on)];
        disks.insert(0, upper(&lines)?);
        top = disks[0].device.clone();
    }
    let mut looks = 0;
    let walked = top.disk.visit(&mut |_| {
        looks += 1;
        Ok(())
    });
    check(
        walked.is_ok() && looks == MOST + 1,
        "a disk was looked at more than once",
    )?;
    let data = pattern(5, HALF as usize * SECTOR);
    write(&top, HALF, &data, PAGE_SIZE)?;
    check(
        read(&top, 0, data.len())? == data,
        "the halves are not the same sectors",
    )
}

/// A disk on one that is suspended can be made, though nobody can read what its
/// volume is called. The names come once both go on.
fn names_do_not_wait_for_a_resume() -> TestResult {
    let ram = below(256, CACHED);
    {
        let mut bytes = ram.ram.bytes.lock();
        let superblock = &mut bytes[1024..][..1024];
        superblock[56..58].copy_from_slice(&[0x53, 0xef]);
        superblock[120..125].copy_from_slice(b"label");
    }
    let disk = block::device(below_dev(&ram)).ok_or("no disk")?;
    let one = upper(&[(0, 256, "linear", &all_of(&disk))])?;
    one.disk.test_suspend();
    let two = upper(&[(0, 256, "linear", &all_of(&one.device))])?;
    let fs = Tmpfs::new(Dev::new(0, 42), Arc::new(Clock), 0o755);
    let has_names = || !Links::create_in(&fs, &two.device).is_empty();
    check(!has_names(), "a suspended disk was read")?;
    one.disk.test_resume().map_err(|_| "no resume")?;
    check(has_names(), "a volume without its name")
}

fn below_dev(below: &Below) -> Dev {
    match &below.entry.what {
        crate::device::What::Block(block) => block.dev,
        _ => unreachable!("a disk is a block device"),
    }
}

/// A disk that is closed while all are removed goes, whichever comes first.
/// Both wait for the lock of its opens, the removal in front, so the last
/// close comes right after the removal found the disk open.
fn disks_go_with_their_last_close() -> TestResult {
    const ROUNDS: usize = 200;
    let queue = Duration::from_micros(100);
    for _ in 0..ROUNDS {
        let made = Mapped::test_new(&[(0, 8, "zero", "")]);
        let (disk, device) = made.map_err(|_| "the table was refused")?;
        let file = block::BlockFile::open(device.clone(), false).map_err(|_| "no open")?;
        let join = Join::new();
        let users = device.disk.users.lock();
        join.spawn(|| {
            Mapped::test_remove_all();
            Ok(())
        })?;
        sched::sleep(queue);
        join.spawn(move || {
            drop(file);
            Ok(())
        })?;
        sched::sleep(queue);
        drop(users);
        join.wait(2)?;
        let deadline = time::now() + Duration::from_secs(1);
        while block::device(device.dev).is_some() {
            if time::now() >= deadline {
                disk.test_remove();
                return Err("a closed disk that was to go stayed");
            }
            sched::yield_now();
        }
    }
    Ok(())
}
