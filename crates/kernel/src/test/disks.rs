//! The drivers of virtio-scsi, SATA, ATAPI and NVMe disks, on a disk of each that xtask
//! gives the machine: 16 MiB that read as zeros.

use alloc::{boxed::Box, format, string::String, sync::Arc, vec, vec::Vec};
use core::{
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
    time::Duration,
};

use abi::Errno;

use super::{check, storage::ram_device_with, Test, TestResult};
use crate::{
    block::{
        self, nvme, virtio_scsi, watchdog, Batch, BlockDevice, Op, Request, Segment, SECTOR_SIZE,
    },
    device::{self, poll},
    kprintln, log,
    mm::{self, frame, PAGE_SIZE},
    sched,
    sync::IrqSpinLock,
    time::{self, skip},
};

pub(super) const TESTS: &[Test] = &[
    ("names_and_sizes", names_and_sizes),
    ("scsi_long_answer", scsi_long_answer),
    ("every_bus_master_can_stop", every_bus_master_can_stop),
    ("sata_bad_sectors", sata_bad_sectors),
    ("optical_reads", optical_reads),
    ("a_lost_command_is_sent_again", a_lost_command_is_sent_again),
    (
        "a_command_without_an_answer_is_told_of",
        a_command_without_an_answer_is_told_of,
    ),
    ("a_disk_has_its_time", a_disk_has_its_time),
    (
        "a_command_lost_every_time_fails",
        a_command_lost_every_time_fails,
    ),
    (
        "an_unplugged_controller_is_given_up",
        an_unplugged_controller_is_given_up,
    ),
    ("a_controller_is_lent_memory", nvme::simulated::lends_memory),
    ("dead_disks_hold_nothing_up", dead_disks_hold_nothing_up),
    ("who_holds_a_stop_up_is_named", who_holds_a_stop_up_is_named),
    // The last one, as the first NVMe disk is gone after it.
    (
        "a_read_is_lost_while_a_disk_is_found",
        a_read_is_lost_while_a_disk_is_found,
    ),
];

const PAGE_SECTORS: u64 = PAGE_SIZE as u64 / SECTOR_SIZE;

fn disk(name: &str) -> Result<Arc<BlockDevice>, &'static str> {
    let mut devices = block::devices().into_iter();
    devices
        .find(|device| device.name == name)
        .ok_or("a disk is missing")
}

const DISKS: usize = 3;
/// What becomes of a read from each of them.
type Reads = [Result<(), Errno>; DISKS];
const FINE: Reads = [Ok(()); DISKS];

/// One of each driver that looks for lost commands: SCSI, NVMe and SATA.
fn disks() -> Result<[Arc<BlockDevice>; DISKS], &'static str> {
    Ok([disk("sda")?, disk("nvme0n1")?, disk("sdb")?])
}

/// Another kernel may only start once no device writes to memory any more, for
/// which each needs a driver: every driver has to say how its device stops.
fn every_bus_master_can_stop() -> TestResult {
    let mut unstopped = device::unstopped().into_iter();
    match unstopped.next() {
        Some(address) => {
            kprintln!("{address} has no driver and may write to memory");
            Err("a device may write to memory and has no driver")
        }
        None => Ok(()),
    }
}

fn names_and_sizes() -> TestResult {
    for (disk, (major, minor)) in disks()?.iter().zip([(8, 0), (259, 0), (8, 16)]) {
        check(
            (disk.dev.major, disk.dev.minor) == (major, minor),
            "a disk has another number",
        )?;
        check(disk.bytes() == 16 << 20, "a disk has another size")?;
        check(disk.disk.sector_size == 512, "a disk has another block")?;
        check(!disk.read_only(), "a disk is read-only")?;
    }
    Ok(())
}

/// A target may list more units than fit a page, in a buffer that is made of
/// single frames when memory is in pieces.
fn scsi_long_answer() -> TestResult {
    const LEN: usize = 8 * PAGE_SIZE;
    super::mm::in_single_frames(|| {
        let buffer = vec![0u8; LEN];
        check(mm::is_scattered(&buffer), "a buffer is a block")?;
        check(
            virtio_scsi::units_listed_in(LEN).as_deref() == Some(&[0]),
            "the target does not list its unit",
        )
    })
}

/// Reads a page from each disk into memory that holds something else,
/// having the drivers lose `lose` commands in all, and returns how each
/// read ended.
fn read_losing(lose: u32) -> Result<Reads, &'static str> {
    let disks = disks()?;
    let order = DISKS.next_power_of_two().ilog2() as usize;
    let memory = frame::alloc_zeroed_frames(order).ok_or("no frames")?;
    let start = memory.to_virt().as_ptr::<u8>();
    // SAFETY: the frames are this function's until it frees them.
    unsafe { core::ptr::write_bytes(start, 0xa5, DISKS * PAGE_SIZE) };
    watchdog::LOSE.store(lose, core::sync::atomic::Ordering::SeqCst);
    let mut reads = Vec::new();
    for (index, disk) in disks.iter().enumerate() {
        let segment = Segment {
            phys: memory.as_u64() + (index * PAGE_SIZE) as u64,
            len: PAGE_SIZE as u32,
        };
        let mut batch = Batch::new(disk);
        let pushed = batch.push(Op::Read, PAGE_SECTORS, PAGE_SECTORS, Some(segment));
        pushed.map_err(|_| "a read was refused")?;
        reads.push(batch.submit());
    }
    let ended = core::array::from_fn(|at| reads[at].wait());
    watchdog::LOSE.store(0, core::sync::atomic::Ordering::SeqCst);
    // SAFETY: as above, and the disks are done with them.
    let bytes = unsafe { core::slice::from_raw_parts(start, DISKS * PAGE_SIZE) };
    let filled = bytes
        .chunks(PAGE_SIZE)
        .zip(&ended)
        .all(|(page, ended)| ended.is_err() || page.iter().all(|&byte| byte == 0));
    frame::free_frames(memory, order);
    check(filled, "a read that succeeds leaves the memory as it was")?;
    Ok(ended)
}

fn a_lost_command_is_sent_again() -> TestResult {
    check(read_losing(0)? == FINE, "a read fails without trouble")?;
    check(
        read_losing(DISKS as u32)? == FINE,
        "a read fails for one lost command",
    )?;
    check(read_losing(0)? == FINE, "a read fails after a reset")
}

/// The log tells once of a command that a disk leaves without an answer, before
/// its driver sends it again.
fn a_command_without_an_answer_is_told_of() -> TestResult {
    let mut cursor = log::end();
    check(read_losing(DISKS as u32)? == FINE, "a read fails")?;
    let mut told = [0; DISKS];
    let mut text = [0; 256];
    while let Some(len) = log::next(&mut cursor, &mut text) {
        let line = String::from_utf8_lossy(&text[..len.min(text.len())]);
        if line.contains("the device has not answered it") {
            for (who, told) in ["virtio-scsi", "nvme0", "ahci"].iter().zip(&mut told) {
                *told += usize::from(line.starts_with(&format!("Epitaph {who} ")));
            }
        }
    }
    kprintln!("told of commands without an answer: {told:?}");
    check(told == [1; DISKS], "how often the log tells of each")
}

/// The clock leaves out no idle time while a disk has a command, or the limit
/// for its answer would pass at once.
fn a_disk_has_its_time() -> TestResult {
    // Read first and last, as the host may stop the CPU in between.
    let (counter, clock) = (time::raw(), time::now());
    let _skips = skip::idle_time();
    let lost = Arc::new(IrqSpinLock::new(None));
    let result = lost.clone();
    sched::spawn("ktest", move || {
        let read = read_losing(1);
        *result.lock() = Some(read);
    })
    .map_err(|_| "cannot spawn a thread")?;
    while lost.lock().is_none() {
        sched::sleep(Duration::from_millis(20));
        let clock = time::now().saturating_duration_since(clock);
        if lost.lock().is_none() && clock > time::raw() - counter + Duration::from_millis(1) {
            // The reader ends by itself.
            return Err("the clock skipped time that a disk had");
        }
    }
    let read = lost.lock().take().ok_or("no answer")??;
    check(read == FINE, "a read fails")
}

fn a_command_lost_every_time_fails() -> TestResult {
    check(
        read_losing(u32::MAX)? == [Err(Errno::EIO); DISKS],
        "a read the disk never saw succeeds",
    )?;
    check(
        read_losing(0)? == FINE,
        "a disk does not work after a read that failed",
    )
}

/// A controller is unplugged with a read under way. The read fails, and
/// neither that nor the end of the machine waits for the controller.
fn an_unplugged_controller_is_given_up() -> TestResult {
    const AT_ONCE: Duration = Duration::from_millis(500);
    let (driver, controller) = nvme::simulated::unplugged()?;
    let (device, _) = ram_device_with(Vec::new(), PAGE_SIZE as u64, |disk| {
        disk.driver = block::Backend::Hardware(driver.clone());
    });
    let page = crate::dma::Shared::new(PAGE_SIZE)?;
    let segment = Segment {
        phys: page.address(0),
        len: PAGE_SIZE as u32,
    };
    let mut batch = Batch::new(&device);
    batch.read(0, segment).map_err(|_| "a read was refused")?;
    let read = batch.submit();
    let start = time::now();
    let busy = controller.check(&|_| true);
    check(time::now() < start + AT_ONCE, "its reset waits for it")?;
    check(!busy, "a command is still under way")?;
    check(read.wait() == Err(Errno::EIO), "the read succeeds")?;
    let start = time::now();
    driver.shut_down(block::Shutdown::Restart);
    check(time::now() < start + AT_ONCE, "its shutdown waits for it")
}

/// A disk that keeps the requests it gets for as long as the test likes, or
/// that never comes to rest.
#[derive(Default)]
struct Stubborn {
    keeps_requests: bool,
    never_stops: bool,
    kept: IrqSpinLock<Vec<Request>>,
    flushes: AtomicU32,
    shutdowns: AtomicU32,
    let_go: AtomicBool,
}

impl block::Driver for Stubborn {
    fn submit(&self, requests: Vec<Request>) {
        for request in requests {
            self.flushes
                .fetch_add(u32::from(request.op == Op::Flush), Ordering::Relaxed);
            match self.keeps_requests {
                true => self.kept.lock().push(request),
                false => request.done.complete(true),
            }
        }
    }

    fn shut_down(&self, _how: block::Shutdown) {
        self.shutdowns.fetch_add(1, Ordering::Relaxed);
        while self.never_stops && !self.let_go.load(Ordering::Relaxed) {
            sched::sleep(Duration::from_millis(1));
        }
    }
}

/// The machine goes off with disks that no longer answer. All of them share
/// one limit, those that do answer are flushed and shut down, whatever comes
/// before them, and the silent ones are left alone.
fn dead_disks_hold_nothing_up() -> TestResult {
    const LIMIT: Duration = Duration::from_millis(200);
    let disk = |keeps_requests, never_stops| {
        let driver = Arc::new(Stubborn {
            keeps_requests,
            never_stops,
            ..Stubborn::default()
        });
        let (device, _) = ram_device_with(Vec::new(), PAGE_SIZE as u64, |disk| {
            disk.driver = block::Backend::Hardware(driver.clone());
        });
        (device, driver)
    };
    let disks = [
        disk(true, false),
        disk(true, false),
        disk(true, false),
        disk(false, true),
        disk(false, false),
    ];
    let start = time::now();
    let devices = disks.iter().map(|(device, _)| device.clone()).collect();
    let flushed = block::flush_within(LIMIT, devices);
    let took = time::now().saturating_duration_since(start);
    check(took >= LIMIT, "nobody waited for the silent disks")?;
    check(took < 2 * LIMIT, "each silent disk has a limit of its own")?;
    check(
        (flushed.answered.len(), flushed.silent.len()) == (2, 3),
        "which disks answered",
    )?;
    let start = time::now();
    let steps = device::disk_steps(&flushed.answered, block::Shutdown::Restart);
    let stopped = device::at_once(steps, start + LIMIT);
    let took = time::now().saturating_duration_since(start);
    // Frees what waits, before anything can fail.
    for (_, driver) in &disks {
        driver.let_go.store(true, Ordering::Relaxed);
        for request in core::mem::take(&mut *driver.kept.lock()) {
            request.done.complete(true);
        }
    }
    check(took < 2 * LIMIT, "a disk that does not stop has no limit")?;
    check(stopped.is_err(), "a disk that does not stop goes unnoticed")?;
    let counts = |driver: &Stubborn| {
        let of = |count: &AtomicU32| count.load(Ordering::Relaxed);
        (of(&driver.flushes), of(&driver.shutdowns))
    };
    let counts = disks.each_ref().map(|(_, driver)| counts(driver));
    kprintln!("flushes and shutdowns {counts:?}");
    check(
        counts == [(1, 0), (1, 0), (1, 0), (1, 1), (1, 1)],
        "who was flushed and shut down",
    )
}

/// The log says which device took long to stop and which did not, with what the
/// disks on it had to do, and what all of the time went to. Each has a limit of
/// its own, however long all take together, and none begins to stop after one
/// that does not.
fn who_holds_a_stop_up_is_named() -> TestResult {
    const LIMIT: Duration = Duration::from_millis(200);
    let driver = Arc::new(Stubborn {
        keeps_requests: true,
        ..Stubborn::default()
    });
    let (disk, _) = ram_device_with(Vec::new(), PAGE_SIZE as u64, |disk| {
        disk.driver = block::Backend::Hardware(driver.clone());
    });
    // The flush stays under way.
    block::flush_within(Duration::from_millis(10), vec![disk.clone()]);
    let let_go = Arc::new(AtomicBool::new(false));
    let step = |who: &str, limit, is_done: fn(Duration, bool) -> bool| {
        let let_go = let_go.clone();
        device::Step {
            who: who.into(),
            disks: vec![disk.clone()],
            limit,
            work: Box::new(move || {
                let start = time::now();
                let took = || time::now().saturating_duration_since(start);
                while !is_done(took(), let_go.load(Ordering::Relaxed)) {
                    sched::sleep(Duration::from_millis(1));
                }
                Ok(())
            }),
        }
    };
    let mut cursor = log::end();
    // Far more than each of those takes that stop.
    const PATIENT: Duration = Duration::from_secs(1);
    let steps = (0..4).map(|_| step("ktest slow", PATIENT, |took, _| took >= PATIENT * 3 / 10));
    let start = time::now();
    let slow = device::in_turn(steps);
    let took_all = time::now().saturating_duration_since(start);
    static HAS_BEGUN: AtomicBool = AtomicBool::new(false);
    HAS_BEGUN.store(false, Ordering::Relaxed);
    let steps = [
        step("ktest quick", PATIENT, |_, _| true),
        step("ktest short", PATIENT, |took, _| took >= LIMIT / 4),
        step("ktest stuck", LIMIT, |_, is_let_go| is_let_go),
        step("ktest next", PATIENT, |_, _| {
            HAS_BEGUN.store(true, Ordering::Relaxed);
            true
        }),
    ];
    let stuck = device::in_turn(steps.into_iter());
    // Frees what waits, before anything can fail.
    let_go.store(true, Ordering::Relaxed);
    for request in core::mem::take(&mut *driver.kept.lock()) {
        request.done.complete(true);
    }
    check(
        slow.is_ok() && took_all > PATIENT,
        "slow devices count as ones that do not stop",
    )?;
    check(stuck.is_err(), "a device that does not stop goes unnoticed")?;
    check(
        !HAS_BEGUN.load(Ordering::Relaxed),
        "a device stops after one that does not",
    )?;
    let (mut said, mut spent) = (Vec::new(), None);
    let mut text = [0; 512];
    while let Some(len) = log::next(&mut cursor, &mut text) {
        let line = String::from_utf8_lossy(&text[..len]).into_owned();
        if line.starts_with("Epitaph ktest ") {
            said.push(line);
        } else if line.starts_with("Epitaph devices took ") {
            spent = Some(line);
        }
    }
    let under_way = format!(", requests of {} under way: 1", disk.name);
    let [slow @ .., stuck] = &said[..] else {
        return Err("the log has no device");
    };
    let took = |line: &String| {
        let rest = line.strip_prefix("Epitaph ktest slow: took ")?;
        let ms = rest
            .strip_suffix(&*under_way)?
            .strip_suffix(" ms to stop")?;
        ms.parse().ok().map(Duration::from_millis)
    };
    let is_slow = |line| took(line).is_some_and(|took| took >= PATIENT * 3 / 10);
    if slow.len() != 4 || !slow.iter().all(is_slow) {
        kprintln!("the log has {said:?}");
        return Err("how long the slow ones took");
    }
    let wanted = format!("Epitaph ktest stuck: it does not stop in time{under_way}");
    check(*stuck == wanted, "which one is stuck")?;
    let spent = spent.ok_or("the log does not say what the time went to")?;
    kprintln!("{spent}");
    let names = |who: &str| spent.contains(who);
    let is_right = names("ktest short ") && names(" ms (done after ") && names("ktest stuck ");
    check(is_right && names(" ms (not done), "), "who took the time")?;
    check(
        !["ktest quick", "ktest slow", "ktest next"]
            .iter()
            .any(|who| names(who)),
        "who took none of the time",
    )
}

/// The controller loses the first read of a new disk, for its partitions. Its
/// reset must not wait for the probe, which waits for the read.
fn a_read_is_lost_while_a_disk_is_found() -> TestResult {
    let found = Arc::new(IrqSpinLock::new(None));
    let result = found.clone();
    watchdog::LOSE.store(1, Ordering::SeqCst);
    sched::spawn("ktest", move || {
        let end = nvme::simulated::find_again();
        *result.lock() = Some(end);
    })
    .map_err(|_| "cannot spawn a thread")?;
    let ended = poll(Duration::from_secs(10), || found.lock().is_some());
    let lost = watchdog::LOSE.swap(0, Ordering::SeqCst) == 0;
    check(ended, "the probe never ends")?;
    found.lock().take().unwrap_or(Ok(()))?;
    check(lost, "no read was lost")?;
    let disk = disk("nvme1n1")?;
    read_page(&disk, 0)
}

fn optical_reads() -> TestResult {
    let drive = disk("sr0")?;
    check(drive.read_only() && drive.dev.major == 11, "optical device")?;
    check(
        drive.disk.logical() == 2048 && drive.bytes() == 16 << 20,
        "optical capacity",
    )?;
    read_page(&drive, 0)?;
    let block::Backend::Hardware(driver) = &drive.disk.driver else {
        return Err("no optical driver");
    };
    driver
        .ioctl(&drive, abi::sg::CDROMEJECT, 0)
        .map_err(|_| "eject failed")?;
    check(drive.bytes() == 0, "ejected disc still has a capacity")
}

fn read_page(drive: &BlockDevice, lost: u32) -> TestResult {
    let page = crate::dma::Shared::new(PAGE_SIZE)?;
    page.store(0, 0xa5u8);
    let mut batch = Batch::new(drive);
    batch
        .push(
            Op::Read,
            PAGE_SECTORS,
            PAGE_SECTORS,
            Some(Segment {
                phys: page.address(0),
                len: PAGE_SIZE as u32,
            }),
        )
        .map_err(|_| "read refused")?;
    watchdog::LOSE.store(lost, Ordering::SeqCst);
    let result = batch.submit().wait();
    watchdog::LOSE.store(0, Ordering::SeqCst);
    if lost == u32::MAX {
        check(result == Err(Errno::EIO), "lost transfer succeeded")
    } else {
        check(
            result.is_ok() && page.load::<u8>(0) == 0,
            "read returned no data",
        )
    }
}

/// QEMU injects eight read errors into one full queue of 32 commands.
fn sata_bad_sectors() -> TestResult {
    let drive = disk("sdb")?;
    let bytes = SECTOR_SIZE as usize;
    let memory = crate::dma::Shared::new(32 * bytes)?;
    let mut batches = Vec::new();
    for index in 0..32 {
        memory.write(index * bytes, &[0xa5; SECTOR_SIZE as usize]);
        let mut batch = Batch::new(&drive);
        batch
            .push(
                Op::Read,
                1024 + index as u64,
                1,
                Some(Segment {
                    phys: memory.address(index * bytes),
                    len: SECTOR_SIZE as u32,
                }),
            )
            .map_err(|_| "sector read refused")?;
        batches.push(batch);
    }
    // Keep the buffer until every transfer has finished, even on failure.
    let results: Vec<_> = Batch::submit_together(batches)
        .iter()
        .map(|done| done.wait())
        .collect();
    for (index, result) in results.into_iter().enumerate() {
        if index % 4 == 0 {
            check(result == Err(Errno::EIO), "bad SATA sector succeeded")?;
        } else {
            let mut data = [0; SECTOR_SIZE as usize];
            memory.read(index * bytes, &mut data);
            check(
                result.is_ok() && data == [0; SECTOR_SIZE as usize],
                "good SATA sector failed",
            )?;
        }
    }
    Ok(())
}
