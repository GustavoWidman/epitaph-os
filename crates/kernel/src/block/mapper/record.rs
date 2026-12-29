//! The disks of the device mapper on their way to the next kernel: their
//! tables, their keys, and what programs set of them.

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;

use ::mapper::{Extent, Layout, Options, Writes};
use abi::Errno;
use handover::{
    parts::{
        CryptOptions, Faults, FlakeyTarget, MappedDisk, MappedTable, MappedTarget, TargetKind,
        TargetPart,
    },
    Bytes, Record, Why,
};
use vfs::Dev;

use super::{
    crypt::Crypt,
    table::{Devices, Flakey, Part, Table, Target},
    Flow, Mapped, Setup, Slot, DISKS, MAJOR, MINORS,
};
use crate::{
    block::{self, BlockFile, Disk, Media, PAGE_SECTORS},
    device::What,
    kexec::{
        memory::{bytes_of, list_of, push},
        programs::refused,
    },
    time::Instant,
};

/// What a disk is called in messages: `dm-3 (secret)`.
pub(crate) fn called(device: Dev, name: &[u8]) -> String {
    let name = String::from_utf8_lossy(name);
    format!("dm-{} ({})", device.minor, name.escape_debug())
}

impl Mapped {
    fn called(&self) -> String {
        called(Dev::new(MAJOR, self.minor), self.names().0.as_bytes())
    }

    /// Whether requests are kept back that only a program can let through.
    fn has_waiting(&self) -> bool {
        !self.flow.lock().waiting.is_empty()
    }

    /// Why the next kernel cannot go on with the disk, if it cannot.
    fn in_the_way(&self) -> Option<String> {
        // Whoever reads a line that says what a disk is made of stops the
        // program that made it, by this name.
        let name = format!("dm-{}", self.minor);
        let tables = [self.table(), self.next()];
        let targets = || {
            tables
                .iter()
                .flatten()
                .flat_map(|table| table.layout.iter())
        };
        if targets().any(|(_, target)| matches!(target, Target::LogWrites(_))) {
            let name = format!("{name} is made of a log-writes target, which does not go on");
            return Some(name);
        }
        if self.has_waiting() {
            let name = self.called();
            return Some(format!("{name} has requests that wait for a resume"));
        }
        for (extent, target) in targets() {
            let Some(part) = target.part() else {
                continue;
            };
            let (own, on) = (self.called(), part.device());
            let same = block::device(on.dev).filter(|same| Arc::ptr_eq(same, on));
            if same.is_none() {
                return Some(format!("{own} is on {}, which is gone", on.name));
            }
            if part.start() + extent.sectors > on.sectors() {
                return Some(format!("{own} has sectors past the end of {}", on.name));
            }
        }
        None
    }
}

/// All disks, in the order of their numbers.
fn all() -> Result<Vec<Arc<Mapped>>, Errno> {
    let disks = DISKS.lock();
    let mut all = list_of(disks.len())?;
    all.extend(disks.values().map(|slot| slot.disk.clone()));
    Ok(all)
}

/// Why the next kernel cannot go on with the disks, a line for each such one.
pub(crate) fn in_the_way() -> Result<Vec<String>, Errno> {
    let mut lines = Vec::new();
    for disk in all()? {
        if let Some(line) = disk.in_the_way() {
            push(&mut lines, line)?;
        }
    }
    Ok(lines)
}

/// What a disk is called that is suspended and that `disk` is or is on, if there
/// is one.
pub(crate) fn suspended_in(disk: &Arc<Disk>) -> Option<String> {
    let mut found = None;
    // It ends at a loop disk without a file, which is on nothing.
    let _ = disk.visit(&mut |disk| {
        match disk.mapped().filter(|mapped| mapped.is_suspended()) {
            Some(mapped) if found.is_none() => found = Some(mapped.called()),
            _ => {}
        }
        Ok(())
    });
    found
}

/// Whether `disk` is or is on one that the next kernel cannot go on with.
pub(crate) fn stays_behind(disk: &Arc<Disk>) -> bool {
    let mut stays = false;
    let _ = disk.visit(&mut |disk| {
        let mapped = disk.mapped();
        stays |= mapped.is_some_and(|mapped| mapped.in_the_way().is_some());
        Ok(())
    });
    stays
}

/// Waits until no disk has a request on its way, and nobody sends one meanwhile.
/// `asks` hears the name of each disk before that is waited for. `EBUSY` if some
/// wait for a resume, which nobody does.
pub(crate) fn settle(mut asks: impl FnMut(String)) -> Result<(), Errno> {
    let all = all()?;
    // One that ends may have been waited for by a disk that was looked at.
    loop {
        if let Some(disk) = all.iter().find(|disk| disk.has_waiting()) {
            let name = disk.called();
            refused(&format_args!(
                "disks: {name} has requests that wait for a resume"
            ));
            return Err(Errno::EBUSY);
        }
        let is_idle = |disk: &Mapped| disk.inflight.load(Ordering::Acquire) == 0;
        let Some(disk) = all.iter().find(|disk| !is_idle(disk)) else {
            return Ok(());
        };
        asks(disk.called());
        disk.idle.wait_until(|| is_idle(disk).then_some(()));
    }
}

/// Adds the disks to `record`, with their keys. No request is on its way, and
/// nobody changes them.
pub(crate) fn leave(record: &mut Record) -> Result<(), Errno> {
    for disk in all()? {
        // Without `..`, as whoever adds a field has to see to it here.
        let Mapped {
            minor,
            media,
            flow,
            inflight: _,
            idle: _,
            setup,
            events,
            event: _,
            remove_on_close,
        } = &*disk;
        let device = Dev::new(MAJOR, *minor).encode();
        let Setup { entry, removed } = &*setup.lock();
        let names = {
            let disks = DISKS.lock();
            let slot = disks.get(minor).filter(|_| !removed);
            let bytes = |slot: &Slot| {
                let Slot {
                    disk: _,
                    name,
                    uuid,
                } = slot;
                Ok::<_, Errno>((bytes_of(name.as_bytes())?, bytes_of(uuid.as_bytes())?))
            };
            slot.map(bytes).transpose()?
        };
        // A last close may take one away.
        let Some((name, uuid)) = names else {
            continue;
        };
        let (table, next, is_suspended) = {
            let Flow {
                table,
                next,
                suspended,
                waiting: _,
            } = &*flow.lock();
            (table.clone(), next.clone(), *suspended)
        };
        let block = entry.as_ref().and_then(|entry| match &entry.what {
            What::Block(block) => Some(block),
            _ => None,
        });
        let left = MappedDisk {
            device,
            name,
            uuid,
            events: events.load(Ordering::Relaxed),
            is_suspended,
            goes_when_closed: remove_on_close.load(Ordering::Relaxed),
            // The rest of it follows from the table.
            sequence: block.map_or(0, |_| media.sequence.load(Ordering::Relaxed)),
            read_ahead: block.map_or(0, |block| block.disk.read_ahead() * PAGE_SECTORS),
            is_protected: block.is_some_and(|block| block.is_protected()),
            table: leave_table(device, table.as_deref(), false, record)?,
            next: leave_table(device, next.as_deref(), true, record)?,
        };
        push(&mut record.mapped_disks, left)?;
    }
    Ok(())
}

/// Adds the targets of `table`, which the disk `device` has or gets next, to
/// `record`.
fn leave_table(
    device: u64,
    table: Option<&Table>,
    is_next: bool,
    record: &mut Record,
) -> Result<Option<MappedTable>, Errno> {
    let Some(table) = table else {
        return Ok(None);
    };
    let Table {
        layout,
        read_only,
        // What follows from the targets and from what they are on.
        lowers: _,
        parts: _,
        features: _,
        logical: _,
        physical: _,
        discard_granularity: _,
    } = table;
    for (extent, target) in layout.iter() {
        let target = MappedTarget {
            disk: device,
            is_next,
            sectors: extent.sectors,
            kind: leave_target(target)?,
        };
        push(&mut record.mapped_targets, target)?;
    }
    Ok(Some(MappedTable {
        is_read_only: *read_only,
        targets: layout.len() as u32,
    }))
}

fn leave_target(target: &Target) -> Result<TargetKind, Errno> {
    Ok(match target {
        Target::Linear(part) => TargetKind::Linear(leave_part(part)),
        Target::Crypt(crypt) => TargetKind::Crypt(crypt.leave()?),
        Target::Flakey(flakey) => {
            let Flakey {
                part,
                faults,
                since,
            } = flakey;
            let ::mapper::Faults {
                up,
                down,
                reads_fail,
                writes,
            } = faults;
            let reads = match reads_fail {
                true => Faults::READS_FAIL,
                false => Faults::default(),
            };
            TargetKind::Flakey(FlakeyTarget {
                part: leave_part(part),
                up: *up,
                down: *down,
                faults: reads.with(match writes {
                    Writes::Pass => Faults::default(),
                    Writes::Vanish => Faults::WRITES_VANISH,
                    Writes::Fail => Faults::WRITES_FAIL,
                }),
                since: since.as_nanos(),
            })
        }
        Target::Zero => TargetKind::Zero,
        Target::Error => TargetKind::Error,
        Target::LogWrites(_) => {
            return Err(refused(&"disks: a log-writes target does not go on"));
        }
    })
}

pub(super) fn leave_part(part: &Part) -> TargetPart {
    TargetPart {
        device: part.device().dev.encode(),
        start: part.start(),
    }
}

/// Whether this kernel can have a mapped disk with the number and the names of
/// `disk`. This takes no memory.
pub(crate) fn check(disk: &MappedDisk) -> Result<(), Why> {
    let Dev { major, minor } = Dev::decode(disk.device);
    if major != MAJOR || minor >= MINORS {
        return Err(Why::Value("a number that is not one of a mapped disk"));
    }
    let is_text = |bytes: &Bytes| str::from_utf8(&bytes.0).is_ok();
    match is_text(&disk.name) && is_text(&disk.uuid) {
        true => Ok(()),
        false => Err(Why::Value("a name or a UUID that is no text")),
    }
}

/// Goes on with `disk`, whose tables have these `targets`, and returns it open,
/// if it is a device: so its last close cannot come before that of whoever used
/// it. What it is made of is there.
pub(crate) fn arrive(
    disk: &MappedDisk,
    targets: &[MappedTarget],
) -> Result<Option<BlockFile>, String> {
    // Without `..`, as whoever adds a field has to see to it here.
    let MappedDisk {
        device,
        name,
        uuid,
        events,
        is_suspended,
        goes_when_closed,
        sequence,
        read_ahead,
        is_protected,
        table,
        next,
    } = disk;
    let dev = Dev::decode(*device);
    if dev.major != MAJOR || dev.minor >= MINORS {
        return Err("its number is not one of a mapped disk".into());
    }
    let text = |bytes: &Bytes| {
        let text = String::from_utf8(bytes.0.clone());
        text.map_err(|_| "its name or its UUID is no text")
    };
    let own = targets.partition_point(|target| !target.is_next);
    let (own, after) = targets.split_at(own);
    let (table, next) = (table_of(table, own)?, table_of(next, after)?);

    let is_device = *sequence != 0;
    let disk = match is_device {
        true => Mapped::with(dev.minor, Media::again(*sequence)),
        false => Mapped::new(dev.minor),
    };
    disk.events.store(*events, Ordering::Relaxed);
    disk.remove_on_close
        .store(*goes_when_closed, Ordering::Relaxed);
    let slot = Slot {
        disk: disk.clone(),
        name: text(name)?,
        uuid: text(uuid)?,
    };
    let mut disks = DISKS.lock();
    let is_known = |slot: &Slot| slot.name.as_bytes() == name.0;
    if disks.contains_key(&dev.minor) || disks.values().any(is_known) {
        return Err("another disk has its number or its name".into());
    }
    disks.insert(dev.minor, slot);
    drop(disks);

    let mut setup = disk.setup.lock();
    disk.flow.lock().next = table;
    disk.replace(&setup);
    let mut flow = disk.flow.lock();
    flow.next = next;
    flow.suspended = *is_suspended;
    drop(flow);
    if !is_device {
        return Ok(None);
    }
    disk.publish(&mut setup);
    let block = setup.block().ok_or("it is no device")?;
    block.disk.set_read_ahead(read_ahead / PAGE_SECTORS);
    block.protect(*is_protected);
    let open = BlockFile::open(block.clone(), false);
    Ok(Some(
        open.map_err(|why| format!("it does not open: {why:?}"))?,
    ))
}

/// The table that `left` says, with these `targets`, if it says one.
fn table_of(
    left: &Option<MappedTable>,
    targets: &[MappedTarget],
) -> Result<Option<Arc<Table>>, String> {
    let Some(left) = left else {
        return Ok(None);
    };
    let MappedTable {
        is_read_only,
        targets: _,
    } = left;
    let made = || -> Result<Table, Errno> {
        let mut layout = Layout::default();
        for target in targets {
            let extent = Extent {
                start: layout.sectors(),
                sectors: target.sectors,
            };
            layout.push(extent, target_of(target)?)?;
        }
        let devices = Devices::of(&layout);
        // `BLKROSET` may have made one of them read-only since.
        Table::of(layout, devices, *is_read_only)
    };
    let made = made().map_err(|why| format!("its table cannot be made: {why:?}"))?;
    Ok(Some(Arc::new(made)))
}

fn target_of(target: &MappedTarget) -> Result<Target, Errno> {
    let MappedTarget {
        disk: _,
        is_next: _,
        sectors,
        kind,
    } = target;
    let part = |on: &TargetPart| {
        let TargetPart { device, start } = on;
        Part::on(Dev::decode(*device), *start, *sectors)
    };
    Ok(match kind {
        TargetKind::Linear(on) => Target::Linear(part(on)?),
        TargetKind::Crypt(crypt) => {
            let on = part(&crypt.part)?;
            Target::Crypt(Arc::new(Crypt::again(crypt, on)?))
        }
        TargetKind::Flakey(flakey) => {
            let FlakeyTarget {
                part: on,
                up,
                down,
                faults,
                since,
            } = flakey;
            Target::Flakey(Flakey {
                part: part(on)?,
                faults: ::mapper::Faults {
                    up: *up,
                    down: *down,
                    reads_fail: faults.contains(Faults::READS_FAIL),
                    writes: match faults {
                        faults if faults.contains(Faults::WRITES_VANISH) => Writes::Vanish,
                        faults if faults.contains(Faults::WRITES_FAIL) => Writes::Fail,
                        _ => Writes::Pass,
                    },
                },
                since: Instant::from_nanos(*since),
            })
        }
        TargetKind::Zero => Target::Zero,
        TargetKind::Error => Target::Error,
    })
}

/// What a record has of `options` besides the bytes of a unit.
pub(super) fn leave_options(options: &Options) -> CryptOptions {
    let Options {
        allow_discards,
        same_cpu_crypt,
        high_priority,
        submit_from_crypt_cpus,
        no_read_workqueue,
        no_write_workqueue,
        unit: _,
        count_units,
    } = options;
    let all = [
        (allow_discards, CryptOptions::ALLOW_DISCARDS),
        (same_cpu_crypt, CryptOptions::SAME_CPU_CRYPT),
        (high_priority, CryptOptions::HIGH_PRIORITY),
        (submit_from_crypt_cpus, CryptOptions::SUBMIT_FROM_CRYPT_CPUS),
        (no_read_workqueue, CryptOptions::NO_READ_WORKQUEUE),
        (no_write_workqueue, CryptOptions::NO_WRITE_WORKQUEUE),
        (count_units, CryptOptions::COUNT_UNITS),
    ];
    let set = all.iter().filter(|(is_set, _)| **is_set);
    set.fold(CryptOptions::default(), |all, (_, bit)| all.with(*bit))
}

/// The options that a record has with the bytes of a unit.
pub(super) fn options(unit: u32, left: CryptOptions) -> Options {
    Options {
        allow_discards: left.contains(CryptOptions::ALLOW_DISCARDS),
        same_cpu_crypt: left.contains(CryptOptions::SAME_CPU_CRYPT),
        high_priority: left.contains(CryptOptions::HIGH_PRIORITY),
        submit_from_crypt_cpus: left.contains(CryptOptions::SUBMIT_FROM_CRYPT_CPUS),
        no_read_workqueue: left.contains(CryptOptions::NO_READ_WORKQUEUE),
        no_write_workqueue: left.contains(CryptOptions::NO_WRITE_WORKQUEUE),
        unit,
        count_units: left.contains(CryptOptions::COUNT_UNITS),
    }
}
