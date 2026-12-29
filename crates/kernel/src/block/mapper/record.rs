//! The disks of the device mapper on their way to the next kernel: their
//! tables, their keys, and what programs set of them.

use alloc::{format, string::String, sync::Arc};
use core::sync::atomic::Ordering;

use ::mapper::{Extent, Layout, Options, Writes};
use abi::Errno;
use handover::{
    parts::{
        CryptOptions, Faults, FlakeyTarget, MappedDisk, MappedTable, MappedTarget, TargetKind,
        TargetPart,
    },
    Bytes,
};
use vfs::Dev;

use super::{
    crypt::Crypt,
    table::{Devices, Flakey, Part, Table, Target},
    Mapped, Slot, DISKS, MAJOR, MINORS,
};
use crate::{
    block::{BlockFile, Media, PAGE_SECTORS},
    time::Instant,
};

/// What a disk is called in messages: `dm-3 (secret)`.
pub(crate) fn called(device: Dev, name: &[u8]) -> String {
    let name = String::from_utf8_lossy(name);
    format!("dm-{} ({})", device.minor, name.escape_debug())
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

/// What a record says of the way in which units of so many bytes are encrypted.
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
