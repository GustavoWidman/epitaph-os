//! What the kernel knows of its programs, in the form that the next one reads.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use abi::Errno;
use handover::{
    parts::{Clock, Machine, Space},
    Bytes, Record,
};
use vfs::Path;

use super::{pid, Mm, Process};
use crate::{
    kexec::{
        kept::Kept,
        memory::{list_of, push},
        programs::Holding,
    },
    mm::user,
    namespace::UtsNs,
    random, time,
};

/// The record of `process`, on a machine whose names are in `uts`. The
/// process is the only one, and [`super::survey`] found nothing in the way.
pub fn programs(process: &Arc<Process>, uts: &UtsNs) -> Result<Holding, Errno> {
    let task = process.with_threads(|threads| threads.first().cloned());
    let task = task.ok_or(Errno::ESRCH)?;
    let thread = task.user().ok_or(Errno::ESRCH)?;
    let mm = thread.live_mm().ok_or(Errno::ESRCH)?;
    let (top, _, _) = thread.live_fs().ok_or(Errno::ESRCH)?.all();
    memory(mm, &top, machine_only(uts))
}

/// Adds the memory of `mm`, whose files have their names from `top`, to
/// `record`.
pub fn memory(mm: Arc<Mm>, top: &Path, mut record: Record) -> Result<Holding, Errno> {
    let mut kept = Kept::default();
    let objects = user::leave::objects(&mm, top, &mut kept)?;
    let space = space(&mm, &objects, top, &mut kept)?;
    push(&mut record.spaces, space)?;
    record.objects = objects.into_all();
    let mut spaces = list_of(1)?;
    spaces.push(mm);
    Ok(Holding::new(record, kept, spaces))
}

/// The number of the address space.
const SPACE: u32 = 1;

fn space(
    mm: &Mm,
    objects: &user::leave::Objects,
    top: &Path,
    kept: &mut Kept,
) -> Result<Space, Errno> {
    // Without `..`, as whoever adds a field has to see to it here.
    let Mm {
        core,
        barriers,
        // The pages and what maps them.
        space: _,
        // The survey found none, or that it is the first one.
        aio: _,
        owner: _,
        // What follows from the above.
        root: _,
        serial: _,
        has_grown: _,
        threads: _,
    } = mm;
    Ok(Space {
        dumpable: core.dumpable() as u32,
        dump_filter: core.filter().0,
        barriers: barriers.load(Ordering::Relaxed),
        ..user::leave::space(mm, SPACE, objects, top, kept)?
    })
}

/// The record of a machine without a program, whose names are in `uts`.
pub fn machine_only(uts: &UtsNs) -> Record {
    Record {
        machine: machine(uts),
        clock: clock(),
        objects: Default::default(),
        spaces: Default::default(),
        runs: Default::default(),
        terminals: Default::default(),
        files: Default::default(),
        credentials: Default::default(),
        processes: Default::default(),
        threads: Default::default(),
        x86_registers: Default::default(),
        aarch64_registers: Default::default(),
    }
}

fn machine(uts: &UtsNs) -> Machine {
    Machine {
        next_pid: pid::last() + 1,
        boot_id: random::boot_id(),
        host_name: Bytes(uts.host.get()),
        domain_name: Bytes(uts.domain.get()),
        random_generation: random::generation(),
    }
}

fn clock() -> Clock {
    let time::Params {
        base_ticks,
        base_nanos,
        nanos_per_tick,
        wall_offset,
    } = time::params();
    let (boot_ticks, boot_nanos_per_tick) = time::raw_params();
    Clock {
        base_ticks,
        base_nanos,
        nanos_per_tick,
        wall_offset,
        boot_ticks,
        boot_nanos_per_tick,
    }
}
