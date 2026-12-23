//! What the kernel knows of its programs, in the form that the next one reads.

mod files;
mod process;
mod thread;

use alloc::{boxed::Box, sync::Arc};
use core::sync::atomic::Ordering;

use abi::Errno;
use handover::{
    parts::{Clock, Machine, Space},
    Bytes, Record,
};
use vfs::Path;

use super::{pid, trace, Mm};
use crate::{
    arch::{CurrentArch, Debug, Registers, UserFrame},
    kexec::{
        kept::Kept,
        memory::{list_of, push},
        programs::Holding,
    },
    mm::user,
    namespace::UtsNs,
    random,
    sched::Task,
    time,
};

/// The record of the process of `task`, which has these `registers`, on a
/// machine whose names are in `uts`. The process is the only one and `task`
/// its only thread, and [`super::survey`] found nothing in the way.
pub fn programs(task: &Task, registers: &Registers, uts: &UtsNs) -> Result<Holding, Errno> {
    let thread = task.user().ok_or(Errno::ESRCH)?;
    let mm = thread.live_mm().ok_or(Errno::ESRCH)?;
    let (top, _, umask) = thread.live_fs().ok_or(Errno::ESRCH)?.all();
    let mut record = machine_only(uts);
    let descriptors = files::add(thread, &top, &mut record)?;
    // It reads the timers before it looks for signals. One that runs out
    // meanwhile sends its signal once more under the next kernel, and none
    // gets lost.
    let process = process::recorded(task, thread, descriptors)?;
    push(&mut record.processes, process)?;
    push(
        &mut record.credentials,
        thread::credentials(&thread.own_cred())?,
    )?;
    push(&mut record.threads, thread::recorded(task, thread, umask)?)?;
    CurrentArch::record(registers, thread.tid(), &mut record)?;
    memory(mm, &top, record)
}

/// What the calling thread goes on with when its call returns 0.
pub fn own_registers(task: &Task) -> Box<Registers> {
    // SAFETY: the thread's own frame stays for as long as its call.
    let mut registers = trace::own_registers(unsafe { &*task.trap_frame() });
    registers.frame.set_return(0);
    registers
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

/// What a machine without a program leaves, whose names are in `uts`.
#[cfg(feature = "handover")]
pub fn nothing(uts: &UtsNs) -> Holding {
    Holding::new(machine_only(uts), Kept::default(), Default::default())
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
