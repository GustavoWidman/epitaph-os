//! `perf_event_open`.

use alloc::{sync::Arc, vec};

use ::perf::{Attr, Flags, Size, Software, Wants};
use abi::Errno;

use super::{event, fs::opened, signal::find_thread, Result};
use crate::{
    percpu,
    perf::{self, Event, EventFile, Target},
    process::{self, current, trace::access, Pid},
    sched::Task,
    smp, uaccess,
};

/// The event is in no group, whatever `group_fd` says.
const NO_GROUP: u64 = 1 << 0;
/// Its samples go where those of `group_fd` go.
const OUTPUT: u64 = 1 << 1;
/// `pid` is a descriptor of a control group.
const OF_CGROUP: u64 = 1 << 2;
const CLOEXEC: u64 = 1 << 3;

/// Where the structure at `address` has its size.
const SIZE_AT: u64 = 4;

fn attributes(address: u64) -> Result<Attr> {
    let size = Size::given(uaccess::read::<u32>(address + SIZE_AT)?);
    let taken = size.and_then(|size| {
        let mut bytes = vec![0; size.len];
        let copied = uaccess::copy_from_user(address, &mut bytes);
        copied
            .map(|()| {
                let known = bytes.len().min(Attr::SIZE);
                let is_all = bytes[known..].iter().all(|&byte| byte == 0);
                bytes.truncate(known);
                is_all.then_some(bytes)
            })
            .transpose()
    });
    match taken {
        Some(bytes) => Attr::parse(&bytes?),
        // The program tries again with what there is.
        None => {
            uaccess::write(address + SIZE_AT, &(Attr::SIZE as u32))?;
            Err(Errno::E2BIG)
        }
    }
}

/// The CPU that `number` names, if any.
fn cpu(number: i32) -> Result<Option<usize>> {
    let Ok(cpu) = usize::try_from(number) else {
        return match number {
            -1 => Ok(None),
            _ => Err(Errno::EINVAL),
        };
    };
    match percpu::online().contains(cpu) {
        true => Ok(Some(cpu)),
        false if cpu < smp::listed_cpus() => Err(Errno::ENODEV),
        false => Err(Errno::EINVAL),
    }
}

/// Runs `open` for `task` if the caller may look at what that does.
fn for_thread<T>(task: &Arc<Task>, mut open: impl FnMut() -> Result<T>) -> Result<T> {
    let thread = task.user().ok_or(Errno::ESRCH)?;
    let process = thread.process();
    access::within_program(process, || {
        if !perf::is_privileged() {
            process.check_named().map_err(|_| Errno::EACCES)?;
        }
        open()
    })
}

pub fn perf_event_open(attr: u64, pid: Pid, on: i32, group: i32, flags: u64) -> Result {
    if flags & !(NO_GROUP | OUTPUT | OF_CGROUP | CLOEXEC) != 0 {
        return Err(Errno::EINVAL);
    }
    let attr = attributes(attr)?;
    perf::check(Wants {
        kernel: !attr.has(Flags::EXCLUDE_KERNEL),
        whole_cpu: false,
    })?;
    if flags & OF_CGROUP != 0 {
        // Those that have a control group on a CPU to count.
        return Err(match pid == -1 || on == -1 {
            true => Errno::EINVAL,
            false => Errno::EOPNOTSUPP,
        });
    }
    let group = match group {
        -1 => None,
        fd => Some(EventFile::event(&*opened(fd)?).ok_or(Errno::EBADF)?),
    };
    let task = match pid {
        -1 => None,
        0 => Some(current().task().clone()),
        pid if pid < 0 => return Err(Errno::ESRCH),
        pid => Some(find_thread(None, pid)?.1),
    };
    let cpu = cpu(on)?;
    if !attr.is_software() {
        // The processor's counters, breakpoints and tracepoints. Programs take
        // the clocks of the kernel instead.
        return Err(Errno::ENOENT);
    }
    let what = Software::numbered(attr.config)?;
    if attr.has(Flags::FREQ) {
        perf::check_rate(attr.period)?;
    }
    perf::check_sample(&attr)?;
    let leader = group.as_ref().filter(|_| flags & NO_GROUP == 0);
    let output = group.as_ref().filter(|_| flags & OUTPUT != 0);
    let pids = current().process().pid_ns().clone();
    let open = |target: &Target| -> Result<EventFile> {
        let event = Event::open(attr, what, target, leader, pids.clone())?;
        // From here on whatever fails closes it.
        let file = EventFile(event);
        if let Some(output) = output {
            file.0.follow_output(Some(output))?;
        }
        Ok(file)
    };
    let file = match (task, cpu) {
        // Whatever is opened for a program that is gone by then is closed again.
        (Some(task), cpu) => for_thread(&task, || open(&Target::Thread(task.clone(), cpu)))?,
        (None, Some(cpu)) => {
            perf::check(Wants {
                kernel: false,
                whole_cpu: true,
            })?;
            open(&Target::Cpu(cpu))?
        }
        (None, None) => return Err(Errno::EINVAL),
    };
    let event = file.0.clone();
    let fd = event::install(Arc::new(file), false, flags & CLOEXEC != 0)?;
    process::with_thread(|thread| thread.perf.has_opened(&event));
    Ok(fd)
}
