//! Pidfds in the record of the programs that the next kernel goes on with. A
//! file has the serial number of what it names, which that has as well, living
//! or gone.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};

use abi::Errno;
use handover::{
    parts::{self, Ended},
    sort_by_key, Record, Why,
};

use super::{End, Gone, Known, PidFd, Target};
use crate::{
    cgroup::{Id, ROOT},
    kexec::memory::push,
    poll::Head,
    process::{coredump::Told, ExitStatus, Life, Process, ThreadEnd},
};

impl Target {
    /// Whether the control group in which it has ended is another than the one
    /// that the next kernel has. A living process is asked itself.
    pub fn is_of_another_group(&self) -> bool {
        match self {
            Target::Process(process) => process.reaped() && process.membership().group() != ROOT,
            Target::Thread(..) | Target::Gone(_) => false,
        }
    }

    /// The number of its control group, or of the last one that it was in.
    pub(super) fn group(&self) -> Id {
        match self {
            Target::Process(process) | Target::Thread(process, _) => process.membership().group(),
            Target::Gone(_) => ROOT,
        }
    }

    /// The number that tells it from every other.
    pub fn serial(&self) -> u64 {
        match self {
            Target::Process(process) => process.serial(),
            Target::Thread(_, end) => end.serial,
            Target::Gone(gone) => gone.serial,
        }
    }
}

impl From<Known> for Target {
    fn from(known: Known) -> Self {
        match known {
            Known::Process(process) => Target::Process(process),
            Known::Gone(gone) => Target::Gone(gone),
        }
    }
}

/// Those of `targets` that are gone, in the order of the numbers and each once.
pub fn gone(targets: impl Iterator<Item = Target>) -> Result<Vec<parts::Gone>, Errno> {
    let mut all = Vec::new();
    for target in targets {
        let process = match &target {
            target if target.process().is_ok() => continue,
            Target::Process(process) => ended(process),
            Target::Thread(..) => None,
            Target::Gone(gone) => gone
                .process
                .as_ref()
                .map(|End { pid, status, dump }| Ended {
                    pid: *pid,
                    status: status.wait_status(),
                    dump: dump.recorded(),
                }),
        };
        let gone = parts::Gone {
            serial: target.serial(),
            control_group: target.group(),
            process,
        };
        push(&mut all, gone)?;
    }
    sort_by_key(&mut all, |gone| gone.serial);
    all.dedup_by_key(|gone| gone.serial);
    Ok(all)
}

fn ended(process: &Process) -> Option<Ended> {
    match process.life() {
        Life::Zombie(status) => Some(Ended {
            pid: process.pid(),
            status: status.wait_status(),
            dump: process.controls.dumped.recorded(),
        }),
        _ => None,
    }
}

impl PidFd {
    /// The number that tells its target from every other.
    pub fn serial(&self) -> u64 {
        self.target.serial()
    }
}

/// What the pidfds of a record name.
pub struct Targets {
    all: BTreeMap<u64, Target>,
    /// The ends of the threads that some of them name, by their ids.
    ends: BTreeMap<i32, Arc<ThreadEnd>>,
}

impl Targets {
    /// The threads of the `processes`, which are in the order of `record`, are
    /// not made yet.
    pub fn of(record: &Record, processes: &[Arc<Process>]) -> Result<Self, Why> {
        let (mut all, mut ends) = (BTreeMap::new(), BTreeMap::new());
        for (process, left) in processes.iter().zip(&record.processes) {
            all.insert(left.serial, Target::Process(process.clone()));
        }
        for left in record.threads.iter().filter(|left| left.serial != 0) {
            let at = processes.binary_search_by_key(&left.process, |process| process.pid());
            let process = &processes[at.map_err(|_| Why::Value("no such process"))?];
            let end = ThreadEnd::new(left.tid, left.serial);
            all.insert(left.serial, Target::Thread(process.clone(), end.clone()));
            ends.insert(left.tid, end);
        }
        for left in &record.gone {
            // Without `..`, as whoever adds a field has to see to it here.
            let parts::Gone {
                serial,
                // No kernel leaves one of another group than the root.
                control_group: _,
                process,
            } = left;
            let ended = |Ended { pid, status, dump }: &Ended| {
                Some(End {
                    pid: *pid,
                    status: ExitStatus::arrived(*status)?,
                    dump: Told::arrived(dump.as_ref())?,
                })
            };
            let process = match process {
                Some(left) => Some(ended(left).ok_or(Why::Value("no such end"))?),
                None => None,
            };
            let gone = Gone {
                serial: *serial,
                process,
                head: Arc::new(Head::new()),
            };
            all.insert(*serial, Target::Gone(Arc::new(gone)));
        }
        // That of those which nobody asked.
        all.remove(&0);
        Ok(Self { all, ends })
    }

    pub fn pidfd(&self, serial: u64) -> Result<Arc<PidFd>, Why> {
        let target = self.all.get(&serial).cloned();
        let target = target.ok_or(Why::Value("a pidfd of nobody"))?;
        Ok(Arc::new(PidFd { target }))
    }

    /// The process with this serial number.
    pub fn known(&self, serial: u64) -> Result<Known, Why> {
        match self.all.get(&serial) {
            Some(Target::Process(process)) => Ok(Known::Process(process.clone())),
            Some(Target::Gone(gone)) => Ok(Known::Gone(gone.clone())),
            Some(Target::Thread(..)) | None => Err(Why::Value("no such process")),
        }
    }

    /// What the thread `tid` ends with, if a pidfd names it.
    pub fn end_of(&self, tid: i32) -> Option<Arc<ThreadEnd>> {
        self.ends.get(&tid).cloned()
    }
}
