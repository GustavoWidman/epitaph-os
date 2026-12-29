//! Pidfds in the record of the programs that the next kernel goes on with. A
//! file has the serial number of what it names, which that has as well, living
//! or gone.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};

use abi::Errno;
use handover::{
    parts::{self, Dump, Ended},
    sort_by_key, Record, Why,
};

use super::{End, Gone, Known, PidFd, Target, Was};
use crate::{
    cgroup::Id,
    kexec::memory::{list_of, push},
    namespace::{Identity, PidNs},
    poll::Head,
    process::{coredump::Told, ExitStatus, Life, Process, ThreadEnd},
};

impl Target {
    /// The number of its control group, or of the last one that it was in.
    pub(super) fn group(&self) -> Id {
        match self {
            Target::Process(process) | Target::Thread(process, _) => process.membership().group(),
            Target::Gone(gone) => gone.group,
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
/// The number of each one's PID namespace is `number_of` that.
pub fn gone(
    targets: &[Target],
    number_of: impl Fn(&PidNs) -> Result<u32, Errno>,
) -> Result<Vec<parts::Gone>, Errno> {
    let mut all = Vec::new();
    for target in targets {
        let was = match target {
            target if target.process().is_ok() => continue,
            Target::Process(process) => parts::Was::Process(ended(process)?),
            Target::Thread(_, end) => parts::Was::Thread(end.status().ok_or(Errno::EBUSY)?),
            Target::Gone(gone) => match &gone.was {
                Was::Process(end) => parts::Was::Process(recorded(end)?),
                Was::Thread(status) => parts::Was::Thread(status.wait_status()),
            },
        };
        let gone = parts::Gone {
            serial: target.serial(),
            control_group: target.group(),
            namespace: number_of(target.pid_ns())?,
            was,
        };
        push(&mut all, gone)?;
    }
    sort_by_key(&mut all, |gone| gone.serial);
    all.dedup_by_key(|gone| gone.serial);
    Ok(all)
}

fn ended(process: &Process) -> Result<Ended, Errno> {
    let Life::Zombie(status) = process.life() else {
        return Err(Errno::EBUSY);
    };
    let dump = process.controls.dumped.recorded();
    of(process.identity(), status, dump)
}

fn recorded(end: &End) -> Result<Ended, Errno> {
    of(&end.identity, end.status, end.dump.recorded())
}

fn of(who: &Identity, status: ExitStatus, dump: Option<Dump>) -> Result<Ended, Errno> {
    let mut numbers = list_of(who.numbers().len())?;
    numbers.extend_from_slice(who.numbers());
    Ok(Ended {
        pid: who.pid(),
        numbers,
        status: status.wait_status(),
        dump,
    })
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

/// How a process or thread ended, and the core dump of a process.
fn how(status: u32, dump: Option<&Dump>) -> Result<(ExitStatus, Told), Why> {
    let ended = ExitStatus::arrived(status).zip(Told::arrived(dump));
    ended.ok_or(Why::Value("no such end"))
}

/// Whether this kernel can say how `left` ended. This takes no memory.
pub fn check(left: &parts::Gone) -> Result<(), Why> {
    let (status, dump) = match &left.was {
        parts::Was::Process(Ended { status, dump, .. }) => (*status, dump.as_ref()),
        parts::Was::Thread(status) => (*status, None),
    };
    how(status, dump).map(drop)
}

impl Targets {
    /// The threads of the `processes`, which are in the order of `record`, are
    /// not made yet. The PID namespaces are `with_number`.
    pub fn of(
        record: &Record,
        processes: &[Arc<Process>],
        with_number: impl Fn(u32) -> Result<PidNs, Why>,
    ) -> Result<Self, Why> {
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
                control_group,
                namespace,
                was,
            } = left;
            let pids = with_number(*namespace)?;
            let ended = |left: &Ended| {
                let Ended {
                    pid,
                    numbers,
                    status,
                    dump,
                } = left;
                let (status, dump) = how(*status, dump.as_ref())?;
                Ok(End {
                    identity: pids.identity_with(*pid, numbers.clone()),
                    status,
                    dump,
                })
            };
            let was = match was {
                parts::Was::Process(left) => Was::Process(ended(left)?),
                parts::Was::Thread(status) => Was::Thread(how(*status, None)?.0),
            };
            let gone = Gone {
                serial: *serial,
                group: *control_group,
                pids,
                was,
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
