//! Pidfds in the record of the programs that the next kernel goes on with. A
//! file has the serial number of what it names, which that has as well, living
//! or gone.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};

use abi::Errno;
use handover::{
    parts::{self, Ended},
    sort_by_key, Record, Why,
};
use vfs::OpenFile;

use super::{Gone, PidFd, Target};
use crate::{
    cgroup::ROOT,
    kexec::memory::push,
    poll::Head,
    process::{coredump::Told, ExitStatus, Life, Process, ThreadEnd},
};

/// Whether the control group in which what `file` names has ended is another
/// than the one that the next kernel has. A living process is asked itself.
pub fn is_of_another_group(file: &OpenFile) -> bool {
    let pidfd = file.ops_as::<PidFd>();
    pidfd.is_some_and(|pidfd| match &pidfd.target {
        Target::Process(process) => process.reaped() && process.membership().group() != ROOT,
        Target::Thread(..) | Target::Gone(_) => false,
    })
}

/// What `files` name that is gone, in the order of the numbers and each once.
pub fn gone(files: impl Iterator<Item = Arc<OpenFile>>) -> Result<Vec<parts::Gone>, Errno> {
    let mut all = Vec::new();
    for pidfd in files.filter_map(|file| file.ops_as::<PidFd>()) {
        let process = match &pidfd.target {
            target if target.process().is_ok() => continue,
            Target::Process(process) => ended(process),
            Target::Thread(..) => None,
            Target::Gone(gone) => gone.process.as_ref().map(|(status, dump)| Ended {
                status: status.wait_status(),
                dump: dump.recorded(),
            }),
        };
        let serial = pidfd.serial();
        push(&mut all, parts::Gone { serial, process })?;
    }
    sort_by_key(&mut all, |gone| gone.serial);
    all.dedup_by_key(|gone| gone.serial);
    Ok(all)
}

fn ended(process: &Process) -> Option<Ended> {
    match process.life() {
        Life::Zombie(status) => Some(Ended {
            status: status.wait_status(),
            dump: process.controls.dumped.recorded(),
        }),
        _ => None,
    }
}

impl PidFd {
    /// The number that tells its target from every other.
    pub fn serial(&self) -> u64 {
        match &self.target {
            Target::Process(process) => process.serial(),
            Target::Thread(_, end) => end.serial,
            Target::Gone(gone) => gone.serial,
        }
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
            let parts::Gone { serial, process } = left;
            let ended = |Ended { status, dump }: &Ended| {
                Some((ExitStatus::arrived(*status)?, Told::arrived(dump.as_ref())?))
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

    /// What the thread `tid` ends with, if a pidfd names it.
    pub fn end_of(&self, tid: i32) -> Option<Arc<ThreadEnd>> {
        self.ends.get(&tid).cloned()
    }
}
