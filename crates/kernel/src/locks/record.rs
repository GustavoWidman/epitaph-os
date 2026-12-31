//! The locks and leases that are held, on their way to the next kernel. Those
//! who wait for one ask for it again there.

use alloc::{sync::Arc, vec::Vec};

use abi::{Errno, LockType};
use handover::{parts, sort_by_key, Record, Why};
use vfs::{FdTable, FileUsage, Lock, LockKind, OpenFile, Span};

use super::{
    description_released, key,
    leases::{break_leases, Lease},
    Entry, FileLocks, Owner, Space, FILES,
};
use crate::{
    fs,
    kexec::{
        memory::{gather, list_of, push},
        programs::refused,
    },
    process::leave::shared::Shared,
    sched,
    sigio::Notice,
    time::Instant,
};

/// Adds what `files` and the processes with these `tables` have locked to
/// `record`.
pub fn leave(
    files: &Shared<OpenFile>,
    tables: &Shared<FdTable>,
    record: &mut Record,
) -> Result<(), Errno> {
    // An open file of each that may have locks.
    let mut open = list_of(files.len())?;
    for (number, file) in files.all() {
        if let Ok(key) = key(file) {
            open.push((key, number));
        }
    }
    sort_by_key(&mut open, |own| *own);
    let leaving = Leaving {
        open,
        files,
        tables,
    };
    for_each_file(|key, locks| leaving.add(key, locks, record))?;
    sort_by_key(&mut record.locks, |own| {
        let first = own.locks.first().map(|lock| lock.first);
        (own.file, own.descriptors, own.is_whole, first)
    });
    sort_by_key(&mut record.leases, |lease| lease.file);
    Ok(())
}

/// Hands out the locks of each file, with what stands for that.
pub(super) fn for_each_file(
    mut each: impl FnMut(usize, &FileLocks) -> Result<(), Errno>,
) -> Result<(), Errno> {
    for bucket in &FILES {
        let mut last = 0;
        loop {
            let next = bucket
                .lock()
                .range(last + 1..)
                .next()
                .map(|(&key, locks)| (key, locks.clone()));
            let Some((key, locks)) = next else {
                break;
            };
            each(key, &locks)?;
            last = key;
            sched::reschedule_if_needed();
        }
    }
    Ok(())
}

struct Leaving<'a> {
    open: Vec<(usize, u32)>,
    files: &'a Shared<OpenFile>,
    tables: &'a Shared<FdTable>,
}

impl Leaving<'_> {
    fn add(&self, key: usize, locks: &FileLocks, record: &mut Record) -> Result<(), Errno> {
        // Without `..`, as whoever adds a field has to see to it here.
        let FileLocks {
            // Follows from the file.
            id: _,
            state,
            changed: _,
        } = locks;
        state.lock().leases.expire(locks);
        let (mut leases, mut outcome) = (Vec::new(), Ok(()));
        gather(&mut leases, |take| {
            for lease in state.lock().leases.held() {
                match self.lease(lease) {
                    Ok(lease) => take(&lease),
                    Err(why) => outcome = Err(why),
                }
            }
        })?;
        outcome?;
        for lease in leases {
            push(&mut record.leases, lease)?;
        }
        let held = |is_whole| -> Result<Vec<Lock<Owner>>, Errno> {
            let mut all = Vec::new();
            gather(&mut all, |take| {
                // Without `..`, as whoever adds a field has to see to it here.
                let super::State {
                    whole,
                    records,
                    leases: _,
                } = &*state.lock();
                let table = if is_whole { whole } else { records };
                // The server has those of its clients.
                let own = table.held.iter().filter(|lock| !lock.owner.is_remote());
                own.for_each(|lock| take(&lock));
            })?;
            Ok(all)
        };
        let (whole, records) = (held(true)?, held(false)?);
        if whole.is_empty() && records.is_empty() {
            return Ok(());
        }
        let at = self.open.partition_point(|&(own, _)| own < key);
        let file = self.open.get(at).filter(|(own, _)| *own == key);
        let &(_, file) = file.ok_or_else(|| refused(&"a lock on a file that nobody has open"))?;
        self.add_table(&whole, true, file, &mut record.locks)?;
        self.add_table(&records, false, file, &mut record.locks)
    }

    /// Adds what is `held` of `file`, which comes by its owners.
    fn add_table(
        &self,
        held: &[Lock<Owner>],
        is_whole: bool,
        file: u32,
        all: &mut Vec<parts::Locks>,
    ) -> Result<(), Errno> {
        let mut last = None;
        for lock in held {
            let address = lock.owner.address;
            let is_new = last != Some(address);
            if is_new
                || all
                    .last()
                    .is_none_or(|own| own.locks.len() == parts::Locks::MOST)
            {
                let (file, descriptors) = match lock.owner.is_process() {
                    true => (file, self.tables.number_at(address)),
                    false => (self.files.number_at(address).unwrap_or(0), Some(0)),
                };
                let descriptors = descriptors.filter(|_| file != 0);
                let descriptors = descriptors.ok_or_else(|| refused(&"a lock that nobody has"))?;
                let own = parts::Locks {
                    file,
                    descriptors,
                    is_whole,
                    locks: Vec::new(),
                };
                push(all, own)?;
                last = Some(address);
            }
            let left = parts::Lock {
                first: lock.span.first,
                last: lock.span.last,
                is_exclusive: lock.kind == LockKind::Exclusive,
                process: match is_whole {
                    true => lock.owner.taker,
                    false => lock.owner.pid,
                },
            };
            push(&mut all.last_mut().expect("one was added").locks, left)?;
        }
        Ok(())
    }

    fn lease(&self, lease: &Lease) -> Result<parts::Lease, Errno> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Lease {
            owner,
            // The file has it.
            notice: _,
            kind,
            downgrade,
            unlock,
        } = lease;
        let file = self.files.number_at(owner.address);
        Ok(parts::Lease {
            file: file.ok_or_else(|| refused(&"a lease that nobody has"))?,
            process: owner.pid,
            is_exclusive: *kind == LockType::F_WRLCK,
            shared_at: downgrade.map(Instant::as_nanos),
            over_at: unlock.map(Instant::as_nanos),
        })
    }
}

/// Gives `file`, or the processes with `table`, the locks that they `left`.
pub fn go_on(
    left: &parts::Locks,
    file: &Arc<OpenFile>,
    table: Option<&Arc<FdTable>>,
) -> Result<(), Why> {
    // Without `..`, as whoever adds a field has to see to it here.
    let parts::Locks {
        file: _,
        descriptors: _,
        is_whole,
        locks,
    } = left;
    let address = owner_of(file, table);
    let entry = Entry::of(file).map_err(|_| Why::Value("a file without locks"))?;
    let mut state = entry.locks().state.lock();
    let own = state.table(match is_whole {
        true => Space::Whole,
        false => Space::Records,
    });
    for lock in locks {
        let kind = match lock.is_exclusive {
            true => LockKind::Exclusive,
            false => LockKind::Shared,
        };
        let (pid, taker) = match is_whole {
            true => (-1, lock.process),
            false => (lock.process, -1),
        };
        let lock = Lock {
            owner: Owner {
                address,
                number: 0,
                pid,
                taker,
            },
            kind,
            span: Span {
                first: lock.first,
                last: lock.last,
            },
        };
        if own.take(lock).is_err() {
            return Err(Why::Value("two locks that exclude each other"));
        }
    }
    Ok(())
}

/// What stands for `file`, or for the processes with `table`. From here on
/// their locks go when that does.
fn owner_of(file: &Arc<OpenFile>, table: Option<&Arc<FdTable>>) -> usize {
    match table {
        Some(table) => {
            fs::watch_closes(table);
            Arc::as_ptr(table).addr()
        }
        None => {
            file.unlock_on_release(description_released);
            Arc::as_ptr(file).addr()
        }
    }
}

/// An owner of locks on a file, by what stands for both.
pub struct Known {
    pub address: usize,
    pub file: usize,
}

/// The owner whom a server knows of that has locks on `file`, or had some.
pub fn known(file: &Arc<OpenFile>, table: Option<&Arc<FdTable>>) -> Result<Known, Why> {
    Ok(Known {
        address: owner_of(file, table),
        file: key(file).map_err(|_| Why::Value("a file without locks"))?,
    })
}

/// Gives `file` the lease that it `left`.
pub fn go_on_with_lease(left: &parts::Lease, file: &Arc<OpenFile>) -> Result<(), Why> {
    // Without `..`, as whoever adds a field has to see to it here.
    let parts::Lease {
        file: _,
        process,
        is_exclusive,
        shared_at,
        over_at,
    } = left;
    let wrong = |_| Why::Value("a file without leases");
    let path = file.path().ok_or(Why::Value("a lease on no file"))?;
    let entry = Entry::of(file).map_err(wrong)?;
    FileUsage::keep_lease(path.inode(), break_leases).map_err(wrong)?;
    file.unlock_on_release(description_released);
    let lease = Lease {
        owner: Owner {
            pid: *process,
            ..Owner::description(file)
        },
        notice: Notice::of(file),
        kind: match is_exclusive {
            true => LockType::F_WRLCK,
            false => LockType::F_RDLCK,
        },
        downgrade: shared_at.map(Instant::from_nanos),
        unlock: over_at.map(Instant::from_nanos),
    };
    entry.locks().state.lock().leases.go_on(lease);
    Ok(())
}
