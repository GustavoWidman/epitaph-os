//! System V shared memory, semaphores and message queues.

use alloc::vec::Vec;

use ::ipc::{Perm, INDEX_BITS};
use abi::{ipc::*, Errno, Personality, Pod};

use super::{time, Result};
use crate::{
    ipc::{
        msg::{self, Message, Receive, Want},
        sem::{self, Op, Query},
        shm::{self, Attach, Segment},
        Namespace,
    },
    mm::{user::Placement, VirtAddr, PAGE_SIZE},
    process, uaccess,
};

fn encode_perm(id: i32, perm: &Perm) -> IpcPerm {
    let names = process::user_ns();
    IpcPerm {
        key: perm.key,
        uid: names.shown_uid(perm.uid),
        gid: names.shown_gid(perm.gid),
        cuid: names.shown_uid(perm.cuid),
        cgid: names.shown_gid(perm.cgid),
        mode: perm.mode,
        seq: (id >> INDEX_BITS) as u16,
        ..IpcPerm::zeroed()
    }
}

/// The owner, group and mode `IPC_SET` gives an object.
fn new_owner(perm: &IpcPerm) -> Result<(u32, u32, u32)> {
    let names = process::user_ns();
    let uid = names.global_uid(perm.uid).ok_or(Errno::EINVAL)?;
    let gid = names.global_gid(perm.gid).ok_or(Errno::EINVAL)?;
    Ok((uid, gid, perm.mode))
}

/// Memory is never in huge pages set aside for it.
fn shm_huge(flags: u32) -> Result<()> {
    match flags & SHM_HUGETLB {
        0 => Ok(()),
        _ => Err(Errno::ENOMEM),
    }
}

/// `SHM_NORESERVE`, which has the number of `SHM_RDONLY`.
const SHM_NORESERVE: u32 = 0o10000;

pub fn shmget(key: i32, size: u64, flags: u32) -> Result {
    shm_huge(flags)?;
    let reserve = flags & SHM_NORESERVE == 0;
    let id = Namespace::current().shm.get(key, size, flags, reserve)?;
    Ok(id as u64)
}

pub fn shmat(id: i32, address: u64, flags: u32) -> Result {
    let page = PAGE_SIZE as u64;
    let start = match flags & SHM_RND {
        0 => address,
        _ => address - address % page,
    };
    let replace = flags & SHM_REMAP != 0;
    if start % page != 0 || start == 0 && replace {
        return Err(Errno::EINVAL);
    }
    let at = VirtAddr::new(start);
    let placement = match (address, replace) {
        (0, _) => Placement::Anywhere,
        (_, true) => Placement::Fixed(at),
        (_, false) => Placement::FixedNoReplace(at),
    };
    let how = Attach {
        placement,
        writable: flags & SHM_RDONLY == 0,
        executable: flags & SHM_EXEC != 0,
    };
    match shm::attach(id, how) {
        Ok(start) => Ok(start.as_u64()),
        // Something is mapped there.
        Err(Errno::EEXIST) => Err(Errno::EINVAL),
        Err(err) => Err(err),
    }
}

pub fn shmdt(address: u64) -> Result {
    if !address.is_multiple_of(PAGE_SIZE as u64) {
        return Err(Errno::EINVAL);
    }
    shm::detach(VirtAddr::new(address))?;
    Ok(0)
}

fn encode_segment(id: i32, perm: &Perm, segment: &Segment) -> ShmidDs {
    ShmidDs {
        shm_perm: encode_perm(id, perm),
        shm_segsz: segment.size,
        shm_atime: segment.attach_time,
        shm_dtime: segment.detach_time,
        shm_ctime: segment.change_time,
        shm_cpid: process::shown(segment.creator),
        shm_lpid: process::shown(segment.last),
        shm_nattch: segment.attached,
        ..ShmidDs::zeroed()
    }
}

pub fn shmctl(id: i32, command: i32, buf: u64) -> Result {
    if id < 0 || command < 0 {
        return Err(Errno::EINVAL);
    }
    let namespace = Namespace::current();
    let shm = &namespace.shm;
    match command {
        IPC_INFO => {
            let info = Shminfo {
                shmmax: shm.max.get(),
                shmmin: 1,
                shmmni: shm.count.get(),
                shmseg: shm.count.get(),
                shmall: shm.all.get(),
                ..Shminfo::zeroed()
            };
            uaccess::write(buf, &info)?;
            Ok(shm.highest() as u64)
        }
        SHM_INFO => {
            let usage = shm.usage();
            let info = ShmInfo {
                used_ids: usage.segments as i32,
                shm_tot: usage.pages,
                shm_rss: usage.resident_pages,
                ..ShmInfo::zeroed()
            };
            uaccess::write(buf, &info)?;
            Ok(shm.highest() as u64)
        }
        IPC_STAT | SHM_STAT | SHM_STAT_ANY => {
            let (id, returned) = match command {
                IPC_STAT => (id, 0),
                _ => shm.at(id).map(|id| (id, id as u64))?,
            };
            let (perm, segment) = shm.status(id, command == SHM_STAT_ANY)?;
            uaccess::write(buf, &encode_segment(id, &perm, &segment))?;
            Ok(returned)
        }
        IPC_SET => {
            let new: ShmidDs = uaccess::read(buf)?;
            let (uid, gid, mode) = new_owner(&new.shm_perm)?;
            shm.set(id, uid, gid, mode).map(|()| 0)
        }
        IPC_RMID => shm.remove(id).map(|()| 0),
        SHM_LOCK | SHM_UNLOCK => shm.lock(id, command == SHM_LOCK).map(|()| 0),
        _ => Err(Errno::EINVAL),
    }
}

pub fn semget(key: i32, count: i32, flags: u32) -> Result {
    let id = Namespace::current().sem.get(key, count, flags)?;
    Ok(id as u64)
}

pub fn semop(id: i32, ops: u64, count: u32) -> Result {
    semtimedop(id, ops, count, 0)
}

pub fn semtimedop(id: i32, ops: u64, count: u32, timeout: u64) -> Result {
    let timeout = match timeout {
        0 => None,
        address => Some(time::duration(uaccess::read(address)?)?),
    };
    let namespace = Namespace::current();
    if count == 0 || id < 0 {
        return Err(Errno::EINVAL);
    }
    if u64::from(count) > namespace.sem.ops.get() {
        return Err(Errno::E2BIG);
    }
    let raw = uaccess::read_vec(ops, count as usize * size_of::<Sembuf>())?;
    let ops = raw.chunks_exact(size_of::<Sembuf>()).map(|bytes| {
        let op = Sembuf::read_from(bytes).expect("a whole operation");
        let flags = op.sem_flg as u32;
        Op {
            semaphore: op.sem_num.into(),
            change: op.sem_op.into(),
            nowait: flags & IPC_NOWAIT != 0,
            undo: flags & SEM_UNDO != 0,
        }
    });
    let deadline = timeout.map(time::deadline_after);
    namespace.sem.operate(id, ops.collect(), deadline)?;
    Ok(0)
}

fn write_set(personality: Personality, buf: u64, id: i32, status: &sem::Status) -> Result<()> {
    let set = SemidDs {
        perm: encode_perm(id, &status.perm),
        otime: status.operated,
        ctime: status.changed,
        nsems: status.count as u64,
    };
    let mut bytes = [0; size_of::<abi::x86_64::SemidDs>()];
    let len = set.encode(personality, &mut bytes);
    uaccess::copy_to_user(buf, &bytes[..len])
}

/// The part of `struct semid64_ds` that `IPC_SET` reads is the same on
/// every architecture.
fn read_set_perm(buf: u64) -> Result<IpcPerm> {
    uaccess::read(buf)
}

pub fn semctl(personality: Personality, id: i32, number: i32, command: i32, arg: u64) -> Result {
    if id < 0 {
        return Err(Errno::EINVAL);
    }
    let namespace = Namespace::current();
    let sem = &namespace.sem;
    let query = |query| sem.query(id, number, query).map(|found| found as u64);
    match command {
        IPC_INFO | SEM_INFO => {
            let (sets, semaphores) = match command {
                SEM_INFO => sem.usage(),
                // `SEMUSZ` and `SEMAEM`.
                _ => (20, 32767),
            };
            let info = Seminfo {
                // `SEMMAP` and `SEMMNU`.
                semmap: 32000 * 32000,
                semmnu: 32000 * 32000,
                semmni: sem.count.get() as i32,
                semmns: sem.all.get() as i32,
                semmsl: sem.per_set.get() as i32,
                semopm: sem.ops.get() as i32,
                // `SEMUME`.
                semume: 500,
                semusz: sets as i32,
                semvmx: ::ipc::sem::VALUE_MAX,
                semaem: semaphores as i32,
            };
            uaccess::write(arg, &info)?;
            Ok(sem.highest() as u64)
        }
        IPC_STAT | SEM_STAT | SEM_STAT_ANY => {
            let (id, returned) = match command {
                IPC_STAT => (id, 0),
                _ => sem.at(id).map(|id| (id, id as u64))?,
            };
            let status = sem.status(id, command == SEM_STAT_ANY)?;
            write_set(personality, arg, id, &status)?;
            Ok(returned)
        }
        GETVAL => query(Query::Value),
        GETPID => query(Query::Pid),
        GETNCNT => query(Query::Waiting),
        GETZCNT => query(Query::WaitingForZero),
        GETALL => {
            let values = sem.values(id)?;
            let bytes: Vec<u8> = values
                .iter()
                .flat_map(|value| value.to_ne_bytes())
                .collect();
            uaccess::copy_to_user(arg, &bytes)?;
            Ok(0)
        }
        SETVAL => sem.set_value(id, number, arg as i32).map(|()| 0),
        SETALL => {
            let count = sem.writable_len(id)?;
            let bytes = uaccess::read_vec(arg, count * size_of::<u16>())?;
            let values = bytes
                .chunks_exact(2)
                .map(|it| u16::from_ne_bytes([it[0], it[1]]));
            let values: Vec<u16> = values.collect();
            sem.set_values(id, &values).map(|()| 0)
        }
        IPC_SET => {
            let (uid, gid, mode) = new_owner(&read_set_perm(arg)?)?;
            sem.set(id, uid, gid, mode).map(|()| 0)
        }
        IPC_RMID => sem.remove(id).map(|()| 0),
        _ => Err(Errno::EINVAL),
    }
}

pub fn msgget(key: i32, flags: u32) -> Result {
    let id = Namespace::current().msg.get(key, flags)?;
    Ok(id as u64)
}

/// The type in front of a message's bytes in user memory.
const MTYPE: u64 = size_of::<i64>() as u64;

pub fn msgsnd(id: i32, buf: u64, len: u64, flags: u32) -> Result {
    let namespace = Namespace::current();
    let kind: i64 = uaccess::read(buf)?;
    if id < 0 || kind < 1 || len > namespace.msg.message.get() {
        return Err(Errno::EINVAL);
    }
    let data = uaccess::read_vec(buf.wrapping_add(MTYPE), len as usize)?;
    let message = Message { kind, data };
    namespace.msg.send(id, message, flags & IPC_NOWAIT != 0)?;
    Ok(0)
}

pub fn msgrcv(id: i32, buf: u64, len: u64, kind: i64, flags: u32) -> Result {
    let max = usize::try_from(len).map_err(|_| Errno::EINVAL)?;
    if id < 0 || len > i64::MAX as u64 {
        return Err(Errno::EINVAL);
    }
    let namespace = Namespace::current();
    let nowait = flags & IPC_NOWAIT != 0;
    let cut = flags & MSG_NOERROR != 0;
    let message = if flags & MSG_COPY != 0 {
        if !nowait || flags & MSG_EXCEPT != 0 {
            return Err(Errno::EINVAL);
        }
        let at = usize::try_from(kind).map_err(|_| Errno::ENOMSG)?;
        let copied = namespace.msg.copy(id, at, max);
        // A copy is never cut.
        copied.map_err(|err| match err {
            Errno::E2BIG if cut => Errno::EINVAL,
            err => err,
        })?
    } else {
        let want = Want::new(kind, flags & MSG_EXCEPT != 0);
        let how = Receive {
            want,
            max,
            cut,
            nowait,
        };
        namespace.msg.receive(id, how)?
    };
    uaccess::write(buf, &message.kind)?;
    uaccess::copy_to_user(buf.wrapping_add(MTYPE), &message.data)?;
    Ok(message.data.len() as u64)
}

fn encode_queue(id: i32, status: &msg::Status) -> MsqidDs {
    let times = &status.times;
    MsqidDs {
        msg_perm: encode_perm(id, &status.perm),
        msg_stime: times.sent,
        msg_rtime: times.received,
        msg_ctime: times.changed,
        msg_cbytes: status.bytes as u64,
        msg_qnum: status.messages as u64,
        msg_qbytes: times.room,
        msg_lspid: process::shown(times.sender),
        msg_lrpid: process::shown(times.receiver),
        ..MsqidDs::zeroed()
    }
}

pub fn msgctl(id: i32, command: i32, buf: u64) -> Result {
    if id < 0 || command < 0 {
        return Err(Errno::EINVAL);
    }
    let namespace = Namespace::current();
    let msg = &namespace.msg;
    match command {
        IPC_INFO | MSG_INFO => {
            // `MSGPOOL`, `MSGMAP` and `MSGTQL`.
            let (mut pool, mut map, mut headers) = (512_000, 16384, 16384);
            if command == MSG_INFO {
                let queues = msg.list();
                pool = queues.len();
                map = queues.iter().map(|(_, queue)| queue.messages).sum();
                headers = queues.iter().map(|(_, queue)| queue.bytes).sum();
            }
            let info = Msginfo {
                msgpool: pool as i32,
                msgmap: map as i32,
                msgmax: msg.message.get() as i32,
                msgmnb: msg.room.get() as i32,
                msgmni: msg.count.get() as i32,
                msgssz: 16,
                msgtql: headers as i32,
                msgseg: 0xffff,
                _pad: 0,
            };
            uaccess::write(buf, &info)?;
            Ok(msg.highest() as u64)
        }
        IPC_STAT | MSG_STAT | MSG_STAT_ANY => {
            let (id, returned) = match command {
                IPC_STAT => (id, 0),
                _ => msg.at(id).map(|id| (id, id as u64))?,
            };
            let status = msg.status(id, command == MSG_STAT_ANY)?;
            uaccess::write(buf, &encode_queue(id, &status))?;
            Ok(returned)
        }
        IPC_SET => {
            let new: MsqidDs = uaccess::read(buf)?;
            let (uid, gid, mode) = new_owner(&new.msg_perm)?;
            msg.set(id, uid, gid, mode, new.msg_qbytes).map(|()| 0)
        }
        IPC_RMID => msg.remove(id).map(|()| 0),
        _ => Err(Errno::EINVAL),
    }
}
