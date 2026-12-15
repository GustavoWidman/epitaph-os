//! The structures of System V IPC.

use crate::{aarch64, pod::pod, x86_64, Personality, Pod};

/// The flags of `shmget`, `semget` and `msgget`, and of the operations.
pub const IPC_CREAT: u32 = 0o1000;
pub const IPC_EXCL: u32 = 0o2000;
pub const IPC_NOWAIT: u32 = 0o4000;

/// What `shmctl`, `semctl` and `msgctl` all do.
pub const IPC_RMID: i32 = 0;
pub const IPC_SET: i32 = 1;
pub const IPC_STAT: i32 = 2;
pub const IPC_INFO: i32 = 3;

/// The flags of `shmget`.
pub const SHM_HUGETLB: u32 = 0o4000;

/// The flags of `shmat`.
pub const SHM_RDONLY: u32 = 0o10000;
pub const SHM_RND: u32 = 0o20000;
pub const SHM_REMAP: u32 = 0o40000;
pub const SHM_EXEC: u32 = 0o100000;

/// The commands of `shmctl`.
pub const SHM_LOCK: i32 = 11;
pub const SHM_UNLOCK: i32 = 12;
pub const SHM_STAT: i32 = 13;
pub const SHM_INFO: i32 = 14;
pub const SHM_STAT_ANY: i32 = 15;

/// The flag of a semaphore operation that is taken back at the end.
pub const SEM_UNDO: u32 = 0x1000;

/// The commands of `semctl`.
pub const GETPID: i32 = 11;
pub const GETVAL: i32 = 12;
pub const GETALL: i32 = 13;
pub const GETNCNT: i32 = 14;
pub const GETZCNT: i32 = 15;
pub const SETVAL: i32 = 16;
pub const SETALL: i32 = 17;
pub const SEM_STAT: i32 = 18;
pub const SEM_INFO: i32 = 19;
pub const SEM_STAT_ANY: i32 = 20;

/// The commands of `msgctl`.
pub const MSG_STAT: i32 = 11;
pub const MSG_INFO: i32 = 12;
pub const MSG_STAT_ANY: i32 = 13;

/// The flags of `msgrcv`.
pub const MSG_NOERROR: u32 = 0o10000;
pub const MSG_EXCEPT: u32 = 0o20000;
pub const MSG_COPY: u32 = 0o40000;

pod! {
    /// `struct ipc64_perm`.
    pub struct IpcPerm {
        pub key: i32,
        pub uid: u32,
        pub gid: u32,
        pub cuid: u32,
        pub cgid: u32,
        pub mode: u32,
        pub seq: u16,
        pub _pad: [u16; 3],
        pub _unused: [u64; 2],
    }
    size = 48;
}

pod! {
    /// `struct shmid64_ds`.
    pub struct ShmidDs {
        pub shm_perm: IpcPerm,
        pub shm_segsz: u64,
        pub shm_atime: i64,
        pub shm_dtime: i64,
        pub shm_ctime: i64,
        pub shm_cpid: i32,
        pub shm_lpid: i32,
        pub shm_nattch: u64,
        pub _unused: [u64; 2],
    }
    size = 112;
}

pod! {
    /// `struct shminfo64`, what `IPC_INFO` returns.
    pub struct Shminfo {
        pub shmmax: u64,
        pub shmmin: u64,
        pub shmmni: u64,
        pub shmseg: u64,
        pub shmall: u64,
        pub _unused: [u64; 4],
    }
    size = 72;
}

pod! {
    /// `struct shm_info`, what `SHM_INFO` returns.
    pub struct ShmInfo {
        pub used_ids: i32,
        pub _pad: i32,
        pub shm_tot: u64,
        pub shm_rss: u64,
        pub shm_swp: u64,
        pub swap_attempts: u64,
        pub swap_successes: u64,
    }
    size = 48;
}

pod! {
    /// `struct msqid64_ds`.
    pub struct MsqidDs {
        pub msg_perm: IpcPerm,
        pub msg_stime: i64,
        pub msg_rtime: i64,
        pub msg_ctime: i64,
        pub msg_cbytes: u64,
        pub msg_qnum: u64,
        pub msg_qbytes: u64,
        pub msg_lspid: i32,
        pub msg_lrpid: i32,
        pub _unused: [u64; 2],
    }
    size = 120;
}

pod! {
    /// `struct msginfo`.
    pub struct Msginfo {
        pub msgpool: i32,
        pub msgmap: i32,
        pub msgmax: i32,
        pub msgmnb: i32,
        pub msgmni: i32,
        pub msgssz: i32,
        pub msgtql: i32,
        pub msgseg: u16,
        pub _pad: u16,
    }
    size = 32;
}

pod! {
    /// `struct sembuf`.
    pub struct Sembuf {
        pub sem_num: u16,
        pub sem_op: i16,
        pub sem_flg: i16,
    }
    size = 6;
}

pod! {
    /// `struct seminfo`.
    pub struct Seminfo {
        pub semmap: i32,
        pub semmni: i32,
        pub semmns: i32,
        pub semmnu: i32,
        pub semmsl: i32,
        pub semopm: i32,
        pub semume: i32,
        pub semusz: i32,
        pub semvmx: i32,
        pub semaem: i32,
    }
    size = 40;
}

/// `struct semid64_ds` with [`SemidDs::encode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SemidDs {
    pub perm: IpcPerm,
    pub otime: i64,
    pub ctime: i64,
    pub nsems: u64,
}

impl SemidDs {
    pub const fn size(personality: Personality) -> usize {
        match personality {
            Personality::LinuxX86_64 => size_of::<x86_64::SemidDs>(),
            Personality::LinuxAarch64 => size_of::<aarch64::SemidDs>(),
        }
    }

    /// Writes the structure as `personality` lays it out to the start of
    /// `buf`, and returns how long it is.
    pub fn encode(&self, personality: Personality, buf: &mut [u8]) -> usize {
        let size = Self::size(personality);
        match personality {
            Personality::LinuxX86_64 => buf[..size].copy_from_slice(
                x86_64::SemidDs {
                    sem_perm: self.perm,
                    sem_otime: self.otime,
                    sem_ctime: self.ctime,
                    sem_nsems: self.nsems,
                    ..x86_64::SemidDs::zeroed()
                }
                .as_bytes(),
            ),
            Personality::LinuxAarch64 => buf[..size].copy_from_slice(
                aarch64::SemidDs {
                    sem_perm: self.perm,
                    sem_otime: self.otime,
                    sem_ctime: self.ctime,
                    sem_nsems: self.nsems,
                    ..aarch64::SemidDs::zeroed()
                }
                .as_bytes(),
            ),
        }
        size
    }
}
