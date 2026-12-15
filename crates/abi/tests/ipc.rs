mod common;

use abi::{aarch64, ipc::*, x86_64, MqAttr, Personality};
use common::CheckFile;

/// A file with the headers of all three.
fn check_file(personality: Personality) -> CheckFile {
    let mut file = CheckFile::new(
        personality,
        &["linux/sem.h", "linux/msg.h", "linux/mqueue.h"],
    );
    file.header_without("linux/shm.h", "unistd.h");
    file
}

macro_rules! values {
    ($file:expr, $($name:ident),* $(,)?) => {
        $($file.value(stringify!($name), $name.into());)*
    };
}

#[test]
fn the_constants_match_the_headers() {
    for personality in Personality::ALL {
        let mut file = check_file(personality);
        values!(
            file,
            IPC_CREAT,
            IPC_EXCL,
            IPC_NOWAIT,
            IPC_RMID,
            IPC_SET,
            IPC_STAT,
            IPC_INFO,
            SHM_HUGETLB,
            SHM_RDONLY,
            SHM_RND,
            SHM_REMAP,
            SHM_EXEC,
            SHM_LOCK,
            SHM_UNLOCK,
            SHM_STAT,
            SHM_INFO,
            SHM_STAT_ANY,
            SEM_UNDO,
            GETPID,
            GETVAL,
            GETALL,
            GETNCNT,
            GETZCNT,
            SETVAL,
            SETALL,
            SEM_STAT,
            SEM_INFO,
            SEM_STAT_ANY,
            MSG_STAT,
            MSG_INFO,
            MSG_STAT_ANY,
            MSG_NOERROR,
            MSG_EXCEPT,
            MSG_COPY
        );
        file.check();
    }
}

#[test]
fn the_structures_match_the_headers() {
    for personality in Personality::ALL {
        let mut file = check_file(personality);
        layout!(
            file,
            "struct ipc64_perm",
            IpcPerm {
                key,
                uid,
                gid,
                cuid,
                cgid,
                mode,
                seq
            }
        );
        layout!(
            file,
            "struct shmid64_ds",
            ShmidDs {
                shm_perm,
                shm_segsz,
                shm_atime,
                shm_dtime,
                shm_ctime,
                shm_cpid,
                shm_lpid,
                shm_nattch
            }
        );
        layout!(
            file,
            "struct shminfo64",
            Shminfo {
                shmmax,
                shmmin,
                shmmni,
                shmseg,
                shmall
            }
        );
        layout!(
            file,
            "struct shm_info",
            ShmInfo {
                used_ids,
                shm_tot,
                shm_rss,
                shm_swp,
                swap_attempts,
                swap_successes
            }
        );
        layout!(
            file,
            "struct msqid64_ds",
            MsqidDs {
                msg_perm,
                msg_stime,
                msg_rtime,
                msg_ctime,
                msg_cbytes,
                msg_qnum,
                msg_qbytes,
                msg_lspid,
                msg_lrpid
            }
        );
        layout!(
            file,
            "struct msginfo",
            Msginfo {
                msgpool,
                msgmap,
                msgmax,
                msgmnb,
                msgmni,
                msgssz,
                msgtql,
                msgseg
            }
        );
        layout!(
            file,
            "struct sembuf",
            Sembuf {
                sem_num,
                sem_op,
                sem_flg
            }
        );
        layout!(
            file,
            "struct seminfo",
            Seminfo {
                semmap,
                semmni,
                semmns,
                semmnu,
                semmsl,
                semopm,
                semume,
                semusz,
                semvmx,
                semaem
            }
        );
        layout!(
            file,
            "struct mq_attr",
            MqAttr {
                mq_flags,
                mq_maxmsg,
                mq_msgsize,
                mq_curmsgs
            }
        );
        match personality {
            Personality::LinuxX86_64 => {
                layout!(
                    file,
                    "struct semid64_ds",
                    x86_64::SemidDs {
                        sem_perm,
                        sem_otime,
                        sem_ctime,
                        sem_nsems
                    }
                );
            }
            Personality::LinuxAarch64 => {
                layout!(
                    file,
                    "struct semid64_ds",
                    aarch64::SemidDs {
                        sem_perm,
                        sem_otime,
                        sem_ctime,
                        sem_nsems
                    }
                );
            }
        }
        file.check();
    }
}
