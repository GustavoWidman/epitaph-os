//! `membarrier`: one thread pays for a barrier on every CPU, so that the
//! others need none on their fast path, or has them leave the restartable
//! section of code that they are in.

use core::sync::atomic::Ordering;

use abi::Errno;

use super::Result;
use crate::{
    mm::tlb::{self, Also, Scope},
    percpu::CpuSet,
    process::current,
};

const QUERY: u32 = 0;
const GLOBAL: u32 = 1;
const GLOBAL_EXPEDITED: u32 = 1 << 1;
const REGISTER_GLOBAL_EXPEDITED: u32 = 1 << 2;
const PRIVATE_EXPEDITED: u32 = 1 << 3;
const REGISTER_PRIVATE_EXPEDITED: u32 = 1 << 4;
const PRIVATE_EXPEDITED_SYNC_CORE: u32 = 1 << 5;
const REGISTER_PRIVATE_EXPEDITED_SYNC_CORE: u32 = 1 << 6;
const PRIVATE_EXPEDITED_RSEQ: u32 = 1 << 7;
const REGISTER_PRIVATE_EXPEDITED_RSEQ: u32 = 1 << 8;
const GET_REGISTRATIONS: u32 = 1 << 9;

/// The flag that says that the call names a CPU.
const FLAG_CPU: u32 = 1;

const KNOWN: u32 = GLOBAL
    | GLOBAL_EXPEDITED
    | REGISTER_GLOBAL_EXPEDITED
    | PRIVATE_EXPEDITED
    | REGISTER_PRIVATE_EXPEDITED
    | PRIVATE_EXPEDITED_SYNC_CORE
    | REGISTER_PRIVATE_EXPEDITED_SYNC_CORE
    | PRIVATE_EXPEDITED_RSEQ
    | REGISTER_PRIVATE_EXPEDITED_RSEQ
    | GET_REGISTRATIONS;

/// What `GET_REGISTRATIONS` says of those that a process has. Each of the
/// special ones shows the plain one too, which it does not allow.
fn shown(registered: u32) -> u32 {
    const SPECIAL: u32 = REGISTER_PRIVATE_EXPEDITED_SYNC_CORE | REGISTER_PRIVATE_EXPEDITED_RSEQ;
    match registered & SPECIAL {
        0 => registered,
        _ => registered | REGISTER_PRIVATE_EXPEDITED,
    }
}

pub fn membarrier(command: u32, flags: u32, cpu: i32) -> Result {
    let cpus = match (command, flags, u32::try_from(cpu)) {
        (PRIVATE_EXPEDITED_RSEQ, FLAG_CPU, Ok(cpu)) => {
            CpuSet(1u64.checked_shl(cpu).unwrap_or_default())
        }
        (PRIVATE_EXPEDITED_RSEQ, FLAG_CPU, _) | (_, 0, _) => CpuSet::ALL,
        _ => return Err(Errno::EINVAL),
    };
    let mm = current().thread().mm();
    let registered = |command| match mm.barriers().load(Ordering::Relaxed) & command != 0 {
        true => Ok(()),
        false => Err(Errno::EPERM),
    };
    match command {
        QUERY => return Ok(KNOWN.into()),
        GET_REGISTRATIONS => return Ok(shown(mm.barriers().load(Ordering::Relaxed)).into()),
        // A barrier on every CPU orders every process, registered or not.
        GLOBAL | GLOBAL_EXPEDITED => tlb::barrier(Scope::Kernel, Also::Nothing),
        PRIVATE_EXPEDITED => {
            registered(REGISTER_PRIVATE_EXPEDITED)?;
            mm.barrier(Also::Nothing);
        }
        PRIVATE_EXPEDITED_SYNC_CORE => {
            registered(REGISTER_PRIVATE_EXPEDITED_SYNC_CORE)?;
            mm.barrier(Also::SeeCode);
        }
        PRIVATE_EXPEDITED_RSEQ => {
            registered(REGISTER_PRIVATE_EXPEDITED_RSEQ)?;
            mm.barrier(Also::LeaveSection(cpus));
        }
        REGISTER_GLOBAL_EXPEDITED
        | REGISTER_PRIVATE_EXPEDITED
        | REGISTER_PRIVATE_EXPEDITED_SYNC_CORE
        | REGISTER_PRIVATE_EXPEDITED_RSEQ => {
            mm.barriers().fetch_or(command, Ordering::Relaxed);
        }
        _ => return Err(Errno::EINVAL),
    }
    Ok(0)
}
