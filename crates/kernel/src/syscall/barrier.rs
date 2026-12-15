//! `membarrier`: one thread pays for a barrier on every CPU, so that the
//! others need none on their fast path.

use core::sync::atomic::Ordering;

use abi::Errno;

use super::Result;
use crate::{
    mm::tlb::{self, Scope},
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
const GET_REGISTRATIONS: u32 = 1 << 9;

const KNOWN: u32 = GLOBAL
    | GLOBAL_EXPEDITED
    | REGISTER_GLOBAL_EXPEDITED
    | PRIVATE_EXPEDITED
    | REGISTER_PRIVATE_EXPEDITED
    | PRIVATE_EXPEDITED_SYNC_CORE
    | REGISTER_PRIVATE_EXPEDITED_SYNC_CORE
    | GET_REGISTRATIONS;

pub fn membarrier(command: u32, flags: u32) -> Result {
    if flags != 0 {
        return Err(Errno::EINVAL);
    }
    let mm = current().thread().mm();
    let registered = |command| match mm.barriers().load(Ordering::Relaxed) & command != 0 {
        true => Ok(()),
        false => Err(Errno::EPERM),
    };
    match command {
        QUERY => return Ok(KNOWN.into()),
        GET_REGISTRATIONS => return Ok(mm.barriers().load(Ordering::Relaxed).into()),
        // A barrier on every CPU orders every process, registered or not.
        GLOBAL | GLOBAL_EXPEDITED => tlb::barrier(Scope::Kernel, false),
        PRIVATE_EXPEDITED => {
            registered(REGISTER_PRIVATE_EXPEDITED)?;
            mm.barrier(false);
        }
        PRIVATE_EXPEDITED_SYNC_CORE => {
            registered(REGISTER_PRIVATE_EXPEDITED_SYNC_CORE)?;
            mm.barrier(true);
        }
        REGISTER_GLOBAL_EXPEDITED
        | REGISTER_PRIVATE_EXPEDITED
        | REGISTER_PRIVATE_EXPEDITED_SYNC_CORE => {
            mm.barriers().fetch_or(command, Ordering::Relaxed);
        }
        _ => return Err(Errno::EINVAL),
    }
    Ok(0)
}
