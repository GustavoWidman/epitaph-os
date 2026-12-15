//! `futex`.

use abi::Errno;

use super::{
    time::{deadline_after, monotonic, read_duration},
    Result,
};
use crate::{
    futex::{self, MATCH_ANY},
    process::current,
    time::wall::Deadline,
};

const FUTEX_WAIT: u32 = 0;
const FUTEX_WAKE: u32 = 1;
const FUTEX_REQUEUE: u32 = 3;
const FUTEX_CMP_REQUEUE: u32 = 4;
const FUTEX_WAIT_BITSET: u32 = 9;
const FUTEX_WAKE_BITSET: u32 = 10;
const FUTEX_PRIVATE_FLAG: u32 = 128;
const FUTEX_CLOCK_REALTIME: u32 = 256;
const FUTEX_CMD_MASK: u32 = !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);

/// `futex(address, op, val, timeout, address2, val3)`. `timeout` doubles
/// as the requeue count of the requeue operations, as on Linux.
pub fn futex(address: u64, op: u32, val: u32, timeout: u64, address2: u64, val3: u32) -> Result {
    let private = op & FUTEX_PRIVATE_FLAG != 0;
    let realtime = op & FUTEX_CLOCK_REALTIME != 0;
    let command = op & FUTEX_CMD_MASK;
    if realtime && !matches!(command, FUTEX_WAIT | FUTEX_WAIT_BITSET) {
        return Err(Errno::ENOSYS);
    }
    let mm = current().thread().mm();
    let key = futex::key(&mm, address, private)?;
    match command {
        FUTEX_WAIT | FUTEX_WAIT_BITSET => {
            let bitset = if command == FUTEX_WAIT {
                MATCH_ANY
            } else {
                val3
            };
            let deadline = match timeout {
                0 => Deadline::Never,
                timeout if command == FUTEX_WAIT => {
                    Deadline::At(deadline_after(read_duration(timeout)?))
                }
                timeout => absolute_deadline(timeout, realtime)?,
            };
            futex::wait(address, key, val, bitset, deadline)
        }
        FUTEX_WAKE => futex::wake(key, val, MATCH_ANY),
        FUTEX_WAKE_BITSET => futex::wake(key, val, val3),
        FUTEX_REQUEUE | FUTEX_CMP_REQUEUE => {
            let requeue_count = timeout as u32;
            if (val as i32) < 0 || (requeue_count as i32) < 0 {
                return Err(Errno::EINVAL);
            }
            let to = futex::key(&mm, address2, private)?;
            let expected = (command == FUTEX_CMP_REQUEUE).then_some(val3);
            futex::requeue(address, key, to, val, requeue_count, expected)
        }
        _ => Err(Errno::ENOSYS),
    }
}

/// The absolute `timespec` at `timeout` on the chosen clock.
fn absolute_deadline(timeout: u64, realtime: bool) -> Result<Deadline> {
    let end = read_duration(timeout)?;
    Ok(match realtime {
        true => Deadline::Wall(end),
        false => Deadline::At(monotonic(end)),
    })
}
