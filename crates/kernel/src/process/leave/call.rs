//! The call that a thread was in when all programs came to rest.

use abi::Errno;
use handover::parts::{self, Call, GoesOn, Polling, Sleeping, WordWait};

use crate::{
    kexec::programs::refused,
    process::{
        rest,
        signal::{Left, Like, Restart, Rested, Resume, Room, Timeouts},
    },
    time::Instant,
};

/// What a thread that `goes_on` like this does first under the next kernel.
/// `is_behind` says of a child whether its parent still waits for it, and
/// `has_ended` whether another timeout of a ring has ended since.
pub fn goes_on(
    goes_on: rest::GoesOn,
    is_behind: impl FnOnce(i32) -> bool,
    has_ended: impl FnOnce(Timeouts) -> bool,
) -> Result<GoesOn, Errno> {
    Ok(match goes_on {
        rest::GoesOn::ToUser(None) | rest::GoesOn::InCall(_) => GoesOn::InUserMode,
        rest::GoesOn::ToUser(Some(restart)) => GoesOn::InCall(call(restart, has_ended)?),
        // The child runs another program, or has ended.
        rest::GoesOn::WithChild(child) if !is_behind(child) => GoesOn::InUserMode,
        rest::GoesOn::WithChild(child) => GoesOn::BehindChild(child),
    })
}

fn call(restart: Restart, has_ended: impl FnOnce(Timeouts) -> bool) -> Result<Call, Errno> {
    let interrupted = |like| Call {
        like,
        is_interrupted: true,
        until: None,
        done: 0,
        part: 0,
        room: None,
        began: None,
    };
    Ok(match restart {
        Restart::Sys => interrupted(parts::Like::Restart),
        Restart::Always => interrupted(parts::Like::Always),
        Restart::NoHandler => interrupted(parts::Like::NoHandler),
        Restart::Resume(call) => interrupted(parts::Like::Resume(resume(call)?)),
        Restart::Never => interrupted(parts::Like::Never),
        Restart::Rested(Rested {
            like,
            left:
                Left {
                    until,
                    done,
                    part,
                    room,
                    began,
                    timeouts,
                },
        }) => {
            // The next kernel counts anew, so the call would wait for another.
            if timeouts.is_some_and(has_ended) {
                return Err(refused(&"a call whose io_uring had a timeout"));
            }
            Call {
                like: match like {
                    Like::Sys => parts::Like::Restart,
                    Like::Always => parts::Like::Always,
                    Like::NoHandler => parts::Like::NoHandler,
                    Like::Resume(call) => parts::Like::Resume(resume(call)?),
                    Like::Never => parts::Like::Never,
                },
                is_interrupted: false,
                until: until.map(Instant::as_nanos),
                done,
                part,
                room: room.map(|Room { name, control }| [name.into(), control]),
                began: began.map(Instant::as_nanos),
            }
        }
    })
}

pub fn resume(call: Resume) -> Result<parts::Resume, Errno> {
    Ok(match call {
        Resume::Sleep { until, remaining } => parts::Resume::Sleep(Sleeping {
            until: until.as_nanos(),
            remaining,
        }),
        Resume::CpuSleep { .. } => return Err(refused(&"a sleep on a clock of CPU time")),
        Resume::Poll { fds, count, until } => parts::Resume::Poll(Polling {
            files: fds,
            count,
            until: until.as_nanos(),
        }),
        Resume::Futex {
            address,
            is_private,
            expected,
            until,
        } => parts::Resume::Futex(WordWait {
            address,
            is_private,
            expected,
            until: until.as_nanos(),
        }),
    })
}
