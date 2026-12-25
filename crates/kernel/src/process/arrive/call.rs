//! The call that a thread was in when the last kernel had all programs rest.

use handover::parts::{self, Call, Polling, Sleeping, WordWait};

use super::{wrong, Made};
use crate::{
    process::signal::{Left, Like, Restart, Rested, Resume, Room},
    time::Instant,
};

/// How `call` starts over.
pub fn restart(call: &Call) -> Made<Restart> {
    // Without `..`, as whoever adds a field has to see to it here.
    let Call {
        like,
        is_interrupted,
        until,
        done,
        part,
        room,
        began,
    } = call;
    if *is_interrupted {
        if (until, *done, *part, room, began) != (&None, 0, 0, &None, &None) {
            return Err(wrong("an interrupted call that has moved something"));
        }
        return Ok(match like {
            parts::Like::Restart => Restart::Sys,
            parts::Like::Always => Restart::Always,
            parts::Like::NoHandler => Restart::NoHandler,
            parts::Like::Resume(call) => Restart::Resume(resume(call)),
            parts::Like::Never => Restart::Never,
        });
    }
    let like = match like {
        parts::Like::Restart => Like::Sys,
        parts::Like::Always => Like::Always,
        parts::Like::NoHandler => Like::NoHandler,
        parts::Like::Resume(call) => Like::Resume(resume(call)),
        parts::Like::Never => Like::Never,
    };
    let room = room.map(|[name, control]| {
        let name = u32::try_from(name).map_err(|_| wrong("room for a name that is too long"))?;
        Ok(Room { name, control })
    });
    if *part > 0 && *done == 0 {
        return Err(wrong("a part of a message in a call without any"));
    }
    let left = Left {
        until: until.map(Instant::from_nanos),
        done: *done,
        part: *part,
        room: room.transpose()?,
        began: began.map(Instant::from_nanos),
        // Of a ring, which no thread has here.
        timeouts: None,
    };
    Ok(Restart::Rested(Rested { like, left }))
}

pub fn resume(call: &parts::Resume) -> Resume {
    match *call {
        parts::Resume::Sleep(Sleeping { until, remaining }) => Resume::Sleep {
            until: Instant::from_nanos(until),
            remaining,
        },
        parts::Resume::Poll(Polling {
            files,
            count,
            until,
        }) => Resume::Poll {
            fds: files,
            count,
            until: Instant::from_nanos(until),
        },
        parts::Resume::Futex(WordWait {
            address,
            is_private,
            expected,
            until,
        }) => Resume::Futex {
            address,
            is_private,
            expected,
            until: Instant::from_nanos(until),
        },
    }
}
