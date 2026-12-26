//! The contexts of `io_setup`.

use alloc::{sync::Arc, vec::Vec};

use abi::OpenFlags;
use handover::parts::Requests;
use vfs::{OpenFile, PollEvents};

use crate::{
    aio::{record::Waiting, Context},
    eventfd::EventFd,
    mm::user::KernelPages,
    syscall::aio::Poll,
    test::{check, TestResult},
};

/// A context of a user, with no requests.
fn context(user: u32, is_privileged: bool) -> Requests {
    Requests {
        space: 3,
        address: Some(0x7fff_e000_0000),
        ring: 5,
        tail: 17,
        wanted: 100,
        user,
        is_privileged,
        polls: Vec::new(),
    }
}

fn arrived(left: &Requests) -> Result<Arc<Context>, &'static str> {
    let ring = KernelPages::new_ring(1).ok_or("no memory")?;
    let context = Context::arrived(left, Arc::new(ring));
    context
        .map(Arc::new)
        .map_err(|_| "a context did not come back")
}

fn recorded(context: &Context) -> Result<Requests, &'static str> {
    let left = context.recorded(3, Some(0x7fff_e000_0000), 5, Vec::new());
    left.map_err(|_| "it was refused")
}

/// A context that arrived leaves what it was made of, for whichever user.
pub fn contexts_come_back() -> TestResult {
    for (user, is_privileged) in [(1000, false), (1000, true), (7, false)] {
        let given = context(user, is_privileged);
        let again = recorded(&*arrived(&given)?)?;
        check(again == given, "it came back as another one")?;
    }
    Ok(())
}

/// A file may be ready when the request that waits for it arrives. Nobody
/// announces that again, so whoever arrives has to look.
pub fn a_ready_file_ends_a_request() -> TestResult {
    let given = context(1000, false);
    for count in [0, 1] {
        let context = arrived(&given)?;
        let file = OpenFile::anonymous(EventFd::new(count, false), OpenFlags::O_RDWR);
        let file = file.map_err(|_| "no eventfd")?;
        let head = file.poll_head().ok_or("nobody can wait for it")?;
        let waiting = Waiting {
            file,
            block: 0x50_0040,
            data: 7,
            events: PollEvents::IN.0,
            signal: None,
            // As of a thread that has ended.
            owner: None,
        };
        let poll = Poll::arrived(&context, waiting, head).ok_or("no request")?;
        poll.go_on();
        if count == 1 {
            check(recorded(&context)?.tail == given.tail + 1, "no event")?;
        }
        let waits = context.cancel(0x50_0040);
        check(waits == (count == 0), "it waits for another state")?;
    }
    Ok(())
}
