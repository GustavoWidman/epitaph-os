//! Extending the signal mask makes signals already pending visible to epoll.

use cases::ev::{epoll_add, epoll_events, EPOLLET, EPOLLIN, O_NONBLOCK};
use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::sys::{SIGUSR1, SIGUSR2};

fn main() {
    cases::signals::block(&[SIGUSR1, SIGUSR2]);
    let set = |fd, mask: u64| {
        let args = [fd, &raw const mask as u64, 8, O_NONBLOCK as u64];
        must(call(Sys::signalfd4, args), "signalfd")
    };
    let first = 1 << (SIGUSR1 - 1);
    let fd = set(u64::MAX, first);
    let epoll = must(call(Sys::epoll_create1, [0]), "epoll") as i32;
    epoll_add(epoll, fd as i32, EPOLLIN | EPOLLET, fd);
    let pid = u64::from(std::process::id());
    must(call(Sys::kill, [pid, SIGUSR2 as u64]), "queue SIGUSR2");
    expect(epoll_events(epoll, 0), vec![], "outside the mask");
    expect(set(fd, first | (1 << (SIGUSR2 - 1))), fd, "update the mask");
    expect(
        epoll_events(epoll, 0),
        vec![(EPOLLIN, fd)],
        "a newly visible signal",
    );
    must(
        call(Sys::tgkill, [pid, pid, SIGUSR1 as u64]),
        "thread signal",
    );
    let mut records = [[0u32; 32]; 2];
    let size = size_of_val(&records) as u64;
    expect(
        call(Sys::read, [fd, records.as_mut_ptr() as u64, size]),
        Ok(size),
        "both records",
    );
    expect(
        records.map(|record| record[0] as i32),
        [SIGUSR1, SIGUSR2],
        "thread and process signals",
    );
    expect(epoll_events(epoll, 0), vec![], "drained");
}
