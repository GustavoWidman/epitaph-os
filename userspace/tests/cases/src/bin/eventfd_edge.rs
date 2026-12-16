//! Writing zero to a nonempty counter wakes an edge-triggered reader.

use cases::ev::{epoll_add, epoll_events, write_bytes, EPOLLET, EPOLLIN};
use cases::identity::{expect, must};
use cases::raw::{call, Sys};

fn main() {
    let epoll = must(call(Sys::epoll_create1, [0]), "epoll") as i32;
    let counter = must(call(Sys::eventfd2, [1, 0]), "eventfd") as i32;
    epoll_add(epoll, counter, EPOLLIN | EPOLLET, 1);
    expect(epoll_events(epoll, 0), vec![(EPOLLIN, 1)], "first edge");
    expect(epoll_events(epoll, 0), vec![], "still readable");
    expect(write_bytes(counter, &0u64.to_ne_bytes()), 8, "write zero");
    expect(
        epoll_events(epoll, 0),
        vec![(EPOLLIN, 1)],
        "write to a readable counter",
    );
}
