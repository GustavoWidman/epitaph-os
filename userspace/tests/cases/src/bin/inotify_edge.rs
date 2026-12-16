//! A merged event leaves the queue unchanged and gives no new edge.

use std::fs::File;

use cases::ev::{epoll_add, epoll_events, EPOLLET, EPOLLIN};
use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::watches::{Inotify, IN_OPEN};

fn main() {
    let path = "/tmp/inotify-edge";
    drop(must(File::create(path), "create"));
    let notify = Inotify::open();
    notify.add(path, IN_OPEN);
    let epoll = must(call(Sys::epoll_create1, [0]), "epoll") as i32;
    epoll_add(epoll, notify.fd, EPOLLIN | EPOLLET, 1);
    let open = || drop(must(File::open(path), "open"));
    open();
    expect(epoll_events(epoll, 0), vec![(EPOLLIN, 1)], "first open");
    open();
    expect(epoll_events(epoll, 0), vec![], "merged open");
    expect(notify.events().len(), 1, "one event");
    open();
    expect(epoll_events(epoll, 0), vec![(EPOLLIN, 1)], "after draining");
    must(std::fs::remove_file(path), "remove");
}
