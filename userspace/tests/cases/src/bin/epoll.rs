//! epoll on pipes: level- and edge-triggered readiness, one-shot re-arming,
//! a closed descriptor leaving the set, nested epolls, and a wakeup from
//! another process among many idle descriptors.

use cases::ev::{self, *};
use cases::{fail, sys};

fn main() {
    level_triggered();
    edge_triggered();
    one_shot();
    closed_descriptor();
    nested();
    nested_too_deep();
    hangup();
    refused();
    wakeup_among_idle();
}

fn epoll() -> i32 {
    // SAFETY: plain call.
    must(
        unsafe { epoll_create1(O_CLOEXEC) } as isize,
        "epoll_create1",
    ) as i32
}

fn expect(epfd: i32, timeout: i32, want: &[(u32, u64)], what: &str) {
    let got = epoll_events(epfd, timeout);
    if got != want {
        fail(format!(
            "{what}: epoll_wait gave {got:x?}, expected {want:x?}"
        ));
    }
}

fn level_triggered() {
    let ep = epoll();
    let (r, w) = sys::pipe_pair();
    epoll_add(ep, r, EPOLLIN, 7);
    expect(ep, 0, &[], "level: empty pipe");
    write_bytes(w, b"ab");
    expect(ep, 0, &[(EPOLLIN, 7)], "level: after a write");
    expect(ep, 0, &[(EPOLLIN, 7)], "level: still unread");
    let mut buf = [0u8; 2];
    read_bytes(r, &mut buf);
    expect(ep, 0, &[], "level: drained");
}

fn edge_triggered() {
    let ep = epoll();
    let (r, w) = sys::pipe_pair();
    epoll_add(ep, r, EPOLLIN | EPOLLET, 1);
    write_bytes(w, b"a");
    expect(ep, 0, &[(EPOLLIN, 1)], "edge: first write");
    expect(ep, 0, &[], "edge: no new edge");
    write_bytes(w, b"b");
    expect(ep, 0, &[(EPOLLIN, 1)], "edge: second write");
}

fn one_shot() {
    let ep = epoll();
    let (r, w) = sys::pipe_pair();
    epoll_add(ep, r, EPOLLIN | EPOLLONESHOT, 2);
    write_bytes(w, b"a");
    expect(ep, 0, &[(EPOLLIN, 2)], "oneshot: first");
    write_bytes(w, b"b");
    expect(ep, 0, &[], "oneshot: disarmed");
    let mut event = EpollEvent {
        events: EPOLLIN | EPOLLONESHOT,
        data: 3,
    };
    // SAFETY: `event` is a valid epoll_event.
    must(
        unsafe { epoll_ctl(ep, EPOLL_CTL_MOD, r, &mut event) } as isize,
        "EPOLL_CTL_MOD",
    );
    expect(ep, 0, &[(EPOLLIN, 3)], "oneshot: re-armed");
}

fn closed_descriptor() {
    let ep = epoll();
    let (r, w) = sys::pipe_pair();
    epoll_add(ep, r, EPOLLIN, 4);
    write_bytes(w, b"a");
    // SAFETY: closes a descriptor this test owns.
    unsafe { ev::close(r) };
    expect(ep, 0, &[], "closed: the read end left the set");
    // The descriptor number is free again, and a new file there is a new
    // interest.
    let (r2, w2) = sys::pipe_pair();
    if r2 != r {
        fail(format!("the next pipe got descriptor {r2}, not {r}"));
    }
    epoll_add(ep, r2, EPOLLIN, 5);
    write_bytes(w2, b"b");
    expect(
        ep,
        0,
        &[(EPOLLIN, 5)],
        "closed: the new file at the same number",
    );
    let mut event = EpollEvent::default();
    // SAFETY: `event` is a valid epoll_event.
    must(
        unsafe { epoll_ctl(ep, EPOLL_CTL_DEL, r2, &mut event) } as isize,
        "EPOLL_CTL_DEL",
    );
    expect(ep, 0, &[], "closed: deleted");
    // SAFETY: as above.
    must_fail(
        unsafe { epoll_ctl(ep, EPOLL_CTL_DEL, r2, &mut event) } as isize,
        ENOENT,
        "a second EPOLL_CTL_DEL",
    );
}

fn nested() {
    let outer = epoll();
    let inner = epoll();
    let (r, w) = sys::pipe_pair();
    epoll_add(inner, r, EPOLLIN, 10);
    epoll_add(outer, inner, EPOLLIN, 20);
    expect(outer, 0, &[], "nested: idle");
    write_bytes(w, b"a");
    expect(
        outer,
        0,
        &[(EPOLLIN, 20)],
        "nested: outer sees the inner epoll",
    );
    expect(inner, 0, &[(EPOLLIN, 10)], "nested: inner sees the pipe");
    let mut event = EpollEvent {
        events: EPOLLIN,
        data: 0,
    };
    // SAFETY: `event` is a valid epoll_event.
    must_fail(
        unsafe { epoll_ctl(inner, EPOLL_CTL_ADD, outer, &mut event) } as isize,
        ELOOP,
        "adding the outer epoll to the inner one",
    );
    // SAFETY: as above.
    must_fail(
        unsafe { epoll_ctl(outer, EPOLL_CTL_ADD, outer, &mut event) } as isize,
        EINVAL,
        "adding an epoll to itself",
    );
}

/// Five epolls may be in one another, whichever goes in first.
fn nested_too_deep() {
    let chain: Vec<i32> = (0..6).map(|_| epoll()).collect();
    let links: Vec<(i32, i32)> = chain.windows(2).map(|pair| (pair[0], pair[1])).collect();
    let mut event = EpollEvent {
        events: EPOLLIN,
        data: 0,
    };
    let inward = links.clone();
    let outward: Vec<(i32, i32)> = links.iter().rev().copied().collect();
    let to_the_middle = [0, 1, 4, 3, 2].map(|link| links[link]).to_vec();
    for order in [inward, outward, to_the_middle] {
        let (last, first) = order.split_last().unwrap_or_else(|| fail("no links"));
        for &(outer, inner) in first {
            epoll_add(outer, inner, EPOLLIN, 0);
        }
        // SAFETY: `event` is a valid epoll_event.
        must_fail(
            unsafe { epoll_ctl(last.0, EPOLL_CTL_ADD, last.1, &mut event) } as isize,
            ELOOP,
            "a sixth epoll in one another",
        );
        for &(outer, inner) in first {
            // SAFETY: as above.
            must(
                unsafe { epoll_ctl(outer, EPOLL_CTL_DEL, inner, &mut event) } as isize,
                "EPOLL_CTL_DEL",
            );
        }
    }
}

fn hangup() {
    let ep = epoll();
    let (r, w) = sys::pipe_pair();
    epoll_add(ep, r, EPOLLIN, 30);
    // SAFETY: closes a descriptor this test owns.
    unsafe { ev::close(w) };
    expect(ep, 0, &[(EPOLLHUP, 30)], "hangup: the write end closed");
}

fn refused() {
    let ep = epoll();
    std::fs::write("/tmp/epoll-file", b"x").unwrap_or_else(|err| fail(err));
    // SAFETY: the path is NUL-terminated.
    let file = must(
        unsafe { ev::open(c"/tmp/epoll-file".as_ptr().cast(), 0) } as isize,
        "open",
    ) as i32;
    let mut event = EpollEvent {
        events: EPOLLIN,
        data: 0,
    };
    // SAFETY: `event` is a valid epoll_event.
    must_fail(
        unsafe { epoll_ctl(ep, EPOLL_CTL_ADD, file, &mut event) } as isize,
        EPERM,
        "adding a regular file",
    );
    let (r, _w) = sys::pipe_pair();
    epoll_add(ep, r, EPOLLIN, 0);
    // SAFETY: as above.
    must_fail(
        unsafe { epoll_ctl(ep, EPOLL_CTL_ADD, r, &mut event) } as isize,
        EEXIST,
        "adding a descriptor twice",
    );
    let _ = std::fs::remove_file("/tmp/epoll-file");
}

/// Four hundred idle pipes and one that another process writes to after the
/// wait began: the wait reports exactly that one.
fn wakeup_among_idle() {
    let ep = epoll();
    let mut idle = Vec::new();
    for i in 0..400u64 {
        let (r, w) = sys::pipe_pair();
        epoll_add(ep, r, EPOLLIN, 1000 + i);
        idle.push((r, w));
    }
    let (r, w) = sys::pipe_pair();
    epoll_add(ep, r, EPOLLIN, 99);
    let child = sys::spawn(|| {
        // SAFETY: plain call.
        unsafe { ev::usleep(50_000) };
        (write_bytes(w, b"!") != 1) as i32
    });
    expect(ep, 5000, &[(EPOLLIN, 99)], "a write from another process");
    if sys::exit_code(sys::wait(child)) != Some(0) {
        fail("the writer failed");
    }
}
