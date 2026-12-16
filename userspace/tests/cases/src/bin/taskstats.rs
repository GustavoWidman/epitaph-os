//! A thread's TASKSTATS record counts the bytes it writes, even to a device.
use cases::netlink::{open_of, receive, Request};
use std::{fs::File, io::Write};

fn main() {
    let sock = open_of(16, 0);
    Request::new(0x10, 0, 1, &[3, 1, 0, 0])
        .attr(2, b"TASKSTATS\0")
        .send(&sock);
    let family = receive(&sock)[0].attr(4, 1).unwrap();
    let id = u16::from_ne_bytes(family.try_into().unwrap());
    let written = |seq| {
        let pid = std::process::id().to_ne_bytes();
        Request::new(id, 0, seq, &[1, 1, 0, 0])
            .attr(1, &pid)
            .send(&sock);
        let mut reply = receive(&sock).remove(0);
        assert_eq!(reply.kind, id);
        reply.body = reply.attr(4, 4).unwrap();
        assert_eq!(reply.attr(0, 1).unwrap(), pid);
        let stats = reply.attr(0, 3).unwrap();
        u64::from_ne_bytes(stats[224..232].try_into().unwrap())
    };
    let before = written(2);
    File::create("/dev/null")
        .unwrap()
        .write_all(&[42; 4096])
        .unwrap();
    assert!(written(3) >= before + 4096);
}
