//! Addresses that a call adds a length to and that then lie past the last one
//! are errors, as others outside the program's memory are.

use std::net::UdpSocket;
use std::sync::atomic::{AtomicU16, Ordering};

use cases::identity::{expect, must};
use cases::memory::{Region, MAP_PRIVATE};
use cases::net::MsgHdr;
use cases::raw::{call, Sys, EFAULT, EINVAL};
use cases::supervise::{clone3, CloneArgs};
use cases::uring::{register, BufferRing, Op, Ring, Sqe};

const ENOBUFS: i32 = 105;
const RECV_MULTISHOT: u16 = 1 << 1;

fn main() {
    for (stack, stack_size) in [(u64::MAX, 1), (1, u64::MAX), (1 << 63, 1 << 63)] {
        let args = CloneArgs {
            stack,
            stack_size,
            ..CloneArgs::fork()
        };
        let what = format!("a stack of {stack_size:#x} bytes at {stack:#x}");
        expect(clone3(&args, || 0).err(), Some(EINVAL), &what);
    }
    for size in [16, 128, 512, 4096] {
        for address in [u64::MAX, u64::MAX - 100] {
            let made = call(Sys::bpf, [0, address, size]);
            expect(made, Err(EFAULT), &format!("bpf with {size} bytes"));
        }
    }
    for below in [0, 15, 16, 31, 40, 4096] {
        receives(u64::MAX - below);
    }
}

/// Receives a datagram with its sender into a provided buffer at `address`.
fn receives(address: u64) {
    const GROUP: u16 = 3;
    let ring = Ring::new(8);
    let memory = Region::anonymous(1, MAP_PRIVATE);
    let about = BufferRing {
        ring_addr: memory.at as u64,
        ring_entries: 8,
        bgid: GROUP,
        ..BufferRing::default()
    };
    let about = &raw const about as u64;
    must(
        ring.register(register::PBUF_RING, about, 1),
        "a buffer ring",
    );
    // SAFETY: the first entry is in the ring, and not the kernel's yet. Its
    // last field is the tail.
    unsafe {
        memory.at.cast::<u64>().write_volatile(address);
        memory.at.add(8).cast::<u32>().write_volatile(128);
        memory.at.add(12).cast::<u16>().write_volatile(0);
        let tail = &*memory.at.add(14).cast::<AtomicU16>();
        tail.store(1, Ordering::Release);
    }
    let [a, b] = [0, 1].map(|_| must(UdpSocket::bind("127.0.0.1:0"), "bind"));
    must(a.connect(must(b.local_addr(), "an address")), "connect");
    let mut header = MsgHdr::new(std::ptr::null_mut(), None);
    header.iovlen = 0;
    header.namelen = 16;
    let receive = Sqe::new(Op::RECVMSG, 1)
        .on(&b)
        .ioprio(RECV_MULTISHOT)
        .at(&raw const header as u64, 1)
        .select(GROUP);
    ring.start(&[receive]);
    must(a.send(b"datagram"), "send");
    let got = ring.wait();
    // Linux does not take such a buffer out of the ring at all.
    let refused = [-EFAULT, -ENOBUFS].contains(&got.res);
    expect(
        refused,
        true,
        &format!("a buffer at {address:#x}: {}", got.res),
    );
    expect(got.has_more(), false, "more of it");
}
