//! Unix socket costs with a concurrent drain and with a ready queue.
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::ptr;
use std::thread;
use std::time::Instant;

const BATCH: usize = 32;
const RUNS: usize = 1001;
const DATA: [u8; 100] = [0x5a; 100];

fn report(name: &str, mut samples: Vec<u128>, calls: usize) {
    samples.sort_unstable();
    let ns = samples[RUNS / 2] as f64 / calls as f64;
    let mut console = OpenOptions::new().write(true).open("/dev/console").unwrap();
    writeln!(console, "\nbench {name} {ns:.2} ns").unwrap();
}

// Keep the receiver running throughout each timed burst.
fn drained(name: &str, mut send: impl FnMut(), mut receive: impl FnMut() + Send) {
    thread::scope(|s| {
        s.spawn(move || {
            for _ in 0..RUNS * BATCH {
                receive();
            }
        });
        let mut times = Vec::with_capacity(RUNS);
        for _ in 0..RUNS {
            let start = Instant::now();
            for _ in 0..BATCH {
                send();
            }
            times.push(start.elapsed().as_nanos());
        }
        report(name, times, BATCH);
    });
}

fn send(socket: &UnixDatagram, data: &[u8]) {
    // Use send explicitly. A datagram writer can also use write.
    // SAFETY: the borrowed descriptor and bytes live through the call.
    let n = unsafe { libc::send(socket.as_raw_fd(), data.as_ptr().cast(), data.len(), 0) };
    assert_eq!(n, data.len() as isize);
}

fn traffic() {
    let path = format!("/run/unix-ipc-{}", std::process::id());
    let rx = UnixDatagram::bind(&path).unwrap();
    let tx = UnixDatagram::unbound().unwrap();
    let mut buf = [0; DATA.len()];
    let mut drain = || {
        assert_eq!(rx.recv(&mut buf).unwrap(), DATA.len());
        assert_eq!(buf, DATA);
    };
    drained(
        "sendto.path",
        || assert_eq!(tx.send_to(&DATA, &path).unwrap(), DATA.len()),
        &mut drain,
    );
    tx.connect(&path).unwrap();
    drained("send.connected", || send(&tx, &DATA), drain);
    std::fs::remove_file(path).unwrap();

    let (writer, mut reader) = UnixStream::pair().unwrap();
    drained(
        "stream.write",
        || {
            // SAFETY: the descriptor is live and DATA holds the full write.
            let n = unsafe { libc::write(writer.as_raw_fd(), DATA.as_ptr().cast(), DATA.len()) };
            assert_eq!(n, DATA.len() as isize);
        },
        || {
            reader.read_exact(&mut buf).unwrap();
            assert_eq!(buf, DATA);
        },
    );

    let (a, b) = UnixDatagram::pair().unwrap();
    drained(
        "dgram.roundtrip",
        || {
            send(&a, &DATA);
            assert_eq!(a.recv(&mut buf).unwrap(), DATA.len());
            assert_eq!(buf, DATA);
        },
        || {
            let mut echo = [0; DATA.len()];
            assert_eq!(b.recv(&mut echo).unwrap(), DATA.len());
            send(&b, &echo);
        },
    );
}

// Fill and drain a queue in one thread. Neither side waits for the other.
// For mmsg the entire batch takes one call in each direction.
fn queued(names: [&str; 2], calls: usize, mut send: impl FnMut(), mut recv: impl FnMut()) {
    let mut sent = Vec::with_capacity(RUNS);
    let mut received = Vec::with_capacity(RUNS);
    for _ in 0..RUNS {
        let start = Instant::now();
        for _ in 0..calls {
            send();
        }
        sent.push(start.elapsed().as_nanos());
        let start = Instant::now();
        for _ in 0..calls {
            recv();
        }
        received.push(start.elapsed().as_nanos());
    }
    report(names[0], sent, calls);
    report(names[1], received, calls);
}

fn packets() {
    let (tx, rx) = UnixDatagram::pair().unwrap();
    let mut buf = [0; DATA.len()];
    queued(
        ["dgram.send", "dgram.recv"],
        BATCH,
        || send(&tx, &DATA),
        || assert_eq!(rx.recv(&mut buf).unwrap(), DATA.len()),
    );
    assert_eq!(buf, DATA);

    let mut fds = [-1; 2];
    // SAFETY: socketpair writes two descriptors. On success we own both.
    let [tx, rx] = unsafe {
        assert_eq!(
            libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0, fds.as_mut_ptr()),
            0
        );
        fds.map(|fd| OwnedFd::from_raw_fd(fd))
    };
    let mut buf = [0; DATA.len()];
    queued(
        ["seqpacket.send", "seqpacket.recv"],
        BATCH,
        || {
            // SAFETY: DATA covers the send and the descriptor stays open.
            let n = unsafe { libc::send(tx.as_raw_fd(), DATA.as_ptr().cast(), DATA.len(), 0) };
            assert_eq!(n, DATA.len() as isize);
        },
        || {
            // SAFETY: buf covers the receive and the descriptor stays open.
            let n = unsafe { libc::recv(rx.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            assert_eq!(n, DATA.len() as isize);
        },
    );
    assert_eq!(buf, DATA);
}

fn controls() {
    let (tx, rx) = UnixDatagram::pair().unwrap();
    let one = 1i32;
    let mut data = DATA;
    let mut buf = [0u8; DATA.len()];
    let mut out = [0usize; 4];
    let mut input = [0usize; 16];
    // SAFETY: both headers and their iovecs and aligned control buffers
    // stay in place until the last call. The send has room for one ucred.
    unsafe {
        for opt in [libc::SO_PASSCRED, libc::SO_TIMESTAMP] {
            assert_eq!(
                libc::setsockopt(
                    rx.as_raw_fd(),
                    libc::SOL_SOCKET,
                    opt,
                    ptr::from_ref(&one).cast(),
                    4
                ),
                0
            );
        }
        let cred = libc::ucred {
            pid: libc::getpid(),
            uid: libc::getuid(),
            gid: libc::getgid(),
        };
        let mut src = libc::iovec {
            iov_base: data.as_mut_ptr().cast(),
            iov_len: data.len(),
        };
        let mut dst = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut send: libc::msghdr = std::mem::zeroed();
        send.msg_iov = &mut src;
        send.msg_iovlen = 1;
        send.msg_control = out.as_mut_ptr().cast();
        send.msg_controllen = libc::CMSG_SPACE(size_of::<libc::ucred>() as _) as _;
        assert!(send.msg_controllen as usize <= size_of_val(&out));
        let cmsg = libc::CMSG_FIRSTHDR(&send);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_CREDENTIALS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<libc::ucred>() as _) as _;
        libc::CMSG_DATA(cmsg).cast::<libc::ucred>().write(cred);
        let mut recv: libc::msghdr = std::mem::zeroed();
        recv.msg_iov = &mut dst;
        recv.msg_iovlen = 1;
        recv.msg_control = input.as_mut_ptr().cast();
        queued(
            ["sendmsg.cred", "recvmsg.cred-time"],
            BATCH,
            || assert_eq!(libc::sendmsg(tx.as_raw_fd(), &send, 0), DATA.len() as isize),
            || {
                recv.msg_controllen = size_of_val(&input) as _;
                assert_eq!(
                    libc::recvmsg(rx.as_raw_fd(), &mut recv, 0),
                    DATA.len() as isize
                );
                assert_eq!(recv.msg_flags, 0);
            },
        );
        assert_eq!(buf, DATA);
        let mut sender = false;
        let mut stamp = false;
        let mut c = libc::CMSG_FIRSTHDR(&recv);
        while !c.is_null() {
            assert_eq!((*c).cmsg_level, libc::SOL_SOCKET);
            match (*c).cmsg_type {
                libc::SCM_CREDENTIALS => {
                    assert_eq!(
                        (*c).cmsg_len,
                        libc::CMSG_LEN(size_of::<libc::ucred>() as _) as _
                    );
                    let seen = libc::CMSG_DATA(c).cast::<libc::ucred>().read();
                    assert_eq!(
                        (seen.pid, seen.uid, seen.gid),
                        (cred.pid, cred.uid, cred.gid)
                    );
                    sender = true;
                }
                libc::SCM_TIMESTAMP => {
                    assert_eq!(
                        (*c).cmsg_len,
                        libc::CMSG_LEN(size_of::<libc::timeval>() as _) as _
                    );
                    stamp = true;
                }
                _ => panic!("unexpected control"),
            }
            c = libc::CMSG_NXTHDR(&recv, c);
        }
        assert!(sender && stamp);
    }
}

fn many() {
    let (tx, rx) = UnixDatagram::pair().unwrap();
    let mut data = [DATA; BATCH];
    let mut buf = [[0u8; DATA.len()]; BATCH];
    let vectors = |bytes: &mut [[u8; DATA.len()]; BATCH]| {
        bytes.each_mut().map(|b| libc::iovec {
            iov_base: b.as_mut_ptr().cast(),
            iov_len: b.len(),
        })
    };
    let mut src = vectors(&mut data);
    let mut dst = vectors(&mut buf);
    let messages = |vectors: &mut [libc::iovec; BATCH]| {
        vectors.each_mut().map(|v| {
            // SAFETY: zero denotes absent optional fields and flags.
            let mut entry: libc::mmsghdr = unsafe { std::mem::zeroed() };
            entry.msg_hdr.msg_iov = v;
            entry.msg_hdr.msg_iovlen = 1;
            entry
        })
    };
    let mut send = messages(&mut src);
    let mut recv = messages(&mut dst);
    // Call the kernel directly. A library wrapper may implement sendmmsg
    // by issuing one sendmsg per entry.
    // SAFETY: the headers, vectors and separate payload arrays stay live.
    unsafe {
        queued(
            ["sendmmsg.32", "recvmmsg.32"],
            1,
            || {
                assert_eq!(
                    libc::syscall(
                        libc::SYS_sendmmsg,
                        tx.as_raw_fd(),
                        send.as_mut_ptr(),
                        BATCH,
                        0
                    ),
                    BATCH as libc::c_long
                )
            },
            || {
                assert_eq!(
                    libc::syscall(
                        libc::SYS_recvmmsg,
                        rx.as_raw_fd(),
                        recv.as_mut_ptr(),
                        BATCH,
                        0,
                        ptr::null_mut::<libc::timespec>()
                    ),
                    BATCH as libc::c_long
                )
            },
        );
    }
    for entry in send.iter().chain(&recv) {
        assert_eq!(entry.msg_len as usize, DATA.len());
    }
    assert_eq!(buf, data);
}

fn main() {
    traffic();
    packets();
    controls();
    many();
}
