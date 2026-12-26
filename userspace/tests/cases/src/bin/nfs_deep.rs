//! Requests to an NFS server from calls that are deep in the kernel's stack: a
//! buffer, a path or a program is in a file of the server and not in memory
//! yet, also below an overlay. Each has to leave a page of the stack. The server
//! is Linux on a machine beside.

use std::ffi::CString;
use std::fs::{self, File};
use std::io::Read;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::thread;

use cases::kernel_log::spares_its_stack;
use cases::namespaces::{must, umount};
use cases::nfs_beside::{mount, serve, serves, Beside, AT, SERVER};
use cases::overlays;
use cases::raw::{call, Sys};
use cases::sys;
use cases::uring::{Op, Ring, Sqe, Vector};

const PAGE: usize = 4096;

/// A file of the server for each case, as reading one page brings others.
struct Fresh {
    file: File,
    start: u64,
}

impl Fresh {
    fn new(name: &str) -> Fresh {
        let path = format!("{AT}/pages/{name}");
        let file = must(File::open(&path), &path);
        let args = [0, PAGE as u64, 1, 2, file.as_raw_fd() as u64, 0];
        let start = must(call(Sys::mmap, args), "mmap");
        Fresh { file, start }
    }

    fn bytes(&self) -> &'static [u8] {
        // SAFETY: it stays mapped until the program ends.
        unsafe { std::slice::from_raw_parts(self.start as *const u8, PAGE) }
    }
}

/// Runs `body` with a page that is not in memory in a process of its own.
fn case(name: &str, body: impl FnOnce(Fresh)) {
    println!("{name}");
    spares_its_stack(|| body(Fresh::new(name)));
}

fn wrote(fd: &impl AsRawFd, page: &Fresh, what: &str) {
    let args = [fd.as_raw_fd() as u64, page.start, PAGE as u64];
    assert_eq!(must(call(Sys::write, args), what), PAGE as u64, "{what}");
}

fn tcp(to: &TcpListener) -> (TcpStream, thread::JoinHandle<usize>) {
    let stream = must(TcpStream::connect(to.local_addr().unwrap()), "connect");
    let (mut other, _) = must(to.accept(), "accept");
    let reader = thread::spawn(move || {
        let mut all = Vec::new();
        other.read_to_end(&mut all).unwrap()
    });
    (stream, reader)
}

const NAMES: [&str; 27] = [
    "touch",
    "tmpfs",
    "overlay",
    "pipe",
    "unix",
    "dgram",
    "udp",
    "udp_far",
    "tcp",
    "tcp_far",
    "tcp6",
    "vmsplice",
    "vm_readv",
    "ring_file",
    "ring_tcp",
    "ring_read",
    "sendfile",
    "splice",
    "path",
    "exec",
    "script",
    "argument",
    "robust",
    "ring_over",
    "over_exec",
    "over_up",
    "over_read",
];

fn main() {
    if serves() {
        return serve();
    }
    let mut beside = Beside::find();
    beside.order("mkdir pages; cp /bin/busybox .; cp busybox over_exec");
    for name in NAMES {
        beside.order(&format!("yes {name} | head -c 4096 > pages/{name}"));
    }
    beside.order("printf '#!/tmp/nfs/busybox sh\nexit 0\n' > script; chmod 755 script over_exec; printf '/tmp/nfs/pages\\000' > pages/path; echo up > up; seq 100000 > sent; seq 100000 > split; seq 100000 > ring; seq 100000 > over");
    must(fs::create_dir_all(AT), AT);
    mount("/", "vers=4.2");
    for dir in ["/tmp/up", "/tmp/work", "/tmp/over"] {
        must(fs::create_dir_all(dir), dir);
    }
    let options = format!("lowerdir={AT},upperdir=/tmp/up,workdir=/tmp/work");
    must(overlays::mount("/tmp/over", &options), "overlay");
    cases();
    must(umount("/tmp/over", 0), "umount");
    must(umount(AT, 0), "umount");
}

fn cases() {
    case("touch", |page| assert_eq!(&page.bytes()[..5], b"touch"));
    case("tmpfs", |page| {
        let file = must(File::create("/tmp/tmpfs"), "create");
        wrote(&file, &page, "write to memory");
        assert!(must(fs::read("/tmp/tmpfs"), "read").starts_with(b"tmpfs"));
    });
    case("overlay", |page| {
        let file = must(File::create("/tmp/over/new"), "create");
        wrote(&file, &page, "write to an overlay");
    });
    case("pipe", |page| {
        let (from, to) = sys::pipe_pair();
        // SAFETY: nobody else has them.
        let (_from, to) = unsafe { (OwnedFd::from_raw_fd(from), OwnedFd::from_raw_fd(to)) };
        wrote(&to, &page, "write to a pipe");
    });
    case("unix", |page| {
        let (_from, to) = must(UnixStream::pair(), "socketpair");
        wrote(&to, &page, "write to a stream");
    });
    case("dgram", |page| {
        let (from, to) = must(UnixDatagram::pair(), "socketpair");
        must(to.send(page.bytes()), "send");
        let mut buffer = [0; PAGE];
        assert_eq!(must(from.recv(&mut buffer), "recv"), PAGE);
        assert!(buffer.starts_with(b"dgram"));
    });
    case("udp", |page| {
        let to = must(UdpSocket::bind("127.0.0.1:0"), "bind");
        let from = must(UdpSocket::bind("127.0.0.1:0"), "bind");
        must(
            from.send_to(page.bytes(), to.local_addr().unwrap()),
            "sendto",
        );
    });
    case("udp_far", |page| {
        let from = must(UdpSocket::bind("0.0.0.0:0"), "bind");
        must(from.send_to(page.bytes(), (SERVER, 9)), "sendto");
    });
    for (name, at) in [("tcp", "127.0.0.1:0"), ("tcp6", "[::1]:0")] {
        case(name, |page| {
            let Ok(listener) = TcpListener::bind(at) else {
                return println!("no {at}");
            };
            let (stream, reader) = tcp(&listener);
            wrote(&stream, &page, "write to a connection");
            drop(stream);
            assert_eq!(reader.join().unwrap(), PAGE);
        });
    }
    case("tcp_far", |page| {
        let stream = must(TcpStream::connect((SERVER, 2049)), "connect");
        wrote(&stream, &page, "write to a connection");
    });
    case("vmsplice", |page| {
        let (from, to) = sys::pipe_pair();
        let vector = Vector::of(page.bytes());
        let args = [to as u64, &raw const vector as u64, 1, 0];
        must(call(Sys::vmsplice, args), "vmsplice");
        let _ = from;
    });
    case("vm_readv", |page| {
        let mut buffer = vec![0u8; PAGE];
        let own = Vector::of(&buffer);
        let other = Vector::of(page.bytes());
        let pid = u64::from(std::process::id());
        let args = [pid, &raw const own as u64, 1, &raw const other as u64, 1, 0];
        must(call(Sys::process_vm_readv, args), "process_vm_readv");
        assert_eq!(&std::hint::black_box(&mut buffer)[..8], b"vm_readv");
    });
    case("ring_file", |page| {
        let ring = Ring::new(4);
        let file = must(File::create("/tmp/ring"), "create");
        let sqe = Sqe::new(Op::WRITE, 1).on(&file).at(page.start, PAGE as u32);
        assert_eq!(ring.run(sqe), PAGE as i32);
    });
    case("ring_tcp", |page| {
        let ring = Ring::new(4);
        let listener = must(TcpListener::bind("127.0.0.1:0"), "bind");
        let (stream, reader) = tcp(&listener);
        let sqe = Sqe::new(Op::SEND, 1)
            .on(&stream)
            .at(page.start, PAGE as u32);
        assert_eq!(ring.run(sqe), PAGE as i32);
        drop(stream);
        assert_eq!(reader.join().unwrap(), PAGE);
    });
    case("ring_read", |_| {
        let ring = Ring::new(4);
        let file = must(File::open(format!("{AT}/ring")), "open");
        let mut buffer = vec![0u8; PAGE];
        let sqe = Sqe::new(Op::READ, 1).on(&file).into(&mut buffer);
        assert_eq!(ring.run(sqe), PAGE as i32);
    });
    case("sendfile", |_| {
        let listener = must(TcpListener::bind("127.0.0.1:0"), "bind");
        let (stream, reader) = tcp(&listener);
        let file = must(File::open(format!("{AT}/sent")), "open");
        let args = [
            stream.as_raw_fd() as u64,
            file.as_raw_fd() as u64,
            0,
            1 << 20,
        ];
        assert!(must(call(Sys::sendfile, args), "sendfile") > 0);
        drop(stream);
        assert!(reader.join().unwrap() > 0);
    });
    case("splice", |_| {
        let (_from, to) = sys::pipe_pair();
        let file = must(File::open(format!("{AT}/split")), "open");
        let args = [file.as_raw_fd() as u64, 0, to as u64, 0, 1 << 14, 0];
        assert!(must(call(Sys::splice, args), "splice") > 0);
    });
    case("path", |page| {
        let mut stat = [0u8; 512];
        let at = -100i64 as u64;
        let args = [at, page.start, stat.as_mut_ptr() as u64, 0];
        must(call(Sys::newfstatat, args), "stat");
    });
    case("exec", |_| {
        let status = Command::new(format!("{AT}/busybox")).arg("true").status();
        assert!(must(status, "exec").success());
    });
    case("script", |_| {
        let status = Command::new(format!("{AT}/script")).status();
        assert!(must(status, "script").success());
    });
    case("argument", |page| {
        let path = CString::new("/bin/busybox").unwrap();
        let name = CString::new("true").unwrap();
        let args = [name.as_ptr() as u64, page.start, 0];
        // The page has no end of a text. What follows it may have one.
        let none = [0u64];
        let args = [
            path.as_ptr() as u64,
            args.as_ptr() as u64,
            none.as_ptr() as u64,
        ];
        assert!(call(Sys::execve, args).is_err());
    });
    case("robust", |page| {
        // SAFETY: the child ends without a look at the list.
        let pid = sys::spawn(|| {
            let args = [page.start, 24];
            must(call(Sys::set_robust_list, args), "set_robust_list");
            let _ = call(Sys::kill, [u64::from(std::process::id()), 9]);
            0
        });
        assert_eq!(sys::term_signal(sys::wait(pid)), Some(9));
    });
    case("ring_over", |page| {
        let ring = Ring::new(4);
        let file = must(File::create("/tmp/over/ringed"), "create");
        let sqe = Sqe::new(Op::WRITE, 1).on(&file).at(page.start, PAGE as u32);
        assert_eq!(ring.run(sqe), PAGE as i32);
    });
    case("over_exec", |_| {
        let mut program = Command::new("/tmp/over/over_exec");
        let status = program.arg0("busybox").arg("true").status();
        assert!(must(status, "exec").success());
    });
    case("over_up", |_| {
        let file = File::options().append(true).open("/tmp/over/up");
        must(file, "a lower file, to be written");
    });
    case("over_read", |page| {
        let _ = page.file;
        assert!(must(fs::read("/tmp/over/over"), "read").len() > 100_000);
    });
}
