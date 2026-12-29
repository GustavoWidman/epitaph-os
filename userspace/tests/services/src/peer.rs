//! The two ends the `services` boot needs of a service that the manager
//! hands sockets and files to:
//!
//! - `peer answer` serves the sockets it was started with. To each connection
//!   it says how many there are and what they are called.
//! - `peer room` tells one connection to the first of its sockets how large
//!   the receive and the send buffer of each are.
//! - `peer told` tells one connection to the first of its sockets, for each of
//!   them, whether a message comes with the credentials of its sender and
//!   whether it comes with where it was sent.
//! - `peer ask <address> [text]` connects to a TCP address or, for one that
//!   starts with `/`, a Unix socket, sends the text, and prints the answer.
//! - `peer keep` counts its starts in a file that the manager holds for it
//!   from one to the next.
//! - `peer look <path>` looks for the path until it is ended, and says so
//!   each time it may not.
//! - `peer stack <pid> <size>` lets the stack of a process grow to so many
//!   bytes.
//! - `peer bus <unit> <masked>` drives the manager over its private socket.

mod bus;
mod crowd;
mod turnover;
mod varlink;
mod writer;

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{Shutdown, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::process::{Command, ExitCode};
use std::ptr::null_mut;
use std::time::Duration;

/// The first descriptor the manager passes.
const FIRST: RawFd = 3;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["bus", unit, masked] => bus::run(unit, masked),
        ["bus", "transient"] => bus::transient(false),
        ["bus", "transient-slice"] => bus::transient(true),
        ["bus", mode @ ("scope" | "scope-pidfd" | "attach")] => bus::scope(mode),
        ["bus", "set-properties"] => bus::set_properties(),
        ["bus", "answered", target, slice] => bus::answered(target, slice),
        ["bus", "denied"] => bus::denied(),
        ["varlink", "subscribe", log_path] => varlink::subscribe(log_path),
        ["varlink", "denied"] => varlink::denied(),
        ["tag"] => tag(0, io::stdout()),
        ["listen-tag"] => next(FIRST).and_then(|mut stream| {
            tag(FIRST, &mut stream)?;
            stream.write_all(b" ")?;
            tag(FIRST + 1, stream)
        }),
        ["send"] => std::net::UdpSocket::bind("127.0.0.1:0")
            .and_then(|s| s.send_to(b"x", "127.0.0.1:7020"))
            .map(drop),
        ["udp", ip] => udp(ip),
        ["cap"] => cap(),
        ["answer"] => answer(),
        ["room"] => room(),
        ["told"] => told(),
        ["ask", address] => ask(address, ""),
        ["ask", address, text] => ask(address, text),
        ["journal"] => journal(),
        ["writer"] => writer::run(),
        ["passed"] => writer::passed(),
        ["barrier"] => writer::barrier(),
        ["open-files", pid, count] => {
            writer::open_files(pid.parse().unwrap(), count.parse().unwrap())
        }
        ["stack", pid, size] => stack(pid.parse().unwrap(), size.parse().unwrap()),
        ["sync", rounds, burst] => writer::sync(rounds.parse().unwrap(), burst.parse().unwrap()),
        ["lines", count, longest] => writer::lines(count.parse().unwrap(), longest),
        ["lost"] => writer::lost(),
        ["journal-permissions"] => writer::journal_parameters(false),
        ["journal-slots"] => writer::user_slots(),
        ["udev"] => udev(),
        ["shared"] => shared(),
        ["keep"] => keep(),
        ["crowd"] => crowd::crowd(),
        ["hold", path, count] => crowd::hold(path, count),
        ["flood"] => crowd::flood(),
        ["notify"] => crowd::notify(),
        ["last"] => crowd::last(),
        ["asks"] => crowd::asks(),
        ["turnover", kind, rounds] => turnover::run(kind, rounds),
        ["store", who] => crowd::store(who),
        ["look", path] => look(path),
        _ => Err(io::Error::other(
            "usage: peer answer | room | ask | keep | bus",
        )),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("peer: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Watch one record while PID 1 processes an atomic replacement of another.
fn udev() -> io::Result<()> {
    use cases::watches::{Inotify, IN_OPEN};
    let watch = Inotify::open();
    watch.add("n999", IN_OPEN);
    std::fs::write(".new", "G:systemd\nE:SYSTEMD_ALIAS=/dev/second\n")?;
    std::fs::rename(".new", "n1")?;
    loop {
        let state = Command::new("systemctl")
            .args(["is-active", "dev-second.device"])
            .output()?;
        if state.status.success() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(watch.events().is_empty(), "an unrelated device was reread");
    Ok(())
}

/// A partial line on each side of a credentials change, including at EOF.
fn shared() -> io::Result<()> {
    use std::os::unix::process::CommandExt;
    let mut out = io::stdout().lock();
    out.write_all(b"before")?;
    out.flush()?;
    let status = Command::new("/bin/sh")
        .args(["-c", "printf middle"])
        .gid(1000)
        .uid(1000)
        .status()?;
    if !status.success() {
        return Err(io::Error::other("shared stream child failed"));
    }
    out.write_all(b"after")?;
    out.flush()
}

/// Several turns of records in a single datagram. The final message is
/// binary. Of a packet with an incomplete field the fields before it count.
fn journal() -> io::Result<()> {
    let socket = UnixDatagram::unbound()?;
    socket.connect("/run/systemd/journal/socket")?;
    socket.send(b"SYSLOG_IDENTIFIER=records\nMESSAGE=incomplete\nBAD\n\x01")?;
    let mut data = b"SYSLOG_IDENTIFIER=records\nOTHER=a\nOTHER=b\n\n".repeat(130);
    data.extend(b"SYSLOG_IDENTIFIER=records\n_UID=0\n_PID=1\nUNIT=talk.service\nMESSAGE\n");
    data.extend(4u64.to_le_bytes());
    data.extend(b"a\n\0b\n");
    socket.send(&data)?;
    Ok(())
}

/// The names of the descriptors this process was started with, in order.
fn passed() -> io::Result<Vec<String>> {
    let variable = |name: &str| std::env::var(name).map_err(io::Error::other);
    if variable("LISTEN_PID")? != std::process::id().to_string() {
        return Err(io::Error::other("LISTEN_PID names another process"));
    }
    let names: Vec<String> = variable("LISTEN_FDNAMES")?
        .split(':')
        .map(str::to_string)
        .collect();
    match variable("LISTEN_FDS")? == names.len().to_string() {
        true => Ok(names),
        false => Err(io::Error::other("LISTEN_FDS is not the number of names")),
    }
}

fn answer() -> io::Result<()> {
    let names = passed()?;
    let text = format!("{} {}\n", names.len(), names.join(" "));
    let threads: Vec<_> = (FIRST..)
        .take(names.len())
        .map(|fd| {
            let text = text.clone();
            std::thread::spawn(move || -> io::Result<()> {
                loop {
                    next(fd)?.write_all(text.as_bytes())?;
                }
            })
        })
        .collect();
    for thread in threads {
        thread
            .join()
            .map_err(|_| io::Error::other("a thread panicked"))??;
    }
    Ok(())
}

/// The next connection to the socket `fd`.
fn next(fd: RawFd) -> io::Result<File> {
    // Not through the types of `std`, each of which wants the one kind of
    // address.
    // SAFETY: no address is asked for, and the descriptor returned is new.
    match unsafe { accept(fd, null_mut(), null_mut()) } {
        ..0 => Err(io::Error::last_os_error()),
        fd => Ok(unsafe { File::from_raw_fd(fd) }),
    }
}

fn option(fd: RawFd, level: i32, option: i32) -> io::Result<i32> {
    let (mut value, mut length) = (0_i32, size_of::<i32>() as u32);
    // SAFETY: the kernel writes at most `length` bytes to `value`.
    match unsafe { getsockopt(fd, level, option, &mut value, &mut length) } {
        ..0 => Err(io::Error::last_os_error()),
        _ => Ok(value),
    }
}

fn told() -> io::Result<()> {
    let sockets = FIRST..FIRST + passed()?.len() as RawFd;
    let mut connection = next(FIRST)?;
    for fd in sockets {
        let sender = || option(fd, SOL_SOCKET, SO_PASSCRED);
        let (sender, place) = match option(fd, SOL_SOCKET, SO_DOMAIN)? {
            AF_INET => (0, option(fd, IPPROTO_IP, IP_PKTINFO)?),
            AF_INET6 => (0, option(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO)?),
            AF_NETLINK => (sender()?, option(fd, SOL_NETLINK, NETLINK_PKTINFO)?),
            _ => (sender()?, 0),
        };
        writeln!(connection, "{sender}{place}")?;
    }
    Ok(())
}

fn room() -> io::Result<()> {
    let sockets = FIRST..FIRST + passed()?.len() as RawFd;
    let mut connection = next(FIRST)?;
    for fd in sockets {
        writeln!(
            connection,
            "{} {}",
            option(fd, SOL_SOCKET, SO_RCVBUF)?,
            option(fd, SOL_SOCKET, SO_SNDBUF)?
        )?;
    }
    Ok(())
}

fn ask(address: &str, text: &str) -> io::Result<()> {
    let mut answer = Vec::new();
    if address.starts_with('/') {
        let mut stream = UnixStream::connect(address)?;
        stream.write_all(text.as_bytes())?;
        stream.shutdown(Shutdown::Write)?;
        stream.read_to_end(&mut answer)?;
    } else {
        let mut stream = TcpStream::connect(address)?;
        stream.write_all(text.as_bytes())?;
        stream.shutdown(Shutdown::Write)?;
        stream.read_to_end(&mut answer)?;
    }
    io::stdout().write_all(&answer)
}

extern "C" {
    fn fgetxattr(fd: i32, name: *const std::ffi::c_char, value: *mut u8, len: usize) -> isize;
    fn accept(fd: RawFd, address: *mut u8, length: *mut u32) -> RawFd;
    fn getsockopt(fd: RawFd, level: i32, option: i32, value: *mut i32, length: *mut u32) -> i32;
    fn sendmsg(fd: i32, message: *const Message, flags: i32) -> isize;
}

#[repr(C)]
struct Part {
    base: *const u8,
    len: usize,
}

/// `struct msghdr` of a 64-bit Linux.
#[repr(C)]
struct Message {
    name: *const u8,
    name_len: u32,
    parts: *const Part,
    parts_len: usize,
    control: *const Control,
    control_len: usize,
    flags: i32,
}

/// A control message with one descriptor.
#[repr(C)]
struct Control {
    len: usize,
    level: i32,
    kind: i32,
    fd: RawFd,
}

const SOL_SOCKET: i32 = 1;
const SO_SNDBUF: i32 = 7;
const SO_RCVBUF: i32 = 8;
const SO_PASSCRED: i32 = 16;
const SO_DOMAIN: i32 = 39;
const AF_INET: i32 = 2;
const AF_INET6: i32 = 10;
const AF_NETLINK: i32 = 16;
const IPPROTO_IP: i32 = 0;
const IPPROTO_IPV6: i32 = 41;
const SOL_NETLINK: i32 = 270;
const IP_PKTINFO: i32 = 8;
const IPV6_RECVPKTINFO: i32 = 49;
const NETLINK_PKTINFO: i32 = 3;
const SCM_RIGHTS: i32 = 1;

/// Sends `text` to the manager, with the descriptor `fd`.
fn notify(text: &str, fd: RawFd) -> io::Result<()> {
    let socket = UnixDatagram::unbound()?;
    let address = std::env::var_os("NOTIFY_SOCKET").unwrap_or_default();
    socket.connect(address)?;
    send_fd(&socket, text.as_bytes(), fd)
}

fn send_fd(socket: &impl AsRawFd, bytes: &[u8], fd: RawFd) -> io::Result<()> {
    let part = Part {
        base: bytes.as_ptr(),
        len: bytes.len(),
    };
    let control = Control {
        len: std::mem::offset_of!(Control, fd) + size_of::<RawFd>(),
        level: SOL_SOCKET,
        kind: SCM_RIGHTS,
        fd,
    };
    let message = Message {
        name: std::ptr::null(),
        name_len: 0,
        parts: &part,
        parts_len: 1,
        control: &control,
        control_len: size_of::<Control>(),
        flags: 0,
    };
    // SAFETY: everything `message` points to outlives the call.
    match unsafe { sendmsg(socket.as_raw_fd(), &message, 0) } {
        ..0 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

fn stack(pid: u64, size: u64) -> io::Result<()> {
    const RLIMIT_STACK: u64 = 3;
    let limits = [size, u64::MAX];
    let args = [pid, RLIMIT_STACK, limits.as_ptr() as u64, 0];
    let set = cases::raw::call(cases::raw::Sys::prlimit64, args);
    set.map(drop).map_err(io::Error::from_raw_os_error)
}

fn look(path: &str) -> io::Result<()> {
    println!("looks");
    loop {
        match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => println!("{error}"),
            _ => {}
        }
    }
}

fn keep() -> io::Result<()> {
    let kept = std::env::var_os("LISTEN_FDS").is_some();
    let mut file = match kept {
        true if passed()? == ["count"] => {
            // SAFETY: the manager passed it, and nothing else owns it.
            unsafe { File::from_raw_fd(FIRST) }
        }
        true => return Err(io::Error::other("other names than the one given")),
        false => {
            let path = format!("/tmp/count.{}", std::process::id());
            let file = File::options()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)?;
            // Only who has it open finds it again.
            std::fs::remove_file(&path)?;
            file
        }
    };
    let mut text = String::new();
    file.seek(SeekFrom::Start(0))?;
    file.read_to_string(&mut text)?;
    let count = text.trim().parse().unwrap_or(0) + 1;
    file.seek(SeekFrom::Start(0))?;
    write!(file, "{count}")?;
    if std::env::var("FDSTORE").as_deref() != Ok("2") {
        return Err(io::Error::other("FDSTORE is not the size of the store"));
    }
    // The manager keeps one descriptor of a file, however often it gets it.
    for _ in 0..2 {
        notify("FDSTORE=1\nFDNAME=count", file.as_raw_fd())?;
    }
    let ready = Command::new("systemd-notify")
        .arg("--ready")
        .arg(format!("--status=start {count}"))
        .status()?;
    if !ready.success() {
        return Err(io::Error::other("systemd-notify failed"));
    }
    loop {
        std::thread::sleep(Duration::from_secs(1000));
    }
}

fn cap() -> io::Result<()> {
    fn check(mut first: impl Read + Write, mut second: impl Read) -> io::Result<()> {
        first.write_all(b"x")?;
        let mut byte = [0];
        first.read_exact(&mut byte)?;
        assert_eq!(byte, *b"x");
        match second.read(&mut byte) {
            Ok(0) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => Ok(()),
            _ => Err(io::Error::other("extra connection was not closed")),
        }
    }
    let tcp = || TcpStream::connect("127.0.0.1:7010");
    check(tcp()?, tcp()?)?;
    let unix = || UnixStream::connect("/run/capped");
    check(unix()?, unix()?)
}

fn tag(fd: RawFd, mut output: impl Write) -> io::Result<()> {
    let mut value = [0; 64];
    // SAFETY: the name is terminated and value is writable for its length.
    let n = unsafe { fgetxattr(fd, c"user.role".as_ptr(), value.as_mut_ptr(), value.len()) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    output.write_all(&value[..n as usize])
}

fn udp(ip: &str) -> io::Result<()> {
    let socket = std::net::UdpSocket::bind(ip)?;
    let address = socket.local_addr()?;
    socket.set_read_timeout(Some(Duration::from_millis(200)))?;
    match socket.send_to(b"x", address) {
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => println!("denied"),
        Err(e) => return Err(e),
        Ok(_) => {
            socket.recv(&mut [0; 1])?;
            println!("allowed");
        }
    }
    Ok(())
}
