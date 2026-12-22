//! `systemd-notify`: tells the service manager how a service is doing.

use std::io;
use std::mem;
use std::os::fd::{AsRawFd, RawFd};
use std::path::Path;

use unit::notify::{self, Processes};
use unit::value::SEC;

use crate::sys::{self, check};

/// How long to wait for the manager to take the message in.
const PATIENCE: i32 = 5000;

pub fn run(name: &str, arguments: &[String]) -> i32 {
    match notify(arguments) {
        Ok(status) => status,
        Err(problem) => {
            eprintln!("{name}: {problem}");
            1
        }
    }
}

const HELP: &str = "systemd-notify [OPTIONS…] [VARIABLE=VALUE…]

  --ready               Inform the manager about startup finishing
  --reloading           Inform the manager about a reload of the configuration
  --stopping            Inform the manager about shutdown
  --pid[=PID]           Set the main process: auto, self, parent or a number
  --status TEXT         Set the status text
  --booted              Check whether the system was booted up with systemd
  --no-block            Do not wait until the operation is finished
  -h --help             Show this help
  --version             Show package version";

fn notify(arguments: &[String]) -> Result<i32, String> {
    // SAFETY: neither call takes pointers.
    let (own, parent) = unsafe { (libc::getpid(), libc::getppid()) };
    let manager = std::env::var("MANAGERPID").ok();
    let processes = Processes {
        own,
        parent,
        manager: manager.and_then(|pid| pid.parse().ok()),
    };
    let request = notify::request(arguments, processes, sys::clock().monotonic)?;
    if request.help {
        println!("{HELP}");
        return Ok(0);
    }
    if request.version {
        println!("{}", super::VERSION);
        return Ok(0);
    }
    if request.booted {
        return Ok(i32::from(!Path::new("/run/systemd/system").is_dir()));
    }
    let place = std::env::var("NOTIFY_SOCKET").unwrap_or_default();
    if place.is_empty() {
        return Err("NOTIFY_SOCKET is not set, so nobody listens".to_string());
    }
    let failed = |error: io::Error| format!("cannot tell the service manager: {error}");
    let sender = request.sender;
    send(&place, &request.lines.join("\n"), sender, None).map_err(failed)?;
    if request.block {
        barrier(&place, sender).map_err(failed)?;
    }
    Ok(0)
}

/// Waits until the manager has read all that was sent before.
fn barrier(place: &str, sender: i32) -> io::Result<()> {
    let (ours, theirs) = sys::pipe()?;
    send(place, "BARRIER=1", sender, Some(theirs.as_raw_fd()))?;
    drop(theirs);
    let mut wait = libc::pollfd {
        fd: ours.as_raw_fd(),
        events: 0,
        revents: 0,
    };
    // SAFETY: `wait` outlives the call.
    match check(unsafe { libc::poll(&mut wait, 1, PATIENCE) })? {
        0 => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("no answer in {} s", PATIENCE as u64 * 1000 / SEC),
        )),
        _ => Ok(()),
    }
}

/// Sends a message as `sender`, if this process may, with a descriptor.
fn send(place: &str, text: &str, sender: i32, pass: Option<RawFd>) -> io::Result<()> {
    // SAFETY: zeroes are a valid address and a valid header. Everything the
    // header points at outlives the calls, and the control messages are laid
    // out in a buffer with room for both.
    unsafe {
        let mut address: libc::sockaddr_un = mem::zeroed();
        address.sun_family = libc::AF_UNIX as _;
        if place.len() >= address.sun_path.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the path is too long",
            ));
        }
        for (to, from) in address.sun_path.iter_mut().zip(place.bytes()) {
            *to = if from == b'@' && place.starts_with('@') {
                0
            } else {
                from as libc::c_char
            };
        }
        let length = mem::offset_of!(libc::sockaddr_un, sun_path) + place.len();
        let socket = sys::owned(libc::socket(
            libc::AF_UNIX,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            0,
        ))?;

        let mut part = libc::iovec {
            iov_base: text.as_ptr().cast_mut().cast(),
            iov_len: text.len(),
        };
        let mut control = [0u64; 16];
        let mut header: libc::msghdr = mem::zeroed();
        header.msg_name = (&raw mut address).cast();
        header.msg_namelen = length as _;
        header.msg_iov = &mut part;
        header.msg_iovlen = 1;

        let credentials = libc::ucred {
            pid: sender,
            uid: libc::getuid(),
            gid: libc::getgid(),
        };
        let credentials_size = mem::size_of_val(&credentials) as u32;
        let pass_size = mem::size_of::<RawFd>() as u32;
        let space = |as_sender: bool| {
            let first = if as_sender {
                libc::CMSG_SPACE(credentials_size)
            } else {
                0
            };
            let second = if pass.is_some() {
                libc::CMSG_SPACE(pass_size)
            } else {
                0
            };
            first + second
        };
        let mut try_as = |as_sender: bool| {
            control = [0; 16];
            header.msg_control = control.as_mut_ptr().cast();
            header.msg_controllen = space(as_sender) as _;
            let mut next = libc::CMSG_FIRSTHDR(&header);
            if as_sender {
                (*next).cmsg_level = libc::SOL_SOCKET;
                (*next).cmsg_type = libc::SCM_CREDENTIALS;
                (*next).cmsg_len = libc::CMSG_LEN(credentials_size) as _;
                libc::CMSG_DATA(next)
                    .cast::<libc::ucred>()
                    .write_unaligned(credentials);
                next = libc::CMSG_NXTHDR(&header, next);
            }
            if let Some(pass) = pass {
                (*next).cmsg_level = libc::SOL_SOCKET;
                (*next).cmsg_type = libc::SCM_RIGHTS;
                (*next).cmsg_len = libc::CMSG_LEN(pass_size) as _;
                libc::CMSG_DATA(next).cast::<RawFd>().write_unaligned(pass);
            }
            if space(as_sender) == 0 {
                header.msg_control = std::ptr::null_mut();
            }
            check(libc::sendmsg(socket.as_raw_fd(), &header, 0) as i32)
        };
        // Only root may speak for another process.
        try_as(true).or_else(|_| try_as(false)).map(drop)
    }
}
