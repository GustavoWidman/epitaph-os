//! The first process of an installed machine: it checks and mounts the root
//! filesystem that the kernel's command line names, and starts the service
//! manager from there. Its initramfs holds this program and e2fsck.
//!
//! When it fails it exits, which the kernel takes for a panic. A boot on
//! trial then resets the machine, and the boot loader starts another system.

use std::fs;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{chroot, symlink, MetadataExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use unit::root::{verdict, Extension, Root, Verdict};

use crate::sys;

/// The name it is started by.
pub const NAME: &str = "epitaph-root";

/// Tells the service manager when this program began, in microseconds since
/// boot and since the epoch.
pub const BEGAN: &str = "EPITAPH_INITRD_BEGAN";

const CHECKER: &str = "/e2fsck";
/// Where the archive has a directory for the root filesystem.
const PLACE: &str = "/newroot";
/// Where the manager expects itself and the programs beside it.
const PROGRAMS: &str = "usr/lib/epitaph";

/// How long the device may take, as systemd waits for one.
const PATIENCE: Duration = Duration::from_secs(90);

/// The seconds until the kernel resets the machine.
const TRIAL: &str = "/proc/sys/kernel/epitaph_trial";

pub fn run() -> ! {
    let error = match start() {
        Ok(never) => match never {},
        Err(error) => error,
    };
    say(
        2,
        &format!("cannot start from the root filesystem: {error}"),
    );
    std::process::exit(1);
}

fn say(level: u8, text: &str) {
    let line = format!("<{level}>{NAME}: {text}\n");
    if fs::write("/dev/kmsg", line).is_err() {
        eprintln!("{NAME}: {text}");
    }
}

fn start() -> Result<std::convert::Infallible, String> {
    let began = sys::clock();
    let begin = Instant::now();
    mount("devtmpfs", "/dev", "devtmpfs", libc::MS_NOSUID, "mode=755")?;
    mount("proc", "/proc", "proc", 0, "")?;
    let line = fs::read_to_string("/proc/cmdline").map_err(|error| error.to_string())?;
    let root = Root::parse(&line)?;

    wait(&root.device)?;
    let found = begin.elapsed();
    if let Some(arguments) = &root.check {
        check(arguments, &root.device)?;
    }
    let checked = begin.elapsed();

    let options = &root.options;
    mount(&root.device, PLACE, "ext4", options.flags, &options.data)?;
    install(Path::new(PLACE), &root.system)
        .map_err(|error| format!("cannot install the manager of {}: {error}", root.system))?;
    let ms = |time: Duration| time.as_secs_f64() * 1e3;
    say(
        6,
        &format!(
            "mounted {} in {:.1} ms, {:.1} ms of it for the device and {:.1} ms for e2fsck",
            root.device,
            ms(begin.elapsed()),
            ms(found),
            ms(checked - found),
        ),
    );
    enter().map_err(|error| format!("cannot enter it: {error}"))?;

    let error = Command::new(format!("/{PROGRAMS}/init"))
        .arg("--epitaph-activation")
        .arg(format!("{}/epitaph-activation", root.system))
        .env(BEGAN, format!("{} {}", began.monotonic, began.realtime))
        .exec();
    Err(format!("cannot run the service manager: {error}"))
}

fn mount(what: &str, place: &str, kind: &str, flags: u64, data: &str) -> Result<(), String> {
    sys::mount(what, place, kind, flags, data)
        .map_err(|error| format!("cannot mount {what} on {place}: {error}"))
}

/// Waits until `device` is there. The socket is open before the first look,
/// so no event is lost between that and the wait.
fn wait(device: &str) -> Result<(), String> {
    let events = events().map_err(|error| format!("cannot listen for devices: {error}"))?;
    let deadline = Instant::now() + PATIENCE;
    while !Path::new(device).exists() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(format!("no {device} after {} s", PATIENCE.as_secs()));
        }
        let mut poll = libc::pollfd {
            fd: events.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `poll` outlives the call and is the one entry it has.
        unsafe { libc::poll(&mut poll, 1, left.as_millis() as i32 + 1) };
        // One look serves every event that has come. An overflow reads as an
        // error once and asks for a look as well.
        let mut buffer = [0u8; 8192];
        // SAFETY: the kernel writes at most the length of `buffer`.
        while unsafe {
            libc::recv(
                events.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                libc::MSG_DONTWAIT,
            )
        } > 0
        {}
    }
    Ok(())
}

/// The kernel's events of devices that come and go.
fn events() -> io::Result<OwnedFd> {
    // SAFETY: zeroes are a valid address, which outlives the calls.
    unsafe {
        let socket = sys::owned(libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            libc::NETLINK_KOBJECT_UEVENT,
        ))?;
        let mut address: libc::sockaddr_nl = std::mem::zeroed();
        address.nl_family = libc::AF_NETLINK as _;
        address.nl_groups = 1;
        sys::check(libc::bind(
            socket.as_raw_fd(),
            (&raw const address).cast(),
            size_of_val(&address) as u32,
        ))?;
        Ok(socket)
    }
}

/// Runs e2fsck on the device while nothing has it mounted.
fn check(arguments: &[&str], device: &str) -> Result<(), String> {
    let mut checker = Command::new(CHECKER)
        .args(arguments)
        .arg(device)
        .spawn()
        .map_err(|error| format!("cannot run {CHECKER}: {error}"))?;
    let process = checker.id();
    let (ended, end) = channel();
    let status = thread::scope(|scope| {
        scope.spawn(move || extend(process, &end));
        let status = checker.wait();
        drop(ended);
        status
    })
    .map_err(|error| format!("cannot wait for {CHECKER}: {error}"))?;
    match verdict(status.code()) {
        Verdict::Mount => Ok(()),
        Verdict::Restart => {
            say(4, "e2fsck asks for a restart");
            // SAFETY: no pointers. It returns only when it fails.
            unsafe {
                libc::sync();
                libc::reboot(libc::RB_AUTOBOOT);
            }
            Err(format!("cannot restart: {}", io::Error::last_os_error()))
        }
        Verdict::Fail => Err(format!("e2fsck on {device} ended with {status}")),
    }
}

/// Moves the deadline of the boot on while `process` works, until the other
/// end of `end` goes. If the kernel does not say what it did, in
/// `/proc/PID/io` or `/proc/PID/stat`, the deadline runs on.
fn extend(process: u32, end: &Receiver<()>) {
    let left = fs::read_to_string(TRIAL)
        .ok()
        .and_then(|left| left.trim().parse().ok());
    let Some(mut extension) = left.and_then(Extension::new) else {
        return;
    };
    let begin = Instant::now();
    let read = |name| fs::read_to_string(format!("/proc/{process}/{name}"));
    while end.recv_timeout(Duration::from_secs(1)) == Err(RecvTimeoutError::Timeout) {
        // Its calls that read and write, and its CPU time.
        let (Ok(io), Ok(stat)) = (read("io"), read("stat")) else {
            continue;
        };
        if let Some(seconds) = extension.renew(io + &stat, begin.elapsed()) {
            if let Err(error) = fs::write(TRIAL, seconds.to_string()) {
                say(4, &format!("cannot extend the deadline: {error}"));
                return;
            }
        }
    }
}

/// Has `/usr/lib/epitaph` name the programs of `system`. The store is
/// writable here on every boot, so this precedes the activation.
fn install(root: &Path, system: &str) -> io::Result<()> {
    let programs = fs::read_link(
        root.join(system.trim_start_matches('/'))
            .join("epitaph-programs"),
    )?;
    let link = root.join(PROGRAMS);
    if fs::read_link(&link).is_ok_and(|old| old == programs) {
        return Ok(());
    }
    if let Some(directory) = link.parent() {
        fs::create_dir_all(directory)?;
    }
    let new = link.with_extension("new");
    match fs::remove_file(&new) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    symlink(programs, &new)?;
    fs::rename(new, link)
}

/// Makes the root filesystem the root of this process, and frees what the
/// archive took.
fn enter() -> io::Result<()> {
    sys::unmount("/proc", 0)?;
    sys::mount("/dev", &format!("{PLACE}/dev"), "", libc::MS_MOVE, "")?;
    let device = fs::metadata("/")?.dev();
    for entry in fs::read_dir("/")?.flatten() {
        let path = entry.path();
        // The root filesystem is on another device than the archive.
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.dev() != device {
            continue;
        }
        let _ = match meta.is_dir() {
            true => fs::remove_dir_all(&path),
            false => fs::remove_file(&path),
        };
    }
    std::env::set_current_dir(PLACE)?;
    sys::mount(".", "/", "", libc::MS_MOVE, "")?;
    chroot(".")?;
    std::env::set_current_dir("/")
}
