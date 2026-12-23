//! The manager as the daemon of its automounts: it has the kernel ask before
//! somebody goes into a directory, and answers.
//!
//! The kernel lets the processes in the manager's own process group go into
//! such a directory without a question, or the manager and what it mounts
//! with would wait for themselves. Services have groups of their own.

use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};

use abi::Errno;
use autofs::control::{Command, Control, SIZE};
use autofs::packet::{self, Asked, Kind};
use autofs::PROTOCOL;
use unit::config::Automount;

use super::paths::{is_mount_point, not_empty};
use super::*;

const CONTROL: &str = "/dev/autofs";

/// What `/proc/mounts` calls the source of each.
const SOURCE: &str = "systemd-1";

/// An autofs that the kernel asks about.
pub struct Place {
    path: String,
    /// The device number of the autofs, which tells it from what is mounted
    /// on it.
    device: u32,
    /// Where the pipe is in the event loop.
    token: u64,
}

/// Makes `command` with `argument`, on the autofs behind `fd` or at `path`.
fn call(
    control: &File,
    command: Command,
    fd: RawFd,
    path: Option<&str>,
    argument: u64,
) -> io::Result<Control> {
    let path = path.map(sys::c_string);
    let path = path
        .as_ref()
        .map_or(&[][..], |path| path.to_bytes_with_nul());
    let mut header = Control::new(fd, path.len());
    header.set_number(argument);
    let mut bytes = header.encode().to_vec();
    bytes.extend(path);
    // SAFETY: `bytes` has as much as its header says, and outlives the call,
    // which writes only to the header.
    sys::check(unsafe {
        let number = command.number() as libc::Ioctl;
        libc::ioctl(control.as_raw_fd(), number, bytes.as_mut_ptr())
    })?;
    let header = bytes[..SIZE].try_into().expect("the header is there");
    Ok(Control::decode(header))
}

/// Two words of an argument as one number.
fn words(first: u32, second: u32) -> u64 {
    let [a, b, c, d] = first.to_ne_bytes();
    let [e, f, g, h] = second.to_ne_bytes();
    u64::from_ne_bytes([a, b, c, d, e, f, g, h])
}

/// Opens the autofs itself, whatever is mounted on it.
fn open(control: &File, path: &str, device: u32) -> io::Result<OwnedFd> {
    let opened = call(control, Command::OpenMount, -1, Some(path), device.into())?;
    // SAFETY: the kernel made the descriptor for this call.
    Ok(unsafe { OwnedFd::from_raw_fd(opened.fd) })
}

/// Mounts an autofs, and returns the pipe that its requests come from and
/// its device number.
fn set_up(automount: &Automount) -> io::Result<(OwnedFd, u32)> {
    let path = &automount.place;
    if is_mount_point(path) {
        return Err(io::Error::other(format!("{path} is a mount point")));
    }
    let _ = fs::DirBuilder::new()
        .recursive(true)
        .mode(automount.directory_mode)
        .create(path);
    let real = fs::canonicalize(path)?;
    if real.to_str() != Some(path) {
        let text = format!("{path} is {} in truth", real.display());
        return Err(io::Error::other(text));
    }
    let control = File::open(CONTROL)?;
    let (read, write) = sys::pipe()?;
    sys::set_non_blocking(read.as_raw_fd(), true)?;
    // SAFETY: no pointers.
    let group = unsafe { libc::getpgrp() };
    let mut options = format!(
        "fd={},pgrp={group},minproto={PROTOCOL},maxproto={PROTOCOL},direct",
        write.as_raw_fd()
    );
    if !automount.options.is_empty() {
        options = format!("{options},{}", automount.options);
    }
    sys::mount(SOURCE, path, "autofs", 0, &options)?;
    // From here on only the kernel writes to it.
    drop(write);
    let set_timeout = || {
        // Neither this nor the calls below go into the directory.
        let device = fs::metadata(path)?.dev() as u32;
        let directory = open(&control, path, device)?;
        let seconds = automount.idle_seconds().unwrap_or(0);
        let fd = directory.as_raw_fd();
        call(&control, Command::Timeout, fd, None, seconds)?;
        Ok(device)
    };
    match set_timeout() {
        Ok(device) => Ok((read, device)),
        Err(error) => {
            take_away(path)?;
            Err(error)
        }
    }
}

/// Unmounts an autofs and what is mounted on it, also while it is in use.
fn take_away(path: &str) -> io::Result<()> {
    loop {
        match sys::unmount(path, libc::MNT_DETACH | libc::UMOUNT_NOFOLLOW) {
            Ok(()) => {}
            Err(error) if error.raw_os_error() == Some(libc::EINVAL) => return Ok(()),
            Err(error) => return Err(error),
        }
    }
}

/// Has every idle mount of the autofs behind `directory` go, in a process of
/// its own: each call waits until the manager has unmounted one.
fn expire(control: &File, directory: &OwnedFd, complain: RawFd, unit: &Name) -> io::Result<()> {
    let fd = directory.as_raw_fd();
    let work = || {
        sys::reset_signals(false);
        let error = loop {
            if let Err(error) = call(control, Command::Expire, fd, None, 0) {
                break error;
            }
        };
        if !matches!(error.raw_os_error(), Some(libc::EAGAIN | libc::ENOENT)) {
            let text = format!("{unit}\ncannot have it expire: {error}");
            let _ = sys::write_all(complain, text.as_bytes());
        }
    };
    let kept = vec![control.as_raw_fd(), fd, complain];
    // SAFETY: PID 1 is single threaded, and the child uses only these three.
    unsafe { sys::aside(kept, work) }.map(drop)
}

impl Init {
    /// Answered with [`Event::Automounted`].
    pub(super) fn automount(&mut self, unit: UnitId, automount: &Automount) -> Event {
        let path = &automount.place;
        if not_empty(path) {
            let name = self.manager.name_of(unit).clone();
            let text = format!("{path} is not empty, which the automount hides");
            self.say(Some(&name), 5, text);
        }
        let result = set_up(automount).and_then(|(pipe, device)| {
            let token = self.add(Source::Automount(unit, pipe)).inspect_err(|_| {
                let _ = take_away(path);
            })?;
            let path = path.clone();
            let place = Place {
                path,
                device,
                token,
            };
            self.automounts.insert(unit, place);
            Ok(())
        });
        let result = result.map_err(|error| error.to_string());
        Event::Automounted { unit, result }
    }

    pub(super) fn unautomount(&mut self, unit: UnitId) {
        let Some(place) = self.automounts.remove(&unit) else {
            return;
        };
        self.sources.remove(&place.token);
        if let Err(error) = take_away(&place.path) {
            let name = self.manager.name_of(unit).clone();
            self.say(Some(&name), 3, format!("cannot unmount it: {error}"));
        }
    }

    pub(super) fn answer_automount(
        &mut self,
        unit: UnitId,
        tokens: &[u32],
        result: Result<(), Errno>,
    ) {
        let answered = self.on_automount(unit, |control, directory, _| {
            let fd = directory.as_raw_fd();
            let answers = tokens.iter().map(|&token| match result {
                Ok(()) => call(control, Command::Ready, fd, None, words(token, 0)),
                Err(error) => {
                    let status = 0u32.wrapping_sub(error as u32);
                    call(control, Command::Fail, fd, None, words(token, status))
                }
            });
            // Each is to be told, whatever becomes of the others.
            let results: Vec<_> = answers.collect();
            results.into_iter().try_for_each(|result| result.map(drop))
        });
        if let Err(error) = answered {
            let name = self.manager.name_of(unit).clone();
            let text = format!("cannot answer who waits: {error}");
            self.say(Some(&name), 3, text);
        }
    }

    pub(super) fn expire_automount(&mut self, unit: UnitId) {
        let complain = self.complain.as_raw_fd();
        let started = self.on_automount(unit, |control, directory, name| {
            expire(control, directory, complain, name)
        });
        if let Err(error) = started {
            let name = self.manager.name_of(unit).clone();
            self.say(Some(&name), 4, format!("cannot have it expire: {error}"));
        }
    }

    /// Runs `act` with the autofs of `unit` open, if it still has one.
    fn on_automount(
        &self,
        unit: UnitId,
        act: impl FnOnce(&File, &OwnedFd, &Name) -> io::Result<()>,
    ) -> io::Result<()> {
        let Some(place) = self.automounts.get(&unit) else {
            return Ok(());
        };
        let control = File::open(CONTROL)?;
        let directory = open(&control, &place.path, place.device)?;
        act(&control, &directory, self.manager.name_of(unit))
    }

    /// Reads a request. Returns whether more can come.
    pub(super) fn read_automount(&mut self, unit: UnitId, pipe: &OwnedFd, events: u32) -> bool {
        // The kernel closes the pipe with the last mount of the autofs.
        let ended = events & (libc::EPOLLHUP | libc::EPOLLERR) as u32 != 0;
        let mut bytes = [0; packet::SIZE];
        // SAFETY: the pointer and the length are those of `bytes`.
        let count = unsafe { libc::read(pipe.as_raw_fd(), bytes.as_mut_ptr().cast(), bytes.len()) };
        // It writes whole packets, each of which fits into a pipe at once.
        let asked = (count == bytes.len() as isize)
            .then(|| Asked::decode(&bytes))
            .flatten();
        if let Some(Asked { kind, token, tgid }) = asked {
            let is_idle = kind == Kind::Expire;
            if !is_idle {
                let name = self.manager.name_of(unit).clone();
                let program = fs::read_to_string(format!("/proc/{tgid}/comm"));
                let program = program.unwrap_or_default();
                let text = format!("mounted for process {tgid} ({})", program.trim());
                self.say(Some(&name), 6, text);
            }
            self.events.push_back(Event::AutomountAsked {
                unit,
                token,
                is_idle,
            });
        } else if ended {
            self.events.push_back(Event::AutomountLost { unit });
            return false;
        }
        true
    }
}
