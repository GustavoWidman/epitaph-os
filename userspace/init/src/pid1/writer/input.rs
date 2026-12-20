//! Descriptor ownership changes only after sendmsg has queued the request.
//! Keep one decode in progress so the child's retained input is bounded
//! independently of the number of waiting descriptors.
use std::collections::VecDeque;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::rc::Rc;

use journal::handoff::{Message, Passed};
use unit::journal::{native, Entry, Identity, Origin, Sender, SourceTime};
use unit::value::SEC;

use super::{send, Supervisor};
use crate::pid1::log::Log;
use crate::pid1::Units;
use crate::sys;

const CHARGE: usize = 1024;
const MAX: u64 = 16 << 20;

pub(super) struct Input {
    token: u64,
    fd: Option<OwnedFd>,
    sender: Sender,
    source: SourceTime,
    unit: Option<Rc<str>>,
    deadline: u64,
}

#[derive(Default)]
pub(super) struct Inputs {
    pending: VecDeque<Input>,
    next: u64,
    reject: bool,
    admitting: Option<u64>,
    pub rejected: u64,
    // Only queue overflow and interrupted admissions leave an unknown gap.
    // Malformed descriptors are rejected before admission.
    pub lost: u64,
}

impl Supervisor {
    pub fn pass(&mut self, fd: OwnedFd, sender: Sender, source: SourceTime, unit: Option<Rc<str>>) {
        let inputs = &mut self.inputs;
        if inputs.pending.len() >= 8 || !self.queue.reserve(CHARGE) {
            inputs.rejected += 1;
            inputs.lost += 1;
            return;
        }
        inputs.next += 1;
        inputs.pending.push_back(Input {
            token: inputs.next,
            fd: Some(fd),
            sender,
            source,
            unit,
            deadline: sys::clock().monotonic + 30 * SEC,
        });
    }

    pub(super) fn cancel_inputs(&mut self) {
        self.inputs.rejected += self.inputs.pending.len() as u64;
        self.inputs.lost += self.inputs.pending.len() as u64;
        for _ in self.inputs.pending.drain(..) {
            self.queue.release(CHARGE)
        }
        self.inputs.reject = false;
        self.inputs.admitting = None;
    }

    pub(super) fn has_inputs(&self) -> bool {
        !self.inputs.pending.is_empty()
    }
    pub(super) fn input_deadline(&self) -> Option<u64> {
        self.inputs.pending.front().map(|p| p.deadline)
    }
    pub(super) fn can_send_input(&self) -> bool {
        self.queue.boundary()
            && (self.inputs.reject || self.inputs.pending.front().is_some_and(|p| p.fd.is_some()))
    }

    pub(super) fn send_input(&mut self, fd: &OwnedFd) -> io::Result<()> {
        let p = self.inputs.pending.front_mut().unwrap();
        if self.inputs.reject {
            send(
                fd,
                &Passed::Decide {
                    token: p.token,
                    sequence: 0,
                    clock: Default::default(),
                }
                .encode(),
            )?;
            self.inputs.reject = false;
        } else {
            let bytes = Passed::Decode {
                token: p.token,
                sender: p.sender,
                source: p.source,
                unit: p.unit.as_deref().unwrap_or_default().into(),
            }
            .encode();
            crate::pid1::sockets::pass(fd, p.fd.as_ref().unwrap(), &bytes)?;
            p.fd = None;
        }
        Ok(())
    }

    pub(super) fn accept_input(&mut self, sequence: u64, entry: &Entry) -> bool {
        if entry.origin == Origin::Manager {
            return false;
        }
        let Some(token) = self.inputs.admitting.take() else {
            return false;
        };
        if self.enabled && self.queue.accept(token, sequence, entry) {
            self.inputs.reject = false
        }
        true
    }
}

impl Log {
    pub(super) fn projected(&mut self, manager: &Units, message: Passed) -> io::Result<()> {
        let writer = self.writer.as_mut().unwrap();
        let invalid = || io::Error::from(io::ErrorKind::InvalidData);
        let input = writer.inputs.pending.front().ok_or_else(invalid)?;
        match message {
            Passed::Release { token, error } if input.token == token => {
                writer.inputs.pending.pop_front();
                writer.queue.release(CHARGE);
                if error != 0 {
                    writer.inputs.rejected += 1;
                    writer.queue.last_errno = error
                }
            }
            Passed::Project {
                token,
                priority,
                identifier,
                message,
            } if input.token == token => {
                let entry = Entry {
                    priority,
                    identifier: (!identifier.is_empty()).then(|| identifier.into()),
                    message,
                    source: input.source,
                    unit: input.unit.clone(),
                    origin: Origin::Process(input.sender),
                    ..Default::default()
                };
                writer.inputs.admitting = Some(token);
                writer.inputs.reject = true;
                self.add(manager, entry.into());
                self.writer.as_mut().unwrap().inputs.admitting = None;
            }
            _ => return Err(invalid()),
        }
        Ok(())
    }
}

fn read_file(fd: OwnedFd, uid: u32) -> io::Result<Vec<u8>> {
    let file = File::from(fd);
    let meta = file.metadata()?;
    let size = meta.len();
    if !meta.is_file() || size == 0 || size > MAX {
        return Err(io::Error::from_raw_os_error(libc::EFBIG));
    }
    let raw = file.as_raw_fd();
    // SAFETY: both commands only read descriptor state.
    let flags = sys::check(unsafe { libc::fcntl(raw, libc::F_GETFL) })?;
    let seals = unsafe { libc::fcntl(raw, libc::F_GET_SEALS) };
    let immutable = libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW;
    let large = if cfg!(target_arch = "aarch64") {
        0o400000
    } else {
        0o100000
    };
    if flags & !(libc::O_ACCMODE | libc::O_NOFOLLOW | large) != 0
        || !matches!(flags & libc::O_ACCMODE, libc::O_RDWR | libc::O_RDONLY)
    {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    if uid != 0 && (seals < 0 || seals & immutable != immutable) {
        let path = std::fs::read_link(format!("/proc/self/fd/{raw}"))?;
        if !["/dev/shm", "/tmp", "/var/tmp"]
            .iter()
            .any(|d| path.parent() == Some(Path::new(d)))
        {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
    }
    let mut data = vec![0; size as usize];
    file.read_exact_at(&mut data, 0)?;
    if file.metadata()?.len() != size {
        return Err(io::Error::from_raw_os_error(libc::ESTALE));
    }
    Ok(data)
}

pub(super) struct Decoded {
    token: u64,
    sender: Sender,
    source: SourceTime,
    unit: Option<Rc<str>>,
    data: Vec<u8>,
    offset: usize,
}

impl Decoded {
    pub fn request(packet: Passed, fd: OwnedFd) -> io::Result<Self> {
        let Passed::Decode {
            token,
            sender,
            source,
            unit,
        } = packet
        else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        Ok(Self {
            token,
            sender,
            source,
            unit: (!unit.is_empty()).then(|| unit.into()),
            data: read_file(fd, sender.uid)?,
            offset: 0,
        })
    }

    pub fn projection(&self) -> Passed {
        match native(&self.data[self.offset..]) {
            Some((record, _)) => Passed::project(self.token, record.entry),
            None => Passed::Release {
                token: self.token,
                error: if self.offset == self.data.len() {
                    0
                } else {
                    libc::EBADMSG
                },
            },
        }
    }

    pub fn decide(
        &mut self,
        packet: Passed,
        identity: &Identity,
        mut append: impl FnMut(Message<'_>),
    ) -> io::Result<()> {
        let Passed::Decide {
            token,
            sequence,
            clock,
        } = packet
        else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        if token != self.token {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let (mut record, rest) =
            native(&self.data[self.offset..]).ok_or(io::ErrorKind::InvalidData)?;
        self.offset = self.data.len() - rest.len();
        if sequence != 0 {
            record.entry.source = self.source;
            record.entry.unit = self.unit.clone();
            record.entry.origin = Origin::Process(self.sender);
            let mut fields = Vec::new();
            record.fields(identity, |k, v| {
                fields.push([k.as_bytes(), b"=", v].concat())
            });
            append(Message {
                sequence,
                clock,
                priority: record.entry.priority,
                origin: record.entry.origin,
                fields: fields.iter().map(Vec::as_slice).collect(),
            });
        }
        Ok(())
    }
}
