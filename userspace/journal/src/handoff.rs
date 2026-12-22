//! Private, ordered SOCK_SEQPACKET link. Each datagram starts with the
//! version, kind and total frame length. Only one record may span frames.
use std::io;
use unit::config::exec::LogRate;
use unit::journal::{valid_clock, Origin, Sender, EXTRA_FIELDS};
use unit::manager::Clock;

mod control;
pub use control::{Control, Operation, RotationStats};
mod gate;
pub use gate::Gate;
mod notice;
pub use notice::Notice;
mod passed;
mod queue;
pub use passed::Passed;
pub use queue::{Loss, Queue};

pub const FRAME: usize = 64 << 10;
/// How many fields an entry may have: 1024 of a program, those that its unit
/// adds, and room for the trusted ones.
pub const FIELDS: usize = 1024 + EXTRA_FIELDS + 64;
const BATCH: usize = 128;
const HEADER: usize = 8;
const PART: usize = 20;
const MESSAGE: usize = 30;
const VERSION: u16 = 1;
const DATA: u16 = 1;
const STOP: u16 = 2;
const RESULT: u16 = 3;
const READY: u16 = 4;
const CLOSED: u16 = 5;
const WARNING: u16 = 6;
const SYNC_RESULT: u16 = 12;
const UNSTORED: u16 = 13;

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn start(kind: u16) -> Vec<u8> {
    let mut buf = VERSION.to_le_bytes().to_vec();
    buf.extend(kind.to_le_bytes());
    buf.extend(0u32.to_le_bytes());
    buf
}

fn finish(mut bytes: Vec<u8>) -> Vec<u8> {
    set_length(&mut bytes);
    bytes
}

fn set_length(bytes: &mut [u8]) {
    let n = bytes.len() as u32;
    bytes[4..8].copy_from_slice(&n.to_le_bytes());
}

fn take<'a>(buf: &mut &'a [u8], n: usize) -> io::Result<&'a [u8]> {
    let (part, rest) = buf.split_at_checked(n).ok_or_else(invalid)?;
    *buf = rest;
    Ok(part)
}

fn array<const N: usize>(buf: &mut &[u8]) -> io::Result<[u8; N]> {
    Ok(take(buf, N)?.try_into().unwrap())
}

fn header(buf: &mut &[u8]) -> io::Result<u16> {
    let n = buf.len();
    if n > FRAME || u16::from_le_bytes(array(buf)?) != VERSION {
        return Err(invalid());
    }
    let kind = u16::from_le_bytes(array(buf)?);
    if u32::from_le_bytes(array(buf)?) as usize != n {
        return Err(invalid());
    }
    Ok(kind)
}

pub fn stop() -> Vec<u8> {
    finish(start(STOP))
}

#[derive(Debug)]
pub struct Message<'a> {
    pub sequence: u64,
    pub clock: Clock,
    pub priority: u8,
    pub origin: Origin,
    pub fields: Vec<&'a [u8]>,
}

impl<'a> Message<'a> {
    fn parse(sequence: u64, mut bytes: &'a [u8]) -> io::Result<Self> {
        let clock = Clock {
            realtime: u64::from_le_bytes(array(&mut bytes)?),
            monotonic: u64::from_le_bytes(array(&mut bytes)?),
        };
        let [priority, kind] = array(&mut bytes)?;
        let pid = i32::from_le_bytes(array(&mut bytes)?);
        let uid = u32::from_le_bytes(array(&mut bytes)?);
        let gid = u32::from_le_bytes(array(&mut bytes)?);
        let origin = match kind {
            0 => Origin::Unknown,
            1 => Origin::Manager,
            2 if pid > 0 => Origin::Process(Sender { pid, uid, gid }),
            _ => return Err(invalid()),
        };
        if !valid_clock(clock) || priority > 7 {
            return Err(invalid());
        }
        let mut fields = Vec::with_capacity(16);
        while !bytes.is_empty() {
            let n = u32::from_le_bytes(array(&mut bytes)?) as usize;
            if n == 0 || fields.len() >= FIELDS {
                return Err(invalid());
            }
            fields.push(take(&mut bytes, n)?);
        }
        if fields.is_empty() {
            return Err(invalid());
        }
        Ok(Self {
            sequence,
            clock,
            priority,
            origin,
            fields,
        })
    }
}

#[derive(Default)]
pub struct Decoder {
    last: u64,
    partial: Option<(u64, usize, Vec<u8>)>,
}

/// Only complete data frames can join the current batch. Leave fragments,
/// descriptor traffic and controls at their original batch boundaries.
pub fn fits_batch(mut packet: &[u8], bytes: usize, mut records: usize) -> io::Result<bool> {
    if packet.len() > FRAME.saturating_sub(bytes) || header(&mut packet)? != DATA {
        return Ok(false);
    }
    while !packet.is_empty() {
        if records >= BATCH {
            return Ok(false);
        }
        let _sequence = take(&mut packet, 8)?;
        let total = u32::from_le_bytes(array(&mut packet)?);
        let offset = u32::from_le_bytes(array(&mut packet)?);
        let size = u32::from_le_bytes(array(&mut packet)?);
        if offset != 0 || size != total {
            return Ok(false);
        }
        take(&mut packet, size as usize)?;
        records += 1;
    }
    Ok(true)
}

impl Decoder {
    /// Return true only for a clean end-of-stream request. A protocol
    /// error tears down this connection and its partial record.
    pub fn receive(
        &mut self,
        mut frame: &[u8],
        mut record: impl FnMut(Message<'_>),
    ) -> io::Result<bool> {
        match header(&mut frame)? {
            STOP if self.partial.is_none() && frame.is_empty() => return Ok(true),
            DATA if !frame.is_empty() => {}
            _ => return Err(invalid()),
        }
        let mut count = 0;
        while !frame.is_empty() {
            count += 1;
            let seq = u64::from_le_bytes(array(&mut frame)?);
            let total = u32::from_le_bytes(array(&mut frame)?) as usize;
            let offset = u32::from_le_bytes(array(&mut frame)?) as usize;
            let size = u32::from_le_bytes(array(&mut frame)?) as usize;
            if count > BATCH
                || seq <= self.last
                || size == 0
                || total > queue::BYTES
                || offset > total
                || size > total - offset
            {
                return Err(invalid());
            }
            let chunk = take(&mut frame, size)?;
            if size == total && self.partial.is_none() {
                record(Message::parse(seq, chunk)?);
            } else {
                if count != 1 || !frame.is_empty() {
                    return Err(invalid());
                }
                let (id, len, data) = self
                    .partial
                    .get_or_insert_with(|| (seq, total, Vec::with_capacity(total)));
                if *id != seq || *len != total || offset != data.len() {
                    return Err(invalid());
                }
                data.extend(chunk);
                if data.len() != total {
                    return Ok(false);
                }
                record(Message::parse(seq, data)?);
                self.partial = None;
            }
            self.last = seq;
        }
        Ok(false)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Admission {
    pub store: bool,
    pub read_kmsg: bool,
    pub console: bool,
    pub level: u8,
    pub console_level: u8,
    pub rate: LogRate,
    pub warnings: u32,
}

impl Admission {
    pub fn keeps(&self, priority: u8, kernel: bool) -> bool {
        self.store && priority <= self.level && (!kernel || self.read_kmsg)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ack {
    pub sequence: u64,
    pub published: bool,
    pub synced: bool,
    pub errno: i32,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Response {
    Ready(Admission),
    Batch {
        acks: Vec<Ack>,
        sync: Option<Control>,
        /// How many bytes the files may still grow by.
        room: u64,
    },
    Closed(i32),
    /// No file takes records, and the writer ends. What it has not
    /// acknowledged is in none of them.
    Unstored(i32),
    Warning(String),
}

impl Response {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = match self {
            Self::Ready(_) => start(READY),
            Self::Batch { sync, .. } => start(if sync.is_some() { SYNC_RESULT } else { RESULT }),
            Self::Closed(_) => start(CLOSED),
            Self::Unstored(_) => start(UNSTORED),
            Self::Warning(_) => start(WARNING),
        };
        match self {
            Self::Ready(a) => {
                bytes.extend([
                    a.store as u8,
                    a.read_kmsg as u8,
                    a.console as u8,
                    a.level,
                    a.console_level,
                ]);
                bytes.extend(a.rate.interval.to_le_bytes());
                bytes.extend(a.rate.burst.to_le_bytes());
                bytes.extend(a.warnings.to_le_bytes());
            }
            Self::Batch { acks, sync, room } => {
                bytes.extend(room.to_le_bytes());
                if let Some(reply) = sync {
                    reply.append(&mut bytes);
                }
                for ack in acks {
                    bytes.extend(ack.sequence.to_le_bytes());
                    bytes.extend([ack.published as u8, ack.synced as u8]);
                    bytes.extend(ack.errno.to_le_bytes());
                }
            }
            Self::Closed(errno) | Self::Unstored(errno) => bytes.extend(errno.to_le_bytes()),
            Self::Warning(text) => {
                let n = text.floor_char_boundary(2000);
                bytes.extend(&text.as_bytes()[..n]);
            }
        }
        finish(bytes)
    }

    pub fn parse(mut bytes: &[u8]) -> io::Result<Self> {
        let result = match header(&mut bytes)? {
            READY => {
                let [store, read, console, level, console_level] = array(&mut bytes)?;
                if store > 1 || read > 1 || console > 1 || level > 7 || console_level > 7 {
                    return Err(invalid());
                }
                Self::Ready(Admission {
                    store: store != 0,
                    read_kmsg: read != 0,
                    console: console != 0,
                    level,
                    console_level,
                    rate: LogRate {
                        interval: u64::from_le_bytes(array(&mut bytes)?),
                        burst: u32::from_le_bytes(array(&mut bytes)?),
                    },
                    warnings: u32::from_le_bytes(array(&mut bytes)?),
                })
            }
            kind @ (RESULT | SYNC_RESULT) => {
                let room = u64::from_le_bytes(array(&mut bytes)?);
                let sync = if kind == SYNC_RESULT {
                    let control = Control::read(&mut bytes)?;
                    if control.op != Operation::Sync {
                        return Err(invalid());
                    }
                    Some(control)
                } else {
                    None
                };
                if bytes.is_empty() {
                    return Err(invalid());
                }
                let mut acks = Vec::new();
                while !bytes.is_empty() {
                    let sequence = u64::from_le_bytes(array(&mut bytes)?);
                    let [published, synced] = array(&mut bytes)?;
                    let errno = i32::from_le_bytes(array(&mut bytes)?);
                    if acks.len() >= BATCH
                        || published > 1
                        || synced > published
                        || errno < 0
                        || (published == 0 && errno == 0)
                    {
                        return Err(invalid());
                    }
                    acks.push(Ack {
                        sequence,
                        published: published != 0,
                        synced: synced != 0,
                        errno,
                    });
                }
                Self::Batch { acks, sync, room }
            }
            WARNING if bytes.len() <= 2000 => {
                let text = str::from_utf8(bytes).map_err(|_| invalid())?;
                bytes = &[];
                Self::Warning(text.to_owned())
            }
            CLOSED => Self::Closed(i32::from_le_bytes(array(&mut bytes)?)),
            UNSTORED => Self::Unstored(i32::from_le_bytes(array(&mut bytes)?)),
            _ => return Err(invalid()),
        };
        if !bytes.is_empty() {
            return Err(invalid());
        }
        Ok(result)
    }
}
