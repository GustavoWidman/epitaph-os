//! Decode requests accompany exactly one descriptor. The child owns the
//! full input, and projects one entry at a time to the admission loop.
use super::*;
use std::rc::Rc;
use unit::journal::{Description, Entry, Process, SourceTime, LINE_MAX};

const DECODE: u16 = 7;
const PROJECT: u16 = 8;
const DECIDE: u16 = 9;
const RELEASE: u16 = 10;

#[derive(Debug, PartialEq, Eq)]
pub enum Passed {
    Decode {
        token: u64,
        sender: Sender,
        source: SourceTime,
        known: Description,
    },
    Project {
        token: u64,
        priority: u8,
        identifier: String,
        message: Vec<u8>,
    },
    Decide {
        token: u64,
        sequence: u64,
        clock: Clock,
    },
    Release {
        token: u64,
        error: i32,
    },
}

impl Passed {
    pub fn encode(&self) -> Vec<u8> {
        let data = match self {
            Self::Decode {
                token,
                sender,
                source,
                known,
            } => {
                let mut v = start(DECODE);
                v.extend(token.to_le_bytes());
                v.extend(sender.pid.to_le_bytes());
                v.extend(sender.uid.to_le_bytes());
                v.extend(sender.gid.to_le_bytes());
                let stamp = if let SourceTime::Socket(t) = source {
                    *t
                } else {
                    0
                };
                v.extend(stamp.to_le_bytes());
                let unit = known.unit.as_deref().unwrap_or_default();
                v.push(unit.len() as u8);
                v.extend(unit.as_bytes());
                known.process.encode(&mut v);
                v
            }
            Self::Project {
                token,
                priority,
                identifier,
                message,
            } => {
                let mut v = start(PROJECT);
                v.extend(token.to_le_bytes());
                v.push(*priority);
                let n = identifier.floor_char_boundary(4096);
                v.extend((n as u16).to_le_bytes());
                v.extend(&identifier.as_bytes()[..n]);
                v.extend(&message[..message.len().min(LINE_MAX)]);
                v
            }
            Self::Decide {
                token,
                sequence,
                clock,
            } => {
                let mut v = start(DECIDE);
                v.extend(token.to_le_bytes());
                v.extend(sequence.to_le_bytes());
                v.extend(clock.realtime.to_le_bytes());
                v.extend(clock.monotonic.to_le_bytes());
                v
            }
            Self::Release { token, error } => {
                let mut v = start(RELEASE);
                v.extend(token.to_le_bytes());
                v.extend(error.to_le_bytes());
                v
            }
        };
        finish(data)
    }

    pub fn parse(mut data: &[u8]) -> io::Result<Option<Self>> {
        let kind = header(&mut data)?;
        if !matches!(kind, DECODE | PROJECT | DECIDE | RELEASE) {
            return Ok(None);
        }
        let token = u64::from_le_bytes(array(&mut data)?);
        if token == 0 {
            return Err(invalid());
        }
        let text = |bytes: &[u8]| {
            str::from_utf8(bytes)
                .map(str::to_owned)
                .map_err(|_| invalid())
        };
        let packet = match kind {
            DECODE => {
                let pid = i32::from_le_bytes(array(&mut data)?);
                let uid = u32::from_le_bytes(array(&mut data)?);
                let gid = u32::from_le_bytes(array(&mut data)?);
                let time = u64::from_le_bytes(array(&mut data)?);
                let [n] = array(&mut data)?;
                let unit = text(take(&mut data, n as usize)?)?;
                let process = Process::decode(data).ok_or_else(invalid)?;
                if pid <= 0 {
                    return Err(invalid());
                }
                let source = if time == 0 {
                    SourceTime::Unknown
                } else {
                    SourceTime::Socket(time)
                };
                return Ok(Some(Self::Decode {
                    token,
                    sender: Sender { pid, uid, gid },
                    source,
                    known: Description {
                        unit: (!unit.is_empty()).then(|| Rc::from(unit)),
                        process: process.into(),
                    },
                }));
            }
            PROJECT => {
                let [priority] = array(&mut data)?;
                let n = u16::from_le_bytes(array(&mut data)?) as usize;
                let identifier = text(take(&mut data, n)?)?;
                if priority > 7 || n > 4096 || data.len() > LINE_MAX {
                    return Err(invalid());
                }
                return Ok(Some(Self::Project {
                    token,
                    priority,
                    identifier,
                    message: data.to_vec(),
                }));
            }
            DECIDE => {
                let sequence = u64::from_le_bytes(array(&mut data)?);
                let realtime = u64::from_le_bytes(array(&mut data)?);
                let monotonic = u64::from_le_bytes(array(&mut data)?);
                let clock = Clock {
                    realtime,
                    monotonic,
                };
                if sequence != 0 && !valid_clock(clock) {
                    return Err(invalid());
                }
                Self::Decide {
                    token,
                    sequence,
                    clock,
                }
            }
            RELEASE => Self::Release {
                token,
                error: i32::from_le_bytes(array(&mut data)?),
            },
            _ => unreachable!(),
        };
        if !data.is_empty() {
            return Err(invalid());
        }
        Ok(Some(packet))
    }

    pub fn project(token: u64, entry: Entry) -> Self {
        Self::Project {
            token,
            priority: entry.priority,
            identifier: entry.identifier.as_deref().unwrap_or_default().into(),
            message: entry.message,
        }
    }
}
